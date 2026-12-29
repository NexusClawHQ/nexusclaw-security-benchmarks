import { redactText, isPiiFieldName, isTechnicalFieldName, detectPii, makeRedactionToken } from './pii-core.mjs';
import { scrubXlsxBuffer } from './xlsx-codec.mjs';

// ============================================================================
// 1. RFC-4180 CSV Parser, Serializer & Column-Aware Scrubber
// ============================================================================

export function parseCsv(text) {
  const rows = [];
  let row = [];
  let field = '';
  let inQuotes = false;
  let i = 0;

  while (i < text.length) {
    const ch = text[i];
    if (inQuotes) {
      if (ch === '"') {
        if (text[i + 1] === '"') {
          field += '"';
          i += 2;
        } else {
          inQuotes = false;
          i++;
        }
      } else {
        field += ch;
        i++;
      }
    } else {
      if (ch === '"' && field.length === 0) {
        inQuotes = true;
        i++;
      } else if (ch === ',') {
        row.push(field);
        field = '';
        i++;
      } else if (ch === '\r') {
        row.push(field);
        rows.push(row);
        row = [];
        field = '';
        i += text[i + 1] === '\n' ? 2 : 1;
      } else if (ch === '\n') {
        row.push(field);
        rows.push(row);
        row = [];
        field = '';
        i++;
      } else {
        field += ch;
        i++;
      }
    }
  }

  if (inQuotes) {
    throw new Error('Malformed RFC-4180 CSV: unclosed quoted field');
  }
  if (field.length > 0 || row.length > 0) {
    row.push(field);
    rows.push(row);
  }
  return rows;
}

export function serializeCsv(rows, lineEnding = '\n', trailingNewline = true) {
  const lines = rows.map((row) =>
    row
      .map((cell) => {
        const s = String(cell ?? '');
        if (/[",\r\n]/.test(s)) {
          return `"${s.replace(/"/g, '""')}"`;
        }
        return s;
      })
      .join(',')
  );
  return lines.join(lineEnding) + (trailingNewline && lines.length > 0 ? lineEnding : '');
}

export function scrubCsv(text, options = {}) {
  const lineEnding = text.includes('\r\n') ? '\r\n' : '\n';
  const trailingNewline = text.endsWith('\n') || text.endsWith('\r');
  const rows = parseCsv(text);
  if (rows.length === 0) {
    return { output: text, findings: [], stats: { rows: 0, columns: 0 } };
  }

  const headers = rows[0].map((h) => h.trim());
  const findings = [];
  const outRows = [rows[0]];

  for (let r = 1; r < rows.length; r++) {
    const srcRow = rows[r];
    const dstRow = new Array(srcRow.length);
    for (let c = 0; c < srcRow.length; c++) {
      const colName = headers[c] || `col_${c}`;
      const res = redactText(srcRow[c], {
        ...options,
        fieldName: colName,
        location: `csv:row[${r + 1}].${colName}`,
      });
      dstRow[c] = res.text;
      if (res.findings.length > 0) {
        findings.push(...res.findings);
      }
    }
    outRows.push(dstRow);
  }

  return {
    output: serializeCsv(outRows, lineEnding, trailingNewline),
    findings,
    stats: {
      rows: outRows.length,
      columns: headers.length,
    },
  };
}

// ============================================================================
// 2. JSON & NDJSON Recursive AST Scrubber (Exact JSONPath Tracking)
// ============================================================================

function walkJsonNode(node, keyName, jsonPath, options, findings) {
  if (node === null || node === undefined) return node;

  if (typeof node === 'string') {
    const res = redactText(node, {
      ...options,
      fieldName: keyName,
      location: jsonPath,
    });
    if (res.findings.length > 0) {
      findings.push(...res.findings);
    }
    return res.text;
  }

  if (typeof node === 'number') {
    // Preserve numeric types for prices, quantities, BOM numbers, timestamps, etc.
    // Redact ONLY when an integer sits in an explicitly PII-named key AND matches a PII detector!
    if (Number.isInteger(node) && isPiiFieldName(keyName) && !isTechnicalFieldName(keyName)) {
      const numStr = String(node);
      const det = detectPii(numStr, { ...options, fieldName: keyName });
      if (det.length > 0) {
        const replacement = makeRedactionToken(det[0].type, det[0].canonical, options);
        findings.push({
          type: det[0].type,
          start: 0,
          end: numStr.length,
          canonical: det[0].canonical,
          replacement,
          ocrRepaired: 0,
          location: jsonPath,
        });
        return replacement;
      }
    }
    return node;
  }

  if (typeof node === 'boolean') return node;

  if (Array.isArray(node)) {
    return node.map((item, idx) => walkJsonNode(item, keyName, `${jsonPath}[${idx}]`, options, findings));
  }

  if (typeof node === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(node)) {
      const childPath = /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(k) ? `${jsonPath}.${k}` : `${jsonPath}[${JSON.stringify(k)}]`;
      out[k] = walkJsonNode(v, k, childPath, options, findings);
    }
    return out;
  }

  return node;
}

export function scrubJson(text, options = {}) {
  const parsed = JSON.parse(text);
  const findings = [];
  const scrubbed = walkJsonNode(parsed, '', '$', options, findings);
  const prettyMatch = /^\s*[\[{]\r?\n([ \t]+)/.exec(text);
  const indent = prettyMatch ? prettyMatch[1] : undefined;
  const trailingNewline = text.endsWith('\n');
  const serialized = JSON.stringify(scrubbed, null, indent) + (trailingNewline ? '\n' : '');
  return {
    output: serialized,
    findings,
    jsonPaths: [...new Set(findings.map((f) => f.location).filter(Boolean))],
  };
}

export function scrubNdjson(text, options = {}) {
  const lineEnding = text.includes('\r\n') ? '\r\n' : '\n';
  const trailingNewline = text.endsWith('\n');
  const rawLines = text.split(/\r?\n/);
  const findings = [];
  const outLines = [];
  let recordCount = 0;

  for (let i = 0; i < rawLines.length; i++) {
    const line = rawLines[i];
    if (line.trim() === '') {
      if (i < rawLines.length - 1) outLines.push('');
      continue;
    }
    const parsed = JSON.parse(line);
    const scrubbed = walkJsonNode(parsed, '', `line[${recordCount}].$`, options, findings);
    outLines.push(JSON.stringify(scrubbed));
    recordCount++;
  }

  return {
    output: outLines.join(lineEnding) + (trailingNewline && outLines.length > 0 ? lineEnding : ''),
    findings,
    jsonPaths: [...new Set(findings.map((f) => f.location).filter(Boolean))],
    stats: { records: recordCount },
  };
}

// ============================================================================
// 3. Real OpenXML .xlsx Buffer Scrubber
// ============================================================================

export function scrubXlsx(buffer, options = {}) {
  const res = scrubXlsxBuffer(buffer, options);
  return {
    output: res.buffer,
    findings: res.findings,
  };
}

// ============================================================================
// 4. RFC-5322 + MIME .eml Email Scrubber
// ============================================================================

const ADDRESS_HEADERS = new Set(['from', 'to', 'cc', 'bcc', 'reply-to', 'return-path', 'sender']);
const PRESERVED_HEADERS = new Set([
  'message-id', 'in-reply-to', 'references', 'date', 'mime-version',
  'content-type', 'content-transfer-encoding', 'content-disposition',
  'content-id', 'x-order-ref', 'x-bom-batch', 'x-ticket-id', 'x-mailer',
]);

function htmlEscape(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function htmlUnescape(str) {
  return String(str)
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;|&apos;/g, "'")
    .replace(/&nbsp;/g, ' ')
    .replace(/&amp;/g, '&');
}

function scrubHtmlFragment(html, options, findings, locationPrefix = 'html') {
  // Process HTML tables with column-header awareness first, then remaining text nodes outside tags
  let tableIdx = 0;
  const withTables = html.replace(/<table\b[^>]*>[\s\S]*?<\/table>/gi, (tableBlock) => {
    const idx = tableIdx++;
    return scrubHtmlTableBlock(tableBlock, options, findings, `${locationPrefix}:table[${idx}]`);
  });

  // Now scrub text nodes outside HTML tags (ignoring content already inside <table> which was scrubbed)
  // Protect <table...>...</table> blocks temporarily via sentinel tokens
  const protectedTables = [];
  const masked = withTables.replace(/<table\b[^>]*>[\s\S]*?<\/table>/gi, (m) => {
    const id = protectedTables.length;
    protectedTables.push(m);
    return `\uE000TABLE_${id}\uE001`;
  });

  // Split by HTML tags and scrub only text nodes
  const parts = masked.split(/(<[^>]+>)/g);
  for (let i = 0; i < parts.length; i++) {
    const part = parts[i];
    if (!part || part.startsWith('<') || part.includes('\uE000TABLE_')) continue;
    const decoded = htmlUnescape(part);
    const res = redactText(decoded, { ...options, location: `${locationPrefix}:text` });
    if (res.findings.length > 0) {
      findings.push(...res.findings);
      parts[i] = htmlEscape(res.text);
    }
  }

  let out = parts.join('');
  for (let i = 0; i < protectedTables.length; i++) {
    out = out.replace(`\uE000TABLE_${i}\uE001`, () => protectedTables[i]);
  }
  return out;
}

function splitHeaderAndBody(raw) {
  const crlfIdx = raw.indexOf('\r\n\r\n');
  const lfIdx = raw.indexOf('\n\n');
  if (crlfIdx !== -1 && (lfIdx === -1 || crlfIdx < lfIdx)) {
    return {
      headerBlock: raw.slice(0, crlfIdx),
      separator: '\r\n\r\n',
      body: raw.slice(crlfIdx + 4),
      lineEnding: '\r\n',
    };
  }
  if (lfIdx !== -1) {
    return {
      headerBlock: raw.slice(0, lfIdx),
      separator: '\n\n',
      body: raw.slice(lfIdx + 2),
      lineEnding: '\n',
    };
  }
  return {
    headerBlock: raw,
    separator: '',
    body: '',
    lineEnding: raw.includes('\r\n') ? '\r\n' : '\n',
  };
}

function parseRfc5322Headers(headerBlock) {
  const lines = headerBlock.split(/\r?\n/);
  const headers = [];
  for (const line of lines) {
    if (/^[ \t]/.test(line) && headers.length > 0) {
      headers[headers.length - 1].rawLines.push(line);
      headers[headers.length - 1].value += ' ' + line.trim();
    } else {
      const colonIdx = line.indexOf(':');
      if (colonIdx > 0) {
        const name = line.slice(0, colonIdx);
        const val = line.slice(colonIdx + 1).trim();
        headers.push({
          name,
          lower: name.toLowerCase(),
          value: val,
          rawLines: [line],
        });
      } else {
        headers.push({ name: '', lower: '', value: line, rawLines: [line] });
      }
    }
  }
  return headers;
}

function extractMimeBoundary(contentTypeValue) {
  if (!contentTypeValue || !/multipart\//i.test(contentTypeValue)) return null;
  const m = /boundary\s*=\s*(?:"([^"]+)"|([^\s;]+))/i.exec(contentTypeValue);
  return m ? (m[1] || m[2]) : null;
}

function scrubPlainEmailBody(body, options, findings, locationPrefix) {
  const lineEnding = body.includes('\r\n') ? '\r\n' : '\n';
  const lines = body.split(/\r?\n/);
  const outLines = lines.map((line, idx) => {
    const quoteMatch = /^((?:>\s*)+)(.*)$/.exec(line);
    if (quoteMatch) {
      const prefix = quoteMatch[1];
      const content = quoteMatch[2];
      const res = redactText(content, {
        ...options,
        location: `${locationPrefix}:quoted_line[${idx + 1}]`,
      });
      if (res.findings.length > 0) findings.push(...res.findings);
      return prefix + res.text;
    }
    const res = redactText(line, {
      ...options,
      location: `${locationPrefix}:line[${idx + 1}]`,
    });
    if (res.findings.length > 0) findings.push(...res.findings);
    return res.text;
  });
  return outLines.join(lineEnding);
}

function scrubMimeEntity(rawEntity, options, findings, warnings, locationPrefix) {
  const { headerBlock, separator, body, lineEnding } = splitHeaderAndBody(rawEntity);
  const headers = parseRfc5322Headers(headerBlock);

  let contentType = 'text/plain';
  let transferEncoding = '7bit';

  const scrubbedHeaderLines = [];
  for (const h of headers) {
    if (h.lower === 'content-type') contentType = h.value;
    if (h.lower === 'content-transfer-encoding') transferEncoding = h.value.toLowerCase();

    if (!h.name || PRESERVED_HEADERS.has(h.lower)) {
      scrubbedHeaderLines.push(...h.rawLines);
      continue;
    }

    if (ADDRESS_HEADERS.has(h.lower)) {
      // Preserve folded header lines while keeping valid RFC-5322 addr-spec
      const outRaw = h.rawLines.map((rl, rIdx) => {
        if (rIdx === 0) {
          const colonIdx = rl.indexOf(':');
          const prefix = rl.slice(0, colonIdx + 1);
          const rest = rl.slice(colonIdx + 1);
          const res = redactText(rest, {
            ...options,
            emailAddrMode: true,
            location: `${locationPrefix}:header[${h.name}]`,
          });
          if (res.findings.length > 0) findings.push(...res.findings);
          return prefix + res.text;
        }
        const res = redactText(rl, {
          ...options,
          emailAddrMode: true,
          location: `${locationPrefix}:header[${h.name}]`,
        });
        if (res.findings.length > 0) findings.push(...res.findings);
        return res.text;
      });
      scrubbedHeaderLines.push(...outRaw);
      continue;
    }

    // Subject & other free-text headers
    const outRaw = h.rawLines.map((rl, rIdx) => {
      if (rIdx === 0) {
        const colonIdx = rl.indexOf(':');
        const prefix = rl.slice(0, colonIdx + 1);
        const rest = rl.slice(colonIdx + 1);
        const res = redactText(rest, {
          ...options,
          location: `${locationPrefix}:header[${h.name}]`,
        });
        if (res.findings.length > 0) findings.push(...res.findings);
        return prefix + res.text;
      }
      const res = redactText(rl, {
        ...options,
        location: `${locationPrefix}:header[${h.name}]`,
      });
      if (res.findings.length > 0) findings.push(...res.findings);
      return res.text;
    });
    scrubbedHeaderLines.push(...outRaw);
  }

  const rebuiltHeaders = scrubbedHeaderLines.join(lineEnding);
  if (!separator) {
    return rebuiltHeaders;
  }

  const boundary = extractMimeBoundary(contentType);
  if (boundary) {
    const escapedBoundary = boundary.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const splitRe = new RegExp(`(^|\\r?\\n)(--${escapedBoundary}(?:--)?)(?=\\r?\\n|$)`, 'g');
    const tokens = [];
    let lastIdx = 0;
    let m;
    while ((m = splitRe.exec(body)) !== null) {
      tokens.push({ kind: 'content', text: body.slice(lastIdx, m.index) });
      tokens.push({ kind: 'delim', lead: m[1], marker: m[2] });
      lastIdx = m.index + m[0].length;
    }
    tokens.push({ kind: 'content', text: body.slice(lastIdx) });

    let outBody = '';
    let inParts = false;
    let closed = false;
    let partIdx = 0;

    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      if (tok.kind === 'delim') {
        outBody += tok.lead + tok.marker;
        if (tok.marker.endsWith('--')) {
          closed = true;
          inParts = false;
        } else {
          inParts = true;
        }
      } else {
        if (!inParts || closed) {
          // Preamble or epilogue
          outBody += tok.text;
        } else {
          // Strip leading CRLF/LF after boundary delimiter before MIME part headers
          const leadNl = /^(\r?\n)/.exec(tok.text);
          const nl = leadNl ? leadNl[1] : '';
          const partRaw = leadNl ? tok.text.slice(nl.length) : tok.text;
          const scrubbedPart = scrubMimeEntity(
            partRaw,
            options,
            findings,
            warnings,
            `${locationPrefix}:part[${partIdx++}]`
          );
          outBody += nl + scrubbedPart;
        }
      }
    }

    return rebuiltHeaders + separator + outBody;
  }

  // Binary / base64 attachment check: preserve integrity and log audit warning
  if (transferEncoding.includes('base64') && !/^text\//i.test(contentType)) {
    warnings.push({
      code: 'SKIPPED_BINARY_BASE64_ATTACHMENT',
      location: locationPrefix,
      contentType,
    });
    return rebuiltHeaders + separator + body;
  }

  if (/text\/html/i.test(contentType)) {
    const scrubbedHtml = scrubHtmlFragment(body, options, findings, `${locationPrefix}:html`);
    return rebuiltHeaders + separator + scrubbedHtml;
  }

  const scrubbedPlain = scrubPlainEmailBody(body, options, findings, `${locationPrefix}:body`);
  return rebuiltHeaders + separator + scrubbedPlain;
}

export function scrubEml(text, options = {}) {
  const findings = [];
  const warnings = [];
  const output = scrubMimeEntity(text, options, findings, warnings, 'eml');
  return { output, findings, warnings };
}

// ============================================================================
// 5. Markdown Pipe Table & HTML <table> Scrubber
// ============================================================================

function splitMarkdownRow(line) {
  const trimmed = line.trim();
  const hasLeading = trimmed.startsWith('|');
  const hasTrailing = trimmed.endsWith('|') && !trimmed.endsWith('\\|');
  let inner = trimmed;
  if (hasLeading) inner = inner.slice(1);
  if (hasTrailing) inner = inner.slice(0, -1);

  const cells = [];
  let cur = '';
  for (let i = 0; i < inner.length; i++) {
    if (inner[i] === '\\' && inner[i + 1] === '|') {
      cur += '\\|';
      i++;
    } else if (inner[i] === '|') {
      cells.push(cur);
      cur = '';
    } else {
      cur += inner[i];
    }
  }
  cells.push(cur);
  return { cells, hasLeading, hasTrailing };
}

function isMarkdownSeparatorLine(line) {
  const trimmed = line.trim();
  if (!trimmed.includes('|')) return false;
  const { cells } = splitMarkdownRow(trimmed);
  return cells.length >= 2 && cells.every((c) => /^\s*:?-{3,}:?\s*$/.test(c));
}

function scrubHtmlTableBlock(tableHtml, options, findings, locationPrefix) {
  let headers = [];
  let rowIdx = 0;

  return tableHtml.replace(/<tr\b([^>]*)>([\s\S]*?)<\/tr>/gi, (trFull, trAttrs, trInner) => {
    const currentRow = rowIdx++;
    let colIdx = 0;
    const isHeaderRow = currentRow === 0 || /<th\b/i.test(trInner);

    const scrubbedInner = trInner.replace(
      /<(th|td)\b([^>]*)>([\s\S]*?)<\/\1>/gi,
      (cellFull, tag, cellAttrs, cellContent) => {
        const cIdx = colIdx++;
        const plainText = htmlUnescape(cellContent.replace(/<[^>]+>/g, '')).trim();
        if (isHeaderRow) {
          headers[cIdx] = plainText;
          return cellFull;
        }
        const colName = headers[cIdx] || `col_${cIdx}`;
        // Scrub text segments inside the cell while preserving any inline HTML tags like <code>, <strong>
        const segments = cellContent.split(/(<[^>]+>)/g);
        for (let i = 0; i < segments.length; i++) {
          const seg = segments[i];
          if (!seg || seg.startsWith('<')) continue;
          const decoded = htmlUnescape(seg);
          const res = redactText(decoded, {
            ...options,
            fieldName: colName,
            location: `${locationPrefix}:row[${currentRow + 1}].${colName}`,
          });
          if (res.findings.length > 0) {
            findings.push(...res.findings);
            segments[i] = htmlEscape(res.text);
          }
        }
        return `<${tag}${cellAttrs}>${segments.join('')}</${tag}>`;
      }
    );

    return `<tr${trAttrs}>${scrubbedInner}</tr>`;
  });
}

export function scrubMarkdownTable(text, options = {}) {
  const findings = [];
  const lineEnding = text.includes('\r\n') ? '\r\n' : '\n';

  // Step 1: Extract and scrub HTML <table> blocks so line-based Markdown table parser never touches HTML internals
  const htmlTables = [];
  const textWithPlaceholders = text.replace(/<table\b[^>]*>[\s\S]*?<\/table>/gi, (tableBlock) => {
    const idx = htmlTables.length;
    const scrubbedTable = scrubHtmlTableBlock(tableBlock, options, findings, `html_table[${idx}]`);
    htmlTables.push(scrubbedTable);
    return `\uE002HTMLTABLE_${idx}\uE003`;
  });

  // Step 2: Line-by-line Markdown GFM table & prose scrubber
  const lines = textWithPlaceholders.split(/\r?\n/);
  const outLines = [];
  let i = 0;
  let mdTableIdx = 0;

  while (i < lines.length) {
    const line = lines[i];

    // Check if this line starts a Markdown pipe table (header row + separator row)
    if (
      line.includes('|') &&
      i + 1 < lines.length &&
      isMarkdownSeparatorLine(lines[i + 1])
    ) {
      const tIdx = mdTableIdx++;
      const headerParsed = splitMarkdownRow(line);
      const headers = headerParsed.cells.map((c) => c.trim());
      outLines.push(line);         // header row preserved
      outLines.push(lines[i + 1]); // alignment separator row preserved verbatim
      i += 2;

      let rowNum = 2;
      while (i < lines.length && lines[i].trim().includes('|') && !lines[i].includes('\uE002HTMLTABLE_')) {
        const parsed = splitMarkdownRow(lines[i]);
        const scrubbedCells = parsed.cells.map((cell, cIdx) => {
          const colName = headers[cIdx] || `col_${cIdx}`;
          const leadWs = /^(\s*)/.exec(cell)[1];
          const trailWs = /(\s*)$/.exec(cell)[1];
          const core = cell.slice(leadWs.length, cell.length - trailWs.length);
          const res = redactText(core, {
            ...options,
            fieldName: colName,
            location: `md_table[${tIdx}]:row[${rowNum}].${colName}`,
          });
          if (res.findings.length > 0) {
            findings.push(...res.findings);
          }
          // Guarantee no raw pipe or newline breaks Markdown table column alignment
          const safe = res.text.replace(/(?<!\\)\|/g, '\\|').replace(/\r?\n/g, ' ');
          return leadWs + safe + trailWs;
        });

        const rebuilt =
          (parsed.hasLeading ? '|' : '') +
          scrubbedCells.join('|') +
          (parsed.hasTrailing ? '|' : '');
        outLines.push(rebuilt);
        i++;
        rowNum++;
      }
      continue;
    }

    if (line.includes('\uE002HTMLTABLE_')) {
      outLines.push(line);
      i++;
      continue;
    }

    // Prose line outside tables
    const res = redactText(line, { ...options, location: `md:line[${i + 1}]` });
    if (res.findings.length > 0) findings.push(...res.findings);
    outLines.push(res.text);
    i++;
  }

  let output = outLines.join(lineEnding);
  for (let t = 0; t < htmlTables.length; t++) {
    output = output.replace(`\uE002HTMLTABLE_${t}\uE003`, () => htmlTables[t]);
  }

  return { output, findings };
}

// ============================================================================
// 6. OCR-Noisy Text Scrubber
// ============================================================================

export function scrubOcrText(text, options = {}) {
  const res = redactText(text, {
    ...options,
    ocrMode: true,
    location: 'ocr_text',
  });
  return {
    output: res.text,
    findings: res.findings,
  };
}

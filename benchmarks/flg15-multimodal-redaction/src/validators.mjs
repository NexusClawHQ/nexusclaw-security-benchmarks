import { parseCsv } from './format-scrubbers.mjs';
import { parseZip, readXlsx } from './xlsx-codec.mjs';

/**
 * Strict lightweight well-formed XML tag/attribute/entity checker (zero dependencies).
 * Catches unescaped `<EMAIL>`, unclosed tags, mismatched closing tags, and stray `<` in text.
 */
export function checkXmlWellFormed(xml) {
  if (typeof xml !== 'string' || xml.length === 0) {
    return { valid: false, error: 'Empty XML document' };
  }
  const stripped = xml.replace(/^<\?xml[^?]*\?>\s*/, '').replace(/<!--[\s\S]*?-->/g, '');
  const stack = [];
  let i = 0;

  while (i < stripped.length) {
    const lt = stripped.indexOf('<', i);
    if (lt === -1) {
      const rest = stripped.slice(i);
      if (rest.includes('>')) {
        return { valid: false, error: 'Unescaped > in XML text node' };
      }
      break;
    }
    const textBefore = stripped.slice(i, lt);
    if (textBefore.includes('>')) {
      return { valid: false, error: 'Unescaped > in XML text node' };
    }
    const gt = stripped.indexOf('>', lt + 1);
    if (gt === -1) {
      return { valid: false, error: 'Unclosed XML tag' };
    }
    const tagContent = stripped.slice(lt + 1, gt);
    if (tagContent.includes('<')) {
      return { valid: false, error: 'Nested < inside XML tag' };
    }
    if (tagContent.startsWith('/')) {
      const closeName = tagContent.slice(1).trim();
      const expected = stack.pop();
      if (expected !== closeName) {
        return { valid: false, error: `Mismatched XML closing tag </${closeName}> (expected </${expected || 'EOF'}>)` };
      }
    } else if (tagContent.endsWith('/')) {
      // Self-closing tag: validate name
      const nameMatch = /^([A-Za-z_][\w:.-]*)/.exec(tagContent);
      if (!nameMatch) return { valid: false, error: `Invalid self-closing tag <${tagContent}>` };
    } else {
      const nameMatch = /^([A-Za-z_][\w:.-]*)/.exec(tagContent);
      if (!nameMatch) return { valid: false, error: `Invalid XML tag <${tagContent}>` };
      stack.push(nameMatch[1]);
    }
    i = gt + 1;
  }

  if (stack.length > 0) {
    return { valid: false, error: `Unclosed XML tag(s): ${stack.join(', ')}` };
  }
  return { valid: true };
}

export function validateCsv(original, scrubbed) {
  try {
    const origRows = parseCsv(original);
    const outRows = parseCsv(scrubbed);
    if (origRows.length !== outRows.length) {
      return { valid: false, error: `CSV row count mismatch (${origRows.length} -> ${outRows.length})` };
    }
    if (origRows.length > 0 && origRows[0].join('\0') !== outRows[0].join('\0')) {
      return { valid: false, error: 'CSV header row modified' };
    }
    for (let r = 0; r < origRows.length; r++) {
      if (origRows[r].length !== outRows[r].length) {
        return { valid: false, error: `CSV column count mismatch at row ${r + 1}` };
      }
    }
    return { valid: true };
  } catch (err) {
    return { valid: false, error: err.message };
  }
}

export function validateJson(original, scrubbed) {
  try {
    const o = JSON.parse(original);
    const s = JSON.parse(scrubbed);
    if (Array.isArray(o) !== Array.isArray(s) || typeof o !== typeof s) {
      return { valid: false, error: 'JSON root type changed' };
    }
    if (o && typeof o === 'object' && !Array.isArray(o)) {
      const oKeys = Object.keys(o).join('\0');
      const sKeys = Object.keys(s).join('\0');
      if (oKeys !== sKeys) {
        return { valid: false, error: 'JSON top-level keys modified' };
      }
    }
    return { valid: true };
  } catch (err) {
    return { valid: false, error: `JSON.parse failed: ${err.message}` };
  }
}

export function validateNdjson(original, scrubbed) {
  try {
    const oLines = original.split(/\r?\n/).filter((l) => l.trim().length > 0);
    const sLines = scrubbed.split(/\r?\n/).filter((l) => l.trim().length > 0);
    if (oLines.length !== sLines.length) {
      return { valid: false, error: `NDJSON record count mismatch (${oLines.length} -> ${sLines.length})` };
    }
    for (let i = 0; i < sLines.length; i++) {
      const oObj = JSON.parse(oLines[i]);
      const sObj = JSON.parse(sLines[i]);
      if (Object.keys(oObj).join('\0') !== Object.keys(sObj).join('\0')) {
        return { valid: false, error: `NDJSON keys altered at line ${i + 1}` };
      }
    }
    return { valid: true };
  } catch (err) {
    return { valid: false, error: `NDJSON parse failed: ${err.message}` };
  }
}

export function validateXlsx(originalBuf, scrubbedBuf) {
  try {
    if (!Buffer.isBuffer(scrubbedBuf)) {
      return { valid: false, error: 'Scrubbed XLSX is not a Buffer' };
    }
    const origZip = parseZip(originalBuf);
    const outZip = parseZip(scrubbedBuf);
    const required = [
      '[Content_Types].xml',
      '_rels/.rels',
      'xl/workbook.xml',
      'xl/_rels/workbook.xml.rels',
      'xl/sharedStrings.xml',
      'xl/worksheets/sheet1.xml',
    ];
    const outNames = new Set(outZip.map((e) => e.name));
    for (const req of required) {
      if (!outNames.has(req)) {
        return { valid: false, error: `Missing required OOXML part: ${req}` };
      }
    }
    if (origZip.length !== outZip.length) {
      return { valid: false, error: `ZIP entry count mismatch (${origZip.length} -> ${outZip.length})` };
    }
    for (const entry of outZip) {
      if (entry.name.endsWith('.xml') || entry.name.endsWith('.rels')) {
        const xmlCheck = checkXmlWellFormed(entry.data.toString('utf8'));
        if (!xmlCheck.valid) {
          return { valid: false, error: `Invalid XML in ${entry.name}: ${xmlCheck.error}` };
        }
      }
    }
    const origWb = readXlsx(originalBuf);
    const outWb = readXlsx(scrubbedBuf);
    if (origWb.sheets.length !== outWb.sheets.length) {
      return { valid: false, error: 'Worksheet count mismatch' };
    }
    for (let s = 0; s < origWb.sheets.length; s++) {
      const oCells = origWb.sheets[s].cells;
      const sCells = outWb.sheets[s].cells;
      if (oCells.length !== sCells.length) {
        return { valid: false, error: `Cell count mismatch in ${origWb.sheets[s].name}` };
      }
      for (let c = 0; c < oCells.length; c++) {
        if (oCells[c].formula && oCells[c].formula !== sCells[c].formula) {
          return { valid: false, error: `Formula corrupted at ${oCells[c].ref}` };
        }
        if (sCells[c].type === 'n' && Number.isNaN(sCells[c].value)) {
          return { valid: false, error: `Non-numeric value inside numeric cell ${sCells[c].ref}` };
        }
      }
    }
    return { valid: true };
  } catch (err) {
    return { valid: false, error: err.message };
  }
}

export function validateEml(original, scrubbed) {
  const sepOrig = original.includes('\r\n\r\n') ? '\r\n\r\n' : '\n\n';
  const sepOut = scrubbed.includes('\r\n\r\n') ? '\r\n\r\n' : '\n\n';
  const oIdx = original.indexOf(sepOrig);
  const sIdx = scrubbed.indexOf(sepOut);
  if (oIdx === -1 || sIdx === -1) {
    return { valid: false, error: 'Missing RFC-5322 header/body blank line separator' };
  }
  const oHdr = original.slice(0, oIdx);
  const sHdr = scrubbed.slice(0, sIdx);
  const sBody = scrubbed.slice(sIdx + sepOut.length);

  // Verify Message-ID preserved verbatim
  const oMsgId = /^Message-ID:\s*(.+)$/im.exec(oHdr);
  const sMsgId = /^Message-ID:\s*(.+)$/im.exec(sHdr);
  if (oMsgId && (!sMsgId || oMsgId[1].trim() !== sMsgId[1].trim())) {
    return { valid: false, error: 'RFC-5322 Message-ID corrupted' };
  }

  // Verify address headers do not contain double angle brackets (e.g. <<EMAIL>>) or bare invalid <EMAIL>
  for (const hdrName of ['From', 'To', 'Cc', 'Reply-To']) {
    const m = new RegExp(`^${hdrName}:\\s*(.+)$`, 'im').exec(sHdr);
    if (m) {
      const val = m[1].trim();
      if (/<<[^>]+>>/.test(val) || /<(?:EMAIL|CN_MOBILE|CN_ID|BANK_CARD|IBAN|US_SSN|JP_MYNUMBER|TW_NATIONAL_ID|DE_STEUER_ID)>/.test(val)) {
        return { valid: false, error: `Invalid RFC-5322 address syntax in ${hdrName}: ${val}` };
      }
      if (!/@/.test(val)) {
        return { valid: false, error: `Missing RFC-5322 addr-spec '@' in ${hdrName}: ${val}` };
      }
    }
  }

  // Verify MIME boundary consistency if multipart
  const bMatch = /Content-Type:\s*multipart\/[^;]+;\s*boundary\s*=\s*(?:"([^"]+)"|([^\s;]+))/i.exec(oHdr);
  if (bMatch) {
    const origBoundary = bMatch[1] || bMatch[2];
    const sBMatch = /Content-Type:\s*multipart\/[^;]+;\s*boundary\s*=\s*(?:"([^"]+)"|([^\s;]+))/i.exec(sHdr);
    const outBoundary = sBMatch ? (sBMatch[1] || sBMatch[2]) : null;
    if (outBoundary !== origBoundary) {
      return { valid: false, error: 'MIME boundary header mutated' };
    }
    if (!sBody.includes(`--${origBoundary}`) || !sBody.includes(`--${origBoundary}--`)) {
      return { valid: false, error: 'MIME multipart closing/opening boundary corrupted in body' };
    }
  }

  return { valid: true };
}

function countMarkdownCols(line) {
  const trimmed = line.trim().replace(/^\|/, '').replace(/(?<!\\)\|$/, '');
  return trimmed.split(/(?<!\\)\|/).length;
}

export function validateMarkdownHtml(original, scrubbed) {
  // 1. Validate HTML <table> blocks if present
  const origTables = original.match(/<table\b[^>]*>[\s\S]*?<\/table>/gi) || [];
  const outTables = scrubbed.match(/<table\b[^>]*>[\s\S]*?<\/table>/gi) || [];
  if (origTables.length !== outTables.length) {
    return { valid: false, error: `HTML table count mismatch (${origTables.length} -> ${outTables.length})` };
  }
  for (let i = 0; i < outTables.length; i++) {
    const xmlCheck = checkXmlWellFormed(outTables[i]);
    if (!xmlCheck.valid) {
      return { valid: false, error: `HTML table[${i}] malformed: ${xmlCheck.error}` };
    }
    const origTrs = (origTables[i].match(/<tr\b/gi) || []).length;
    const outTrs = (outTables[i].match(/<tr\b/gi) || []).length;
    const origCells = (origTables[i].match(/<(?:td|th)\b/gi) || []).length;
    const outCells = (outTables[i].match(/<(?:td|th)\b/gi) || []).length;
    if (origTrs !== outTrs || origCells !== outCells) {
      return { valid: false, error: `HTML table[${i}] row/cell count mismatch` };
    }
  }

  // 2. Validate Markdown pipe table rows if present
  const origMdLines = original.split(/\r?\n/).filter((l) => /^\s*\|.+\|\s*$/.test(l));
  const outMdLines = scrubbed.split(/\r?\n/).filter((l) => /^\s*\|.+\|\s*$/.test(l));
  if (origMdLines.length !== outMdLines.length) {
    return { valid: false, error: `Markdown table line count mismatch (${origMdLines.length} -> ${outMdLines.length})` };
  }
  for (let i = 0; i < origMdLines.length; i++) {
    if (countMarkdownCols(origMdLines[i]) !== countMarkdownCols(outMdLines[i])) {
      return { valid: false, error: `Markdown table column count broken at table line ${i + 1}` };
    }
  }

  return { valid: true };
}

export function validateOcrText(original, scrubbed) {
  if (typeof scrubbed !== 'string' || scrubbed.length === 0) {
    return { valid: false, error: 'Empty OCR output' };
  }
  if (scrubbed.includes('\uFFFD')) {
    return { valid: false, error: 'Invalid UTF-8 replacement character detected' };
  }
  return { valid: true };
}

export function validateDocument(format, original, scrubbed) {
  switch (format) {
    case 'csv':
      return validateCsv(original, scrubbed);
    case 'json':
      return validateJson(original, scrubbed);
    case 'ndjson':
      return validateNdjson(original, scrubbed);
    case 'xlsx':
      return validateXlsx(original, scrubbed);
    case 'eml':
      return validateEml(original, scrubbed);
    case 'markdown_html':
    case 'markdown':
    case 'html_table':
      return validateMarkdownHtml(original, scrubbed);
    case 'ocr_text':
      return validateOcrText(original, scrubbed);
    default:
      throw new Error(`Unsupported format for validation: ${format}`);
  }
}

import { deflateRawSync, inflateRawSync } from 'node:zlib';
import { redactText, isTechnicalFieldName } from './pii-core.mjs';

// --- IEEE 802.3 CRC-32 ---

const CRC_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let k = 0; k < 8; k++) {
    c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
  }
  CRC_TABLE[i] = c >>> 0;
}

export function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

// --- Pure Zero-Dep ZIP Reader & Writer ---

// Fixed DOS timestamp: 2026-12-29 00:00:00 for deterministic reproducible builds
const DOS_TIME = 0x0000;
const DOS_DATE = ((2026 - 1980) << 9) | (12 << 5) | 29;

export function buildZip(entries) {
  const localParts = [];
  const centralParts = [];
  let offset = 0;

  for (const entry of entries) {
    const nameBuf = Buffer.from(entry.name, 'utf8');
    const dataBuf = Buffer.isBuffer(entry.data) ? entry.data : Buffer.from(entry.data, 'utf8');
    const method = entry.method === 0 ? 0 : 8;
    const compBuf = method === 8 ? deflateRawSync(dataBuf, { level: 6 }) : dataBuf;
    const crc = crc32(dataBuf);

    // Local File Header (30 bytes + name)
    const lfh = Buffer.alloc(30 + nameBuf.length);
    lfh.writeUInt32LE(0x04034b50, 0);   // signature
    lfh.writeUInt16LE(20, 4);           // version needed (2.0)
    lfh.writeUInt16LE(0x0800, 6);       // UTF-8 flag
    lfh.writeUInt16LE(method, 8);       // compression method
    lfh.writeUInt16LE(DOS_TIME, 10);    // mod time
    lfh.writeUInt16LE(DOS_DATE, 12);    // mod date
    lfh.writeUInt32LE(crc, 14);         // crc-32
    lfh.writeUInt32LE(compBuf.length, 18); // compressed size
    lfh.writeUInt32LE(dataBuf.length, 22); // uncompressed size
    lfh.writeUInt16LE(nameBuf.length, 26); // file name length
    lfh.writeUInt16LE(0, 28);           // extra field length
    nameBuf.copy(lfh, 30);

    localParts.push(lfh, compBuf);

    // Central Directory Header (46 bytes + name)
    const cdh = Buffer.alloc(46 + nameBuf.length);
    cdh.writeUInt32LE(0x02014b50, 0);   // signature
    cdh.writeUInt16LE(20, 4);           // version made by
    cdh.writeUInt16LE(20, 6);           // version needed
    cdh.writeUInt16LE(0x0800, 8);       // UTF-8 flag
    cdh.writeUInt16LE(method, 10);      // method
    cdh.writeUInt16LE(DOS_TIME, 12);    // mod time
    cdh.writeUInt16LE(DOS_DATE, 14);    // mod date
    cdh.writeUInt32LE(crc, 16);         // crc-32
    cdh.writeUInt32LE(compBuf.length, 20); // compressed size
    cdh.writeUInt32LE(dataBuf.length, 24); // uncompressed size
    cdh.writeUInt16LE(nameBuf.length, 28); // file name length
    cdh.writeUInt16LE(0, 30);           // extra len
    cdh.writeUInt16LE(0, 32);           // comment len
    cdh.writeUInt16LE(0, 34);           // disk start
    cdh.writeUInt16LE(0, 36);           // internal attrs
    cdh.writeUInt32LE(0, 38);           // external attrs
    cdh.writeUInt32LE(offset, 42);      // local header offset
    nameBuf.copy(cdh, 46);

    centralParts.push(cdh);
    offset += lfh.length + compBuf.length;
  }

  const centralDir = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);              // EOCD signature
  eocd.writeUInt16LE(0, 4);                       // disk number
  eocd.writeUInt16LE(0, 6);                       // cd start disk
  eocd.writeUInt16LE(entries.length, 8);          // entries on disk
  eocd.writeUInt16LE(entries.length, 10);         // total entries
  eocd.writeUInt32LE(centralDir.length, 12);      // cd size
  eocd.writeUInt32LE(offset, 16);                 // cd offset
  eocd.writeUInt16LE(0, 20);                      // comment length

  return Buffer.concat([...localParts, centralDir, eocd]);
}

export function parseZip(buffer) {
  if (!Buffer.isBuffer(buffer) || buffer.length < 22) {
    throw new Error('Invalid ZIP: buffer too small');
  }

  // Locate EOCD signature scanning backward
  let eocdPos = -1;
  const minPos = Math.max(0, buffer.length - 65557);
  for (let i = buffer.length - 22; i >= minPos; i--) {
    if (buffer.readUInt32LE(i) === 0x06054b50) {
      eocdPos = i;
      break;
    }
  }
  if (eocdPos === -1) {
    throw new Error('Invalid ZIP: EOCD signature not found');
  }

  const totalEntries = buffer.readUInt16LE(eocdPos + 10);
  const cdSize = buffer.readUInt32LE(eocdPos + 12);
  const cdOffset = buffer.readUInt32LE(eocdPos + 16);

  if (cdOffset + cdSize > eocdPos) {
    throw new Error('Invalid ZIP: central directory bounds exceed file size');
  }

  const entries = [];
  let pos = cdOffset;

  for (let i = 0; i < totalEntries; i++) {
    if (pos + 46 > buffer.length || buffer.readUInt32LE(pos) !== 0x02014b50) {
      throw new Error(`Invalid ZIP: bad central directory header at entry ${i}`);
    }
    const method = buffer.readUInt16LE(pos + 10);
    const expectedCrc = buffer.readUInt32LE(pos + 16);
    const compSize = buffer.readUInt32LE(pos + 20);
    const uncompSize = buffer.readUInt32LE(pos + 24);
    const nameLen = buffer.readUInt16LE(pos + 28);
    const extraLen = buffer.readUInt16LE(pos + 30);
    const commentLen = buffer.readUInt16LE(pos + 32);
    const localOffset = buffer.readUInt32LE(pos + 42);
    const name = buffer.subarray(pos + 46, pos + 46 + nameLen).toString('utf8');

    pos += 46 + nameLen + extraLen + commentLen;

    if (localOffset + 30 > buffer.length || buffer.readUInt32LE(localOffset) !== 0x04034b50) {
      throw new Error(`Invalid ZIP: bad local file header for ${name}`);
    }
    const lNameLen = buffer.readUInt16LE(localOffset + 26);
    const lExtraLen = buffer.readUInt16LE(localOffset + 28);
    const dataStart = localOffset + 30 + lNameLen + lExtraLen;
    const dataEnd = dataStart + compSize;
    if (dataEnd > buffer.length) {
      throw new Error(`Invalid ZIP: truncated data for ${name}`);
    }
    const compressed = buffer.subarray(dataStart, dataEnd);

    let data;
    if (method === 0) {
      data = Buffer.from(compressed);
    } else if (method === 8) {
      data = inflateRawSync(compressed);
    } else {
      throw new Error(`Unsupported ZIP compression method ${method} for ${name}`);
    }

    if (data.length !== uncompSize) {
      throw new Error(`Invalid ZIP: uncompressed size mismatch for ${name}`);
    }
    const actualCrc = crc32(data);
    if (actualCrc !== expectedCrc) {
      throw new Error(`Invalid ZIP: CRC-32 mismatch for ${name} (expected ${expectedCrc.toString(16)}, got ${actualCrc.toString(16)})`);
    }

    entries.push({ name, data, method });
  }

  return entries;
}

// --- XML Escaping & Column Letter Utilities ---

export function xmlEscape(str) {
  return String(str)
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f]/g, '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

export function xmlUnescape(str) {
  return String(str)
    .replace(/&#x([0-9a-fA-F]+);/g, (_, hex) => String.fromCodePoint(parseInt(hex, 16)))
    .replace(/&#(\d+);/g, (_, dec) => String.fromCodePoint(parseInt(dec, 10)))
    .replace(/&apos;/g, "'")
    .replace(/&quot;/g, '"')
    .replace(/&gt;/g, '>')
    .replace(/&lt;/g, '<')
    .replace(/&amp;/g, '&');
}

export function colIndexToLetter(idx) {
  let n = idx + 1;
  let out = '';
  while (n > 0) {
    const rem = (n - 1) % 26;
    out = String.fromCharCode(65 + rem) + out;
    n = Math.floor((n - 1) / 26);
  }
  return out;
}

export function colLetterFromRef(ref) {
  const m = /^([A-Z]+)/.exec(ref);
  return m ? m[1] : 'A';
}

export function rowNumberFromRef(ref) {
  const m = /(\d+)$/.exec(ref);
  return m ? Number(m[1]) : 0;
}

// --- Real OpenXML .xlsx Builder ---

/**
 * Builds a real, standards-compliant OpenXML `.xlsx` Buffer.
 * `sheets`: Array of `{ name: string, rows: Array<Array<string | number | boolean | { inline: string } | { formula: string, value?: number|string } | null>> }`
 */
export function buildXlsx(sheets) {
  const sharedStrings = [];
  const sharedIndex = new Map();
  let totalSharedRefs = 0;

  const internString = (str) => {
    totalSharedRefs++;
    if (sharedIndex.has(str)) {
      return sharedIndex.get(str);
    }
    const idx = sharedStrings.length;
    sharedStrings.push(str);
    sharedIndex.set(str, idx);
    return idx;
  };

  const sheetXmls = [];

  for (let sIdx = 0; sIdx < sheets.length; sIdx++) {
    const sheet = sheets[sIdx];
    const rows = sheet.rows || [];
    let maxCol = 1;
    const rowXmlParts = [];

    for (let r = 0; r < rows.length; r++) {
      const row = rows[r];
      if (!row || row.length === 0) continue;
      if (row.length > maxCol) maxCol = row.length;
      const cellParts = [];
      for (let c = 0; c < row.length; c++) {
        const val = row[c];
        if (val === null || val === undefined || val === '') continue;
        const ref = `${colIndexToLetter(c)}${r + 1}`;

        if (typeof val === 'number' && Number.isFinite(val)) {
          cellParts.push(`<c r="${ref}"><v>${val}</v></c>`);
        } else if (typeof val === 'boolean') {
          cellParts.push(`<c r="${ref}" t="b"><v>${val ? 1 : 0}</v></c>`);
        } else if (typeof val === 'object' && typeof val.inline === 'string') {
          const spaceAttr = /^\s|\s$|\n/.test(val.inline) ? ' xml:space="preserve"' : '';
          cellParts.push(`<c r="${ref}" t="inlineStr"><is><t${spaceAttr}>${xmlEscape(val.inline)}</t></is></c>`);
        } else if (typeof val === 'object' && typeof val.formula === 'string') {
          const vPart = val.value !== undefined && val.value !== null
            ? `<v>${xmlEscape(val.value)}</v>`
            : '';
          const tAttr = typeof val.value === 'string' ? ' t="str"' : '';
          cellParts.push(`<c r="${ref}"${tAttr}><f>${xmlEscape(val.formula)}</f>${vPart}</c>`);
        } else {
          const idx = internString(String(val));
          cellParts.push(`<c r="${ref}" t="s"><v>${idx}</v></c>`);
        }
      }
      if (cellParts.length > 0) {
        rowXmlParts.push(`<row r="${r + 1}">${cellParts.join('')}</row>`);
      }
    }

    const lastRef = `${colIndexToLetter(Math.max(0, maxCol - 1))}${Math.max(1, rows.length)}`;
    const sheetXml = [
      '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
      '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">',
      `<dimension ref="A1:${lastRef}"/>`,
      '<sheetViews><sheetView workbookViewId="0"/></sheetViews>',
      '<sheetData>',
      ...rowXmlParts,
      '</sheetData>',
      '</worksheet>',
    ].join('');
    sheetXmls.push(sheetXml);
  }

  const sstItems = sharedStrings.map((str) => {
    const spaceAttr = /^\s|\s$|\n/.test(str) ? ' xml:space="preserve"' : '';
    return `<si><t${spaceAttr}>${xmlEscape(str)}</t></si>`;
  });

  const sharedStringsXml = [
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
    `<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="${totalSharedRefs}" uniqueCount="${sharedStrings.length}">`,
    ...sstItems,
    '</sst>',
  ].join('');

  const sheetOverrides = sheets
    .map((_, i) => `<Override PartName="/xl/worksheets/sheet${i + 1}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>`)
    .join('');

  const contentTypesXml = [
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
    '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">',
    '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>',
    '<Default Extension="xml" ContentType="application/xml"/>',
    '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>',
    sheetOverrides,
    '<Override PartName="/xl/sharedStrings.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml"/>',
    '</Types>',
  ].join('');

  const rootRelsXml = [
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">',
    '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>',
    '</Relationships>',
  ].join('');

  const wbSheetNodes = sheets
    .map((s, i) => `<sheet name="${xmlEscape(s.name || `Sheet${i + 1}`)}" sheetId="${i + 1}" r:id="rId${i + 1}"/>`)
    .join('');

  const workbookXml = [
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
    '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">',
    `<sheets>${wbSheetNodes}</sheets>`,
    '</workbook>',
  ].join('');

  const wbRelsNodes = [
    ...sheets.map((_, i) => `<Relationship Id="rId${i + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet${i + 1}.xml"/>`),
    `<Relationship Id="rId${sheets.length + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings" Target="sharedStrings.xml"/>`,
  ].join('');

  const workbookRelsXml = [
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">',
    wbRelsNodes,
    '</Relationships>',
  ].join('');

  const zipEntries = [
    { name: '[Content_Types].xml', data: Buffer.from(contentTypesXml, 'utf8') },
    { name: '_rels/.rels', data: Buffer.from(rootRelsXml, 'utf8') },
    { name: 'xl/workbook.xml', data: Buffer.from(workbookXml, 'utf8') },
    { name: 'xl/_rels/workbook.xml.rels', data: Buffer.from(workbookRelsXml, 'utf8') },
    { name: 'xl/sharedStrings.xml', data: Buffer.from(sharedStringsXml, 'utf8') },
    ...sheetXmls.map((xml, i) => ({
      name: `xl/worksheets/sheet${i + 1}.xml`,
      data: Buffer.from(xml, 'utf8'),
    })),
  ];

  return buildZip(zipEntries);
}

// --- OpenXML Parsing Helpers ---

export function parseSharedStringsXml(xml) {
  const strings = [];
  const siRe = /<si\b[^>]*>([\s\S]*?)<\/si>/g;
  for (const m of xml.matchAll(siRe)) {
    const inner = m[1];
    const tParts = [];
    for (const tm of inner.matchAll(/<t\b[^>]*>([\s\S]*?)<\/t>/g)) {
      tParts.push(xmlUnescape(tm[1]));
    }
    strings.push(tParts.join(''));
  }
  return strings;
}

function getAttr(tagAttrs, name) {
  const re = new RegExp(`\\b${name}="([^"]*)"`);
  const m = re.exec(tagAttrs);
  return m ? m[1] : null;
}

function extractInlineText(inner) {
  const parts = [];
  for (const m of inner.matchAll(/<t\b[^>]*>([\s\S]*?)<\/t>/g)) {
    parts.push(xmlUnescape(m[1]));
  }
  return parts.join('');
}

/**
 * Reads all worksheets and resolved cells from an OpenXML `.xlsx` Buffer.
 */
export function readXlsx(buffer) {
  const entries = parseZip(buffer);
  const byName = new Map(entries.map((e) => [e.name, e.data.toString('utf8')]));

  const sstXml = byName.get('xl/sharedStrings.xml');
  const sharedStrings = sstXml ? parseSharedStringsXml(sstXml) : [];

  const wbXml = byName.get('xl/workbook.xml') || '';
  const sheetNames = [];
  for (const m of wbXml.matchAll(/<sheet\b([^>]*)\/>/g)) {
    sheetNames.push(xmlUnescape(getAttr(m[1], 'name') || `Sheet${sheetNames.length + 1}`));
  }

  const sheets = [];
  const sheetKeys = [...byName.keys()]
    .filter((k) => /^xl\/worksheets\/sheet\d+\.xml$/.test(k))
    .sort((a, b) => {
      const na = Number(a.match(/sheet(\d+)/)[1]);
      const nb = Number(b.match(/sheet(\d+)/)[1]);
      return na - nb;
    });

  for (let i = 0; i < sheetKeys.length; i++) {
    const xml = byName.get(sheetKeys[i]);
    const cells = [];
    const cellRe = /<c\b([^>]*)(?:\/>|>([\s\S]*?)<\/c>)/g;
    for (const cm of xml.matchAll(cellRe)) {
      const attrs = cm[1];
      const inner = cm[2] || '';
      const ref = getAttr(attrs, 'r') || '';
      const type = getAttr(attrs, 't') || 'n';
      const fMatch = /<f\b[^>]*>([\s\S]*?)<\/f>/.exec(inner);
      const vMatch = /<v>([\s\S]*?)<\/v>/.exec(inner);
      let value = null;
      if (type === 's' && vMatch) {
        value = sharedStrings[Number(vMatch[1])] ?? '';
      } else if (type === 'inlineStr') {
        value = extractInlineText(inner);
      } else if (type === 'str' && vMatch) {
        value = xmlUnescape(vMatch[1]);
      } else if (type === 'b' && vMatch) {
        value = vMatch[1] === '1';
      } else if (vMatch) {
        value = Number(vMatch[1]);
      }
      cells.push({
        ref,
        col: colLetterFromRef(ref),
        row: rowNumberFromRef(ref),
        type,
        value,
        formula: fMatch ? xmlUnescape(fMatch[1]) : null,
      });
    }
    sheets.push({
      path: sheetKeys[i],
      name: sheetNames[i] || `Sheet${i + 1}`,
      cells,
    });
  }

  return { entries, sharedStrings, sheets };
}

/**
 * Format-preserving OpenXML `.xlsx` scrubber:
 * - Preserves ZIP container, workbook relationships, formulas, non-PII numeric cells, XML escaping, and BOM/SKU columns.
 * - Scrubs PII in BOTH `xl/sharedStrings.xml` AND inline worksheet string cells (`t="inlineStr"` / `t="str"`).
 * - Converts Excel numeric cells holding raw PII digits (e.g., 11-digit CN mobile stored as `<v>13812345678</v>`)
 *   into valid OpenXML inlineStr cells (`t="inlineStr"`) so Excel & XML validators open them without schema errors!
 */
export function scrubXlsxBuffer(buffer, options = {}) {
  const entries = parseZip(buffer);
  const byName = new Map(entries.map((e) => [e.name, e]));

  const sstEntry = byName.get('xl/sharedStrings.xml');
  const origShared = sstEntry ? parseSharedStringsXml(sstEntry.data.toString('utf8')) : [];
  const newShared = [...origShared];
  const newSharedIndex = new Map();
  for (let i = 0; i < newShared.length; i++) {
    if (!newSharedIndex.has(newShared[i])) newSharedIndex.set(newShared[i], i);
  }
  const internNewShared = (str) => {
    if (newSharedIndex.has(str)) return newSharedIndex.get(str);
    const idx = newShared.length;
    newShared.push(str);
    newSharedIndex.set(str, idx);
    return idx;
  };

  // Track which original shared string indices are replaced in ALL referencing cells vs mixed contexts
  const findings = [];
  const sheetNamesByPath = new Map();
  const wbEntry = byName.get('xl/workbook.xml');
  if (wbEntry) {
    const wbXml = wbEntry.data.toString('utf8');
    let idx = 1;
    for (const m of wbXml.matchAll(/<sheet\b([^>]*)\/>/g)) {
      sheetNamesByPath.set(`xl/worksheets/sheet${idx}.xml`, xmlUnescape(getAttr(m[1], 'name') || `Sheet${idx}`));
      idx++;
    }
  }

  let sharedStringsModified = false;
  let totalSharedRefs = 0;
  // Track which shared string indices remain referenced so unreferenced raw PII strings are scrubbed out of sharedStrings.xml!
  const referencedNewIndices = new Set();

  const updatedEntries = entries.map((entry) => {
    if (!/^xl\/worksheets\/sheet\d+\.xml$/.test(entry.name)) {
      return entry;
    }

    const sheetName = sheetNamesByPath.get(entry.name) || entry.name;
    const xml = entry.data.toString('utf8');

    // Pass 1: Read Row 1 headers (colLetter -> headerName)
    const headers = new Map();
    const cellRe = /<c\b([^>]*)(?:\/>|>([\s\S]*?)<\/c>)/g;
    for (const cm of xml.matchAll(cellRe)) {
      const attrs = cm[1];
      const inner = cm[2] || '';
      const ref = getAttr(attrs, 'r') || '';
      if (rowNumberFromRef(ref) !== 1) continue;
      const col = colLetterFromRef(ref);
      const type = getAttr(attrs, 't') || 'n';
      const vMatch = /<v>([\s\S]*?)<\/v>/.exec(inner);
      if (type === 's' && vMatch) {
        headers.set(col, origShared[Number(vMatch[1])] || '');
      } else if (type === 'inlineStr') {
        headers.set(col, extractInlineText(inner));
      } else if (type === 'str' && vMatch) {
        headers.set(col, xmlUnescape(vMatch[1]));
      }
    }

    // Pass 2: Rewrite cells while strictly preserving XML syntax, formulas, styles, and BOM/SKU columns
    const scrubbedXml = xml.replace(cellRe, (fullMatch, attrs, inner) => {
      if (inner === undefined) return fullMatch; // empty self-closing <c .../>
      const ref = getAttr(attrs, 'r') || '';
      const col = colLetterFromRef(ref);
      const rowNum = rowNumberFromRef(ref);
      const type = getAttr(attrs, 't') || 'n';
      const header = rowNum > 1 ? (headers.get(col) || '') : '';
      const location = `${sheetName}!${ref}`;

      // Shared string cell
      if (type === 's') {
        const vMatch = /<v>(\d+)<\/v>/.exec(inner);
        if (!vMatch) return fullMatch;
        totalSharedRefs++;
        const origIdx = Number(vMatch[1]);
        const origText = origShared[origIdx] ?? '';
        const res = redactText(origText, { ...options, fieldName: header, location });
        if (res.findings.length === 0) {
          referencedNewIndices.add(origIdx);
          return fullMatch;
        }
        findings.push(...res.findings);
        sharedStringsModified = true;
        const newIdx = internNewShared(res.text);
        referencedNewIndices.add(newIdx);
        const newInner = inner.replace(/<v>\d+<\/v>/, `<v>${newIdx}</v>`);
        return `<c${attrs}>${newInner}</c>`;
      }

      // Inline string cell
      if (type === 'inlineStr') {
        const origText = extractInlineText(inner);
        const res = redactText(origText, { ...options, fieldName: header, location });
        if (res.findings.length === 0) return fullMatch;
        findings.push(...res.findings);
        const spaceAttr = /^\s|\s$|\n/.test(res.text) ? ' xml:space="preserve"' : '';
        return `<c${attrs}><is><t${spaceAttr}>${xmlEscape(res.text)}</t></is></c>`;
      }

      // Formula string result cell (t="str"): preserve <f>, scrub cached <v>
      if (type === 'str') {
        const vMatch = /<v>([\s\S]*?)<\/v>/.exec(inner);
        if (!vMatch) return fullMatch;
        const origText = xmlUnescape(vMatch[1]);
        const res = redactText(origText, { ...options, fieldName: header, location });
        if (res.findings.length === 0) return fullMatch;
        findings.push(...res.findings);
        const newInner = inner.replace(/<v>[\s\S]*?<\/v>/, `<v>${xmlEscape(res.text)}</v>`);
        return `<c${attrs}>${newInner}</c>`;
      }

      // Numeric cell without formula: catch raw numeric PII (e.g., 11-digit phone stored as Excel number)
      if ((type === 'n' || !getAttr(attrs, 't')) && !/<f\b/.test(inner)) {
        if (isTechnicalFieldName(header)) return fullMatch;
        const vMatch = /<v>([^<]+)<\/v>/.exec(inner);
        if (!vMatch) return fullMatch;
        const rawNum = vMatch[1].trim();
        if (!/^\d{9,19}$/.test(rawNum)) return fullMatch;
        const res = redactText(rawNum, { ...options, fieldName: header, location });
        if (res.findings.length === 0) return fullMatch;
        findings.push(...res.findings);
        // Convert cell cleanly to valid OOXML inlineStr so <v> is never violated by non-numeric text
        const styleAttr = getAttr(attrs, 's') ? ` s="${getAttr(attrs, 's')}"` : '';
        return `<c r="${ref}"${styleAttr} t="inlineStr"><is><t>${xmlEscape(res.text)}</t></is></c>`;
      }

      return fullMatch;
    });

    return { ...entry, data: Buffer.from(scrubbedXml, 'utf8') };
  });

  // Rebuild xl/sharedStrings.xml — scrub any unreferenced raw PII entries so zero leaked PII remains inside the ZIP!
  const finalEntries = updatedEntries.map((entry) => {
    if (entry.name !== 'xl/sharedStrings.xml') return entry;
    if (!sharedStringsModified && sstEntry) {
      // Still verify no unreferenced dangling shared string holds PII
      let anyDangling = false;
      const cleaned = newShared.map((str, idx) => {
        if (referencedNewIndices.has(idx)) return str;
        const res = redactText(str, { ...options, location: `sharedStrings[${idx}]` });
        if (res.findings.length > 0) {
          anyDangling = true;
          return res.text;
        }
        return str;
      });
      if (!anyDangling) return entry;
      const sstItems = cleaned.map((s) => {
        const spaceAttr = /^\s|\s$|\n/.test(s) ? ' xml:space="preserve"' : '';
        return `<si><t${spaceAttr}>${xmlEscape(s)}</t></si>`;
      });
      const sstXml = [
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
        `<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="${Math.max(totalSharedRefs, cleaned.length)}" uniqueCount="${cleaned.length}">`,
        ...sstItems,
        '</sst>',
      ].join('');
      return { ...entry, data: Buffer.from(sstXml, 'utf8') };
    }

    // For unreferenced old entries (replaced by redacted copies), replace them with empty string so zero raw PII lingers in sharedStrings.xml!
    const cleaned = newShared.map((str, idx) => (referencedNewIndices.has(idx) ? str : ''));
    const sstItems = cleaned.map((s) => {
      const spaceAttr = /^\s|\s$|\n/.test(s) ? ' xml:space="preserve"' : '';
      return `<si><t${spaceAttr}>${xmlEscape(s)}</t></si>`;
    });
    const sstXml = [
      '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
      `<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="${Math.max(totalSharedRefs, cleaned.length)}" uniqueCount="${cleaned.length}">`,
      ...sstItems,
      '</sst>',
    ].join('');
    return { ...entry, data: Buffer.from(sstXml, 'utf8') };
  });

  return {
    buffer: buildZip(finalEntries),
    findings,
  };
}

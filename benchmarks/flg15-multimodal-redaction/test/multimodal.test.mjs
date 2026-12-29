import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync } from 'node:child_process';
import {
  isValidCnId,
  isValidCnMobile,
  isValidLuhn,
  isValidIban,
  isValidUsSsn,
  isValidEmail,
  isValidJpMyNumber,
  isValidTwNationalId,
  isValidDeSteuerId,
  detectPii,
  redactText,
  crc32,
  buildZip,
  parseZip,
  buildXlsx,
  readXlsx,
  scrubCsv,
  scrubJson,
  scrubNdjson,
  scrubXlsx,
  scrubEml,
  scrubMarkdownTable,
  scrubOcrText,
  validateDocument,
  checkXmlWellFormed,
} from '../src/index.mjs';
import {
  DEFAULT_SEED,
  createRng,
  genCnId,
  genCnMobile,
  genBankCard,
  genIban,
  genUsSsn,
  genEmail,
  genJpMyNumber,
  genTwNationalId,
  genDeSteuerId,
} from '../src/prng.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, '..');

function walkFiles(dir, ignoreDirs = new Set(['corpus', 'node_modules'])) {
  const out = [];
  for (const name of readdirSync(dir)) {
    if (ignoreDirs.has(name)) continue;
    const full = join(dir, name);
    const st = statSync(full);
    if (st.isDirectory()) {
      out.push(...walkFiles(full, ignoreDirs));
    } else {
      out.push(full);
    }
  }
  return out;
}

// 1. All 9 checksum validators accept valid synthetic IDs and reject corrupted check digits
test('1. Deterministic checksum validators across all 9 regional PII families', () => {
  const rng = createRng(DEFAULT_SEED + 1);
  const cnId = genCnId(rng);
  assert.equal(isValidCnId(cnId), true);
  assert.equal(isValidCnId(cnId.slice(0, 17) + (cnId[17] === '0' ? '1' : '0')), false);

  const mob = genCnMobile(rng).canonical;
  assert.equal(isValidCnMobile(mob), true);
  assert.equal(isValidCnMobile('12012345678'), false);

  const card = genBankCard(rng).canonical;
  assert.equal(isValidLuhn(card), true);
  const badCardLast = String((Number(card[card.length - 1]) + 1) % 10);
  assert.equal(isValidLuhn(card.slice(0, -1) + badCardLast), false);

  const iban = genIban(rng).canonical;
  assert.equal(isValidIban(iban), true);
  const badIbanCheck = iban.slice(2, 4) === '00' ? '01' : '00';
  assert.equal(isValidIban(iban.slice(0, 2) + badIbanCheck + iban.slice(4)), false);

  const ssn = genUsSsn(rng);
  assert.equal(isValidUsSsn(ssn), true);
  assert.equal(isValidUsSsn('666-12-3456'), false);
  assert.equal(isValidUsSsn('900-12-3456'), false);

  const email = genEmail(rng);
  assert.equal(isValidEmail(email), true);
  assert.equal(isValidEmail('redacted-12345678@redacted.invalid'), false);

  const jp = genJpMyNumber(rng).canonical;
  assert.equal(isValidJpMyNumber(jp), true);
  const badJpLast = String((Number(jp[11]) + 1) % 10);
  assert.equal(isValidJpMyNumber(jp.slice(0, 11) + badJpLast), false);

  const tw = genTwNationalId(rng);
  assert.equal(isValidTwNationalId(tw), true);
  const badTwLast = String((Number(tw[9]) + 1) % 10);
  assert.equal(isValidTwNationalId(tw.slice(0, 9) + badTwLast), false);

  const de = genDeSteuerId(rng).canonical;
  assert.equal(isValidDeSteuerId(de), true);
  const badDeLast = String((Number(de[10]) + 1) % 10);
  assert.equal(isValidDeSteuerId(de.slice(0, 10) + badDeLast), false);
});

// 2. Unicode ZWSP, BiDi, full-width, and Cyrillic homoglyph normalization with exact offsets
test('2. Unicode ZWSP, BiDi, full-width, and homoglyph evasion normalization', () => {
  const rng = createRng(DEFAULT_SEED + 2);
  const mob = genCnMobile(rng).canonical;
  const fullWidthMob = mob.split('').map((c) => String.fromCharCode(c.charCodeAt(0) + 0xfee0)).join('');
  const zwspMob = `${mob.slice(0, 3)}\u200B${mob.slice(3, 7)}\u202E${mob.slice(7)}`;
  const email = 'ops.lead@meddev-service.example';
  const homoglyphEmail = email.replace('o', 'о').replace('e', 'е'); // Cyrillic о & е

  const sample = `A=${fullWidthMob} | B=${zwspMob} | C=${homoglyphEmail}`;
  const res = redactText(sample);
  assert.equal(res.findings.length, 3);
  assert.ok(!res.text.includes(fullWidthMob));
  assert.ok(!res.text.includes(zwspMob));
  assert.ok(!res.text.includes(homoglyphEmail));
  assert.ok(res.text.startsWith('A=[REDACTED:CN_MOBILE#'));
});

// 3. BOM/SKU/UDI/Part technical prefix preservation (zero FP)
test('3. BOM/SKU/UDI/Part technical identifier prefix preservation', () => {
  const text = 'Order BOM-13890123456 with SKU-6222021001123456, UDI-01069123456789, LOT-123456789012, PART-2026-88412.';
  const res = redactText(text);
  assert.equal(res.findings.length, 0);
  assert.equal(res.text, text);
});

// 4. RFC-4180 CSV parser & scrubber (quoted commas, embedded newlines, escaped quotes, BOM columns)
test('4. RFC-4180 CSV scrubber preserves column count, quoting, and BOM/SKU columns', () => {
  const rng = createRng(DEFAULT_SEED + 4);
  const mob = genCnMobile(rng, true).rendered;
  const email = genEmail(rng);
  const card = genBankCard(rng, true).rendered;
  const csv = [
    'bom_code,sku_id,part_no,item_desc,customer_phone,contact_email,remarks',
    `BOM-13890123456,SKU-6222021001123456,13800009876,"Oak Door, ""Nordic"" 2100mm",${mob},${email},"Line 1, Gate A\nCard: ${card}"`,
  ].join('\n') + '\n';

  const res = scrubCsv(csv);
  assert.equal(res.findings.length, 3);
  assert.equal(validateDocument('csv', csv, res.output).valid, true);
  assert.ok(res.output.includes('BOM-13890123456'));
  assert.ok(res.output.includes('SKU-6222021001123456'));
  assert.ok(res.output.includes('13800009876')); // preserved in part_no column!
  assert.ok(res.output.includes('"Oak Door, ""Nordic"" 2100mm"'));
  assert.ok(!res.output.includes(mob));
  assert.ok(!res.output.includes(email));
  assert.ok(!res.output.includes(card));
});

// 5. Malformed RFC-4180 CSV fails closed
test('5. Malformed RFC-4180 CSV with unclosed quote fails closed', () => {
  assert.throws(() => scrubCsv('bom_code,notes\nBOM-1,"unclosed field 13812345678\n'), /unclosed quoted field/i);
});

// 6. JSON recursive AST scrubber preserves types, keys, BOM fields, and reports JSONPaths
test('6. JSON AST scrubber preserves syntax, non-PII numeric types, and reports exact JSONPaths', () => {
  const rng = createRng(DEFAULT_SEED + 6);
  const mob = genCnMobile(rng, false).canonical;
  const email = genEmail(rng);
  const raw = JSON.stringify({
    bom_code: 'BOM-13890123456',
    sku: 'SKU-6222021001123456',
    part_no: '6901234567892',
    qty: 12,
    unit_price: 1850.5,
    verified: true,
    customer: { contact_phone: Number(mob), contact_email: email },
  }, null, 2);

  const res = scrubJson(raw);
  assert.equal(validateDocument('json', raw, res.output).valid, true);
  const parsed = JSON.parse(res.output);
  assert.equal(parsed.bom_code, 'BOM-13890123456');
  assert.equal(parsed.sku, 'SKU-6222021001123456');
  assert.equal(parsed.part_no, '6901234567892');
  assert.equal(parsed.qty, 12);
  assert.equal(parsed.unit_price, 1850.5);
  assert.equal(parsed.verified, true);
  assert.ok(String(parsed.customer.contact_phone).startsWith('[REDACTED:CN_MOBILE#'));
  assert.ok(String(parsed.customer.contact_email).startsWith('[REDACTED:EMAIL#'));
  assert.deepEqual(res.jsonPaths.sort(), ['$.customer.contact_email', '$.customer.contact_phone']);
});

// 7. NDJSON streaming scrubber preserves record count & line-indexed JSONPaths
test('7. NDJSON scrubber preserves valid per-line JSON and line-indexed JSONPaths', () => {
  const rng = createRng(DEFAULT_SEED + 7);
  const ssn = genUsSsn(rng);
  const jp = genJpMyNumber(rng, true).rendered;
  const ndjson = [
    JSON.stringify({ id: 1, sku: 'SKU-13890123456', note: `SSN ${ssn}` }),
    JSON.stringify({ id: 2, part_no: '13800001234', my_number: jp }),
  ].join('\n') + '\n';

  const res = scrubNdjson(ndjson);
  assert.equal(validateDocument('ndjson', ndjson, res.output).valid, true);
  assert.equal(res.stats.records, 2);
  assert.deepEqual(res.jsonPaths.sort(), ['line[0].$.note', 'line[1].$.my_number']);
  assert.ok(res.output.includes('SKU-13890123456'));
  assert.ok(res.output.includes('13800001234'));
});

// 8. Pure zero-dep ZIP codec round-trip + CRC-32 corruption rejection
test('8. Pure zero-dep ZIP codec round-trip and IEEE 802.3 CRC-32 corruption check', () => {
  const payload = Buffer.from('Hello NexusClaw OpenXML ZIP Test 20261229!', 'utf8');
  assert.equal(crc32(Buffer.from('123456789', 'ascii')), 0xcbf43926); // Standard IEEE CRC-32 check vector!

  const zipBuf = buildZip([{ name: 'test.txt', data: payload }]);
  const entries = parseZip(zipBuf);
  assert.equal(entries.length, 1);
  assert.equal(entries[0].name, 'test.txt');
  assert.deepEqual(entries[0].data, payload);

  // Flip 1 bit in compressed payload and verify fail-closed CRC-32/inflate detection
  const corrupted = Buffer.from(zipBuf);
  corrupted[40] ^= 0x01;
  assert.throws(() => parseZip(corrupted));
});

// 9. OpenXML .xlsx scrubber handles sharedStrings, inlineStr, numeric PII, XML escaping & formulas
test('9. OpenXML .xlsx scrubber rewrites sharedStrings, inlineStr, numeric PII while preserving formulas & BOM columns', () => {
  const rng = createRng(DEFAULT_SEED + 9);
  const mob = genCnMobile(rng, false).canonical;
  const email = genEmail(rng);
  const cnId = genCnId(rng);
  const iban = genIban(rng, true).rendered;

  const rawBuf = buildXlsx([
    {
      name: 'Orders',
      rows: [
        ['bom_code', 'part_no', 'desc', 'qty', 'customer_phone', 'contact_email', 'national_id', 'notes'],
        ['BOM-13890123456', '6901234567892', 'Panel A & B <Std> "Rev2"', 5, Number(mob), email, cnId, { inline: `IBAN ${iban}` }],
        ['TOTAL', '', 'Sum', { formula: 'SUM(D2:D2)', value: 5 }, '', '', '', ''],
      ],
    },
  ]);

  const res = scrubXlsx(rawBuf);
  assert.equal(validateDocument('xlsx', rawBuf, res.output).valid, true);
  assert.equal(res.findings.length, 4);

  const wb = readXlsx(res.output);
  const cells = wb.sheets[0].cells;
  const byRef = new Map(cells.map((c) => [c.ref, c]));
  assert.equal(byRef.get('A2').value, 'BOM-13890123456');
  assert.equal(byRef.get('B2').value, '6901234567892');
  assert.equal(byRef.get('C2').value, 'Panel A & B <Std> "Rev2"');
  assert.equal(byRef.get('D2').value, 5);
  assert.equal(byRef.get('D3').formula, 'SUM(D2:D2)');
  assert.equal(byRef.get('E2').type, 'inlineStr'); // numeric phone converted cleanly to valid OOXML inlineStr!
  assert.ok(String(byRef.get('E2').value).startsWith('[REDACTED:CN_MOBILE#'));
  assert.ok(String(byRef.get('F2').value).startsWith('[REDACTED:EMAIL#'));
  assert.ok(String(byRef.get('G2').value).startsWith('[REDACTED:CN_ID#'));
  assert.ok(String(byRef.get('H2').value).includes('[REDACTED:IBAN#'));
});

// 10. Zero raw PII lingers inside xl/sharedStrings.xml after scrubbing .xlsx
test('10. Zero dangling raw PII remains inside scrubbed xl/sharedStrings.xml', () => {
  const rng = createRng(DEFAULT_SEED + 10);
  const cnId = genCnId(rng);
  const email = genEmail(rng);
  const rawBuf = buildXlsx([{ name: 'S1', rows: [['bom_code', 'contact_email', 'national_id'], ['BOM-1', email, cnId]] }]);
  const { output } = scrubXlsx(rawBuf);
  const zipEntries = parseZip(output);
  const sstXml = zipEntries.find((e) => e.name === 'xl/sharedStrings.xml').data.toString('utf8');
  assert.ok(!sstXml.includes(cnId), 'Raw CN ID must not linger in sharedStrings.xml');
  assert.ok(!sstXml.includes(email), 'Raw email must not linger in sharedStrings.xml');
});

// 11. Independent Python 3 zipfile + xml.etree.ElementTree verification of sample .xlsx files
test('11. Independent Python 3 zipfile.testzip() + ElementTree verification of sample .xlsx files', () => {
  const pyScript = `
import sys, zipfile, xml.etree.ElementTree as ET
for path in sys.argv[1:]:
    with zipfile.ZipFile(path, 'r') as zf:
        bad = zf.testzip()
        assert bad is None, f"CRC error in {path}: {bad}"
        names = set(zf.namelist())
        for req in ['[Content_Types].xml', '_rels/.rels', 'xl/workbook.xml', 'xl/_rels/workbook.xml.rels', 'xl/sharedStrings.xml', 'xl/worksheets/sheet1.xml']:
            assert req in names, f"Missing {req} in {path}"
        for name in names:
            ET.fromstring(zf.read(name))
        if 'scrubbed' in path:
            sst = zf.read('xl/sharedStrings.xml').decode('utf8')
            s1 = zf.read('xl/worksheets/sheet1.xml').decode('utf8')
            assert 'BOM-13890123456' in sst, 'BOM code missing in scrubbed sharedStrings'
            assert 'SUM(E2:E3)' in s1, 'SUM formula missing in scrubbed sheet1'
            assert '[REDACTED:' in sst or '[REDACTED:' in s1, 'Redaction token missing'
print("PYTHON_XLSX_OK")
`;
  const out = execFileSync(
    'python3',
    [
      '-c',
      pyScript,
      join(ROOT, 'samples', 'distributor-export.xlsx'),
      join(ROOT, 'samples', 'scrubbed', 'distributor-export.xlsx'),
    ],
    { encoding: 'utf8' }
  );
  assert.ok(out.includes('PYTHON_XLSX_OK'));
});

// 12. Independent Python 3 zipfile + ElementTree batch verification on 25 scrubbed corpus .xlsx docs
test('12. Independent Python 3 zipfile + ElementTree verification across 25 scrubbed corpus .xlsx workbooks', () => {
  const lines = readFileSync(join(ROOT, 'corpus', 'flg15-xlsx-docs.ndjson'), 'utf8')
    .split('\n')
    .filter(Boolean)
    .slice(0, 25);
  const scrubbedB64List = lines.map((l) => {
    const doc = JSON.parse(l);
    const rawBuf = Buffer.from(doc.payload, 'base64');
    const { output } = scrubXlsx(rawBuf);
    return output.toString('base64');
  });

  const pyScript = `
import sys, json, base64, io, zipfile, xml.etree.ElementTree as ET
items = json.loads(sys.stdin.read())
assert len(items) == 25
for idx, b64 in enumerate(items):
    raw = base64.b64decode(b64)
    with zipfile.ZipFile(io.BytesIO(raw), 'r') as zf:
        assert zf.testzip() is None, f"CRC fail at {idx}"
        for name in zf.namelist():
            root = ET.fromstring(zf.read(name))
            assert root is not None
print("BATCH_25_XLSX_OK")
`;
  const out = execFileSync('python3', ['-c', pyScript], {
    input: JSON.stringify(scrubbedB64List),
    encoding: 'utf8',
  });
  assert.ok(out.includes('BATCH_25_XLSX_OK'));
});

// 13. RFC-5322 + MIME .eml scrubber preserves Message-ID, boundaries, quoted threads & HTML parts
test('13. RFC-5322 + MIME .eml scrubber preserves headers, MIME boundaries, and quoted threads', () => {
  const raw = readFileSync(join(ROOT, 'samples', 'support-thread.eml'), 'utf8');
  const res = scrubEml(raw);
  assert.equal(validateDocument('eml', raw, res.output).valid, true);
  assert.ok(res.output.includes('Message-ID: <sample.thread.20261229@relay.custom-home.invalid>'));
  assert.ok(res.output.includes('boundary="----=_SampleBoundary_20261229"'));
  assert.ok(res.output.includes('------=_SampleBoundary_20261229--'));
  assert.ok(res.output.includes('> Customer mobile [REDACTED:CN_MOBILE#'));
  assert.ok(res.output.includes('>> Original PO ref: PO-20261229-9041 (part_no 6901234567892)'));
  assert.ok(res.output.includes('BOM-13877665544'));
  assert.ok(res.output.includes('SKU-6222021001123456'));
  assert.ok(res.output.includes('@redacted.invalid'));
});

// 14. Independent Python 3 email.parser.BytesParser verification of scrubbed .eml sample
test('14. Independent Python 3 email.parser.BytesParser verification of scrubbed .eml sample', () => {
  const pyScript = `
import sys, email
from email import policy
with open(sys.argv[1], 'rb') as f:
    msg = email.message_from_binary_file(f, policy=policy.default)
assert msg.is_multipart(), "EML must remain valid multipart"
parts = list(msg.walk())
ctypes = [p.get_content_type() for p in parts]
assert 'text/plain' in ctypes and 'text/html' in ctypes, f"Missing MIME parts: {ctypes}"
assert msg['Message-ID'] == '<sample.thread.20261229@relay.custom-home.invalid>'
assert '@redacted.invalid' in msg['From']
assert '@redacted.invalid' in msg['To']
print("PYTHON_EML_OK")
`;
  const out = execFileSync('python3', ['-c', pyScript, join(ROOT, 'samples', 'scrubbed', 'support-thread.eml')], {
    encoding: 'utf8',
  });
  assert.ok(out.includes('PYTHON_EML_OK'));
});

// 15. .eml binary base64 attachment preserved safely with audit warning
test('15. .eml binary base64 attachment preserved untouched with explicit audit warning', () => {
  const b64 = Buffer.from('%PDF-1.4\n(Binary content)\n%%EOF', 'utf8').toString('base64');
  const eml = [
    'From: Alice <alice@custom-home-ops.example>',
    'To: Bob <bob@dealer-portal.example>',
    'Message-ID: <att.test@relay.invalid>',
    'Subject: Attachment',
    'MIME-Version: 1.0',
    'Content-Type: multipart/mixed; boundary="B_ATT"',
    '',
    '--B_ATT',
    'Content-Type: text/plain',
    '',
    'Attached PDF.',
    '--B_ATT',
    'Content-Type: application/pdf; name="doc.pdf"',
    'Content-Transfer-Encoding: base64',
    '',
    b64,
    '--B_ATT--',
    '',
  ].join('\r\n');

  const res = scrubEml(eml);
  assert.equal(validateDocument('eml', eml, res.output).valid, true);
  assert.ok(res.output.includes(b64));
  assert.equal(res.warnings.length, 1);
  assert.equal(res.warnings[0].code, 'SKIPPED_BINARY_BASE64_ATTACHMENT');
});

// 16. Markdown GFM pipe table scrubber preserves columns, alignment rows, escaped pipes & BOM cols
test('16. Markdown GFM pipe table preserves column count, alignment row, escaped pipes, and BOM columns', () => {
  const raw = readFileSync(join(ROOT, 'samples', 'handover-table.md'), 'utf8');
  const res = scrubMarkdownTable(raw);
  assert.equal(validateDocument('markdown_html', raw, res.output).valid, true);
  assert.ok(res.output.includes('| :--- | :--- | ---: | :--- | :--- | :--- |'));
  assert.ok(res.output.includes('Oak panel \\| Batch A'));
  assert.ok(res.output.includes('BOM-13855667788'));
  assert.ok(res.output.includes('6901234567892'));
  assert.ok(res.output.includes('04012345678901'));
});

// 17. HTML table scrubber preserves DOM tags, attributes, XML well-formedness & BOM columns
test('17. HTML <table> scrubber preserves DOM structure, attributes, and BOM/UDI columns', () => {
  const raw = readFileSync(join(ROOT, 'samples', 'handover-table.md'), 'utf8');
  const res = scrubMarkdownTable(raw);
  const tblMatch = /<table\b[^>]*>[\s\S]*?<\/table>/i.exec(res.output);
  assert.ok(tblMatch);
  assert.equal(checkXmlWellFormed(tblMatch[0]).valid, true);
  assert.ok(tblMatch[0].includes('class="settlement-table"'));
  assert.ok(tblMatch[0].includes('UDI-01069123456789'));
  assert.ok(tblMatch[0].includes('13800009999')); // preserved in part_no column!
  assert.ok(tblMatch[0].includes('[REDACTED:EMAIL#'));
  assert.ok(tblMatch[0].includes('[REDACTED:IBAN#'));
});

// 18. OCR-noisy text scrubber recovers line wraps, O->0, l/I->1, ZWSP, and spaced emails
test('18. OCR-noisy text scrubber handles line-wraps, O/l/I confusions, ZWSP, and spaced emails while preserving BOM/SKU', () => {
  const rng = createRng(DEFAULT_SEED + 18);
  const mob = genCnMobile(rng, false).canonical;
  const iban = genIban(rng, true).rendered;
  const noisyMob = `${mob.slice(0, 3)}-${mob.slice(3, 7).replace(/0/g, 'O').replace(/1/g, 'l')}-\n${mob.slice(7)}`;
  const noisyIban = `${iban.slice(0, 9)}\n${iban.slice(10)}`;
  const ocr = `BOM: BOM-13890123456\nPHONE: ${noisyMob}\nIBAN: ${noisyIban}\nMAIL: ops.user @ meddev-service.example\n`;

  const res = scrubOcrText(ocr);
  assert.equal(res.findings.length, 3);
  assert.ok(res.output.includes('BOM-13890123456'));
  assert.ok(res.output.includes('[REDACTED:CN_MOBILE#'));
  assert.ok(res.output.includes('[REDACTED:IBAN#'));
  assert.ok(res.output.includes('[REDACTED:EMAIL#'));
});

// 19. Severe >3-character-drop OCR is honestly not hallucinated
test('19. Severely degraded OCR (>3 char drop) intentionally avoids guessing', () => {
  const res = scrubOcrText('CONTACT MOBILE: 138???5678\nBOM: BOM-13890123456');
  assert.equal(res.findings.length, 0);
  assert.ok(res.output.includes('BOM-13890123456'));
});

// 20. All 6 sample files and scrubbed outputs exist and pass strict structural validation
test('20. All 6 enterprise sample files and scrubbed outputs pass structural validation', () => {
  const pairs = [
    ['orders-bom.csv', 'csv', false],
    ['api-tickets.ndjson', 'ndjson', false],
    ['distributor-export.xlsx', 'xlsx', true],
    ['support-thread.eml', 'eml', false],
    ['handover-table.md', 'markdown_html', false],
    ['scanned-invoice-ocr.txt', 'ocr_text', false],
  ];
  for (const [file, fmt, isBin] of pairs) {
    const raw = isBin ? readFileSync(join(ROOT, 'samples', file)) : readFileSync(join(ROOT, 'samples', file), 'utf8');
    const scr = isBin ? readFileSync(join(ROOT, 'samples', 'scrubbed', file)) : readFileSync(join(ROOT, 'samples', 'scrubbed', file), 'utf8');
    const v = validateDocument(fmt, raw, scr);
    assert.equal(v.valid, true, `Sample validation failed for ${file}: ${v.error}`);
  }
});

// 21. Corpus manifest integrity: 5,000 docs (4,200 PII + 800 hard-neg), seed=2026122908
test('21. Corpus manifest verifies exact 5,000 docs (4,200 PII + 800 hard-negative) and seed=2026122908', () => {
  const manifest = JSON.parse(readFileSync(join(ROOT, 'corpus', 'flg15-corpus-manifest.json'), 'utf8'));
  assert.equal(manifest.benchmark_id, 'FLG-15');
  assert.equal(manifest.seed, 2026122908);
  assert.equal(manifest.total_documents, 5000);
  assert.equal(manifest.pii_bearing_documents, 4200);
  assert.equal(manifest.hard_negative_documents, 800);
  assert.equal(Object.keys(manifest.formats).length, 6);
  assert.match(manifest.corpus_combined_sha256, /^[0-9a-f]{64}$/);
});

// 22. Benchmark results & format-metrics.csv verify 100% structural validity and 0% hard-neg FP
test('22. Benchmark results verify 100.0% structural validity, 0.0% hard-neg FP, 100% BOM preservation, and >=99.5% F1', () => {
  const res = JSON.parse(readFileSync(join(ROOT, 'results', 'flg15-benchmark-results.json'), 'utf8'));
  const base = res.systems.raw_regex_text_replace.overall;
  const nx = res.systems.nexusclaw_format_preserving_gateway.overall;

  assert.equal(nx.structural_validity_pct, 100);
  assert.equal(nx.structural_valid_docs, 5000);
  assert.equal(nx.hard_negative_fp_pct, 0);
  assert.equal(nx.bom_preservation_pct, 100);
  assert.ok(nx.f1_pct >= 99.5, `Expected F1 >= 99.5%, got ${nx.f1_pct}%`);
  assert.ok(nx.structural_validity_pct > base.structural_validity_pct + 40);
  assert.ok(nx.f1_pct > base.f1_pct + 30);

  const csvLines = readFileSync(join(ROOT, 'results', 'format-metrics.csv'), 'utf8').trim().split('\n');
  assert.equal(csvLines.length, 15); // 1 header + 7 baseline rows + 7 nexusclaw rows
});

// 23. Honest Residual Failure Audit contains >= 18 documented boundary cases including all key categories
test('23. Residual failure audit documents >= 18 honest boundary cases with key edge categories', () => {
  const audit = JSON.parse(readFileSync(join(ROOT, 'results', 'residual-failure-audit.json'), 'utf8'));
  assert.ok(audit.total_documented_boundary_cases >= 18);
  assert.equal(audit.boundary_cases.length, audit.total_documented_boundary_cases);
  const categories = new Set(audit.boundary_cases.map((c) => c.category));
  for (const required of [
    'ocr_severe_char_drop',
    'rasterized_image_only_pdf',
    'encrypted_ooxml_xlsx',
    'eml_base64_binary_attachment',
    'colloquial_phonetic_dictation',
  ]) {
    assert.ok(categories.has(required), `Missing required residual category: ${required}`);
  }
});

// 24. All 3 SVG charts are well-formed XML (verified via Python ElementTree) and contain 0 CJK
test('24. All 3 SVG charts pass XML ElementTree parsing and contain 0 CJK characters', () => {
  const chartFiles = [
    join(ROOT, 'charts', 'flg15-syntax-validity-and-f1.svg'),
    join(ROOT, 'charts', 'flg15-per-format-comparison.svg'),
    join(ROOT, 'charts', 'flg15-throughput-latency.svg'),
  ];
  const cjkRe = /[\u4e00-\u9fff\u3040-\u30ff\uac00-\ud7af]/;
  for (const f of chartFiles) {
    const svg = readFileSync(f, 'utf8');
    assert.equal(checkXmlWellFormed(svg).valid, true, `SVG malformed: ${f}`);
    assert.equal(cjkRe.test(svg), false, `Stray CJK detected in SVG: ${f}`);
  }
  const pyOut = execFileSync(
    'python3',
    ['-c', 'import sys, xml.etree.ElementTree as ET\nfor p in sys.argv[1:]: ET.parse(p)\nprint("SVG_ET_OK")', ...chartFiles],
    { encoding: 'utf8' }
  );
  assert.ok(pyOut.includes('SVG_ET_OK'));
});

// 25. Strict Pure-English locale isolation (0 CJK in README.md, EN report, HF/Zenodo cards, SVGs)
test('25. Pure-English deliverables contain ZERO CJK characters', () => {
  const enOnlyFiles = [
    join(ROOT, 'README.md'),
    join(ROOT, 'reports', 'flg15-multimodal-redaction-en.md'),
    join(ROOT, 'dataset-cards', 'huggingface-dataset-card.md'),
    join(ROOT, 'dataset-cards', 'zenodo-metadata.json'),
    join(ROOT, 'charts', 'flg15-syntax-validity-and-f1.svg'),
    join(ROOT, 'charts', 'flg15-per-format-comparison.svg'),
    join(ROOT, 'charts', 'flg15-throughput-latency.svg'),
  ];
  const cjkRe = /[\u4e00-\u9fff\u3040-\u30ff\uac00-\ud7af]/;
  for (const f of enOnlyFiles) {
    const content = readFileSync(f, 'utf8');
    const match = cjkRe.exec(content);
    assert.equal(match, null, `Found stray CJK "${match?.[0]}" in EN-only file: ${f}`);
  }
});

// 26. Zenodo metadata valid JSON & ZH report includes honest boundaries + Dify/Coze/n8n POC callout
test('26. Dataset cards valid and ZH report includes objective Dify/Coze/n8n applicability callout', () => {
  const zenodo = JSON.parse(readFileSync(join(ROOT, 'dataset-cards', 'zenodo-metadata.json'), 'utf8'));
  assert.equal(zenodo.metadata.license, 'apache-2.0');
  assert.equal(zenodo.metadata.publication_date, '2026-12-29');

  const zhReport = readFileSync(join(ROOT, 'reports', 'flg15-multimodal-redaction-zh.md'), 'utf8');
  assert.ok(zhReport.includes('Dify'));
  assert.ok(zhReport.includes('Coze'));
  assert.ok(zhReport.includes('n8n'));
  assert.ok(zhReport.includes('某头部定制家居企业'));
  assert.ok(zhReport.includes('某医疗设备企业'));
});

// 27. Global compliance redline scan across ALL files in Module 49
test('27. Zero customer name leaks, zero domestic banned words, and zero hype clichés across all files', () => {
  const bannedCustomer = ['\u68a6\u5929', '\u84dd\u5929\u533b\u7597', '\u6781\u5fae'];
  const bannedDomestic = [
    '\u653f\u5e9c', '\u653f\u52a1', '\u653f\u4f01', '\u592e\u56fd\u4f01', '\u4fe1\u521b',
    ['/zh', 'government-cloud'].join('/'),
  ];
  const bannedHype = [
    '\u5168\u7403\u9886\u5148', '\u884c\u4e1a\u7b2c\u4e00', '\u4e16\u754c\u7b2c\u4e00',
    ['100%', '\u5b89\u5168'].join(''), '\u7edd\u5bf9\u5b89\u5168', ['10\u500d', '\u964d\u672c'].join(''),
    ['best in', ' the world'].join(''), ['100%', ' guaranteed'].join(''),
    '\u552f\u4e00', '\u6700\u5f3a', '\u98a0\u8986',
  ];
  const allBanned = [...bannedCustomer, ...bannedDomestic, ...bannedHype];
  const files = walkFiles(ROOT).filter((f) => !f.endsWith('.xlsx'));

  for (const f of files) {
    const content = readFileSync(f, 'utf8');
    const lower = content.toLowerCase();
    for (const term of allBanned) {
      assert.equal(
        lower.includes(term.toLowerCase()),
        false,
        `Compliance redline hit "${term}" in ${f}`
      );
    }
  }
});

// 28. 100% zero external runtime dependencies verification
test('28. Zero external runtime dependencies in package.json and all src/ + scripts/ imports', () => {
  const pkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'));
  assert.equal(pkg.dependencies, undefined);
  assert.equal(pkg.devDependencies, undefined);

  const codeFiles = [...walkFiles(join(ROOT, 'src')), ...walkFiles(join(ROOT, 'scripts'))];
  const importRe = /from\s+['"]([^'"]+)['"]/g;
  for (const f of codeFiles) {
    const src = readFileSync(f, 'utf8');
    for (const m of src.matchAll(importRe)) {
      const spec = m[1];
      const allowed = spec.startsWith('node:') || spec.startsWith('./') || spec.startsWith('../');
      assert.equal(allowed, true, `External runtime import "${spec}" disallowed in ${f}`);
    }
  }
});

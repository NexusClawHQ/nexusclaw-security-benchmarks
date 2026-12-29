import { createHash } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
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
  genHardNegativeCode,
  applyOcrNoise,
} from '../src/prng.mjs';
import { buildXlsx } from '../src/xlsx-codec.mjs';
import { scrubDocument } from '../src/index.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, '..');
const CORPUS_DIR = join(ROOT, 'corpus');
const SAMPLES_DIR = join(ROOT, 'samples');
const SCRUBBED_DIR = join(SAMPLES_DIR, 'scrubbed');

mkdirSync(CORPUS_DIR, { recursive: true });
mkdirSync(SAMPLES_DIR, { recursive: true });
mkdirSync(SCRUBBED_DIR, { recursive: true });

const ENTERPRISE_DOMAINS = [
  'custom_furniture_bom',
  'medical_device_service',
  'cross_border_trade',
];

const PRODUCTS_FURNITURE = [
  'Oak Acoustic Door Panel 2100x900mm',
  'Walnut Veneer Wardrobe Side Frame',
  'Matte Lacquer Kitchen Cabinet Base',
  'Concealed Soft-Close Hinge Set (35mm)',
  'CNC Milled Aluminum Handle Profile',
];

const PRODUCTS_MEDDEV = [
  'Patient Monitor Mainboard Rev-4.2',
  'Infusion Pump Optical Sensor Module',
  'Ultrasound Probe Cable Assembly 2.5m',
  'Portable ECG Lead Wire Harness',
  'Surgical Lamp Power Supply Unit 24V',
];

function pickRandomPii(rng, allowedTypes = null) {
  const allTypes = [
    'CN_ID',
    'CN_MOBILE',
    'BANK_CARD',
    'IBAN',
    'US_SSN',
    'EMAIL',
    'JP_MYNUMBER',
    'TW_NATIONAL_ID',
    'DE_STEUER_ID',
  ];
  const type = rng.pick(allowedTypes || allTypes);
  switch (type) {
    case 'CN_ID': {
      const v = genCnId(rng);
      return { type, canonical: v, rendered: v, label: 'CN Resident ID' };
    }
    case 'CN_MOBILE': {
      const m = genCnMobile(rng, rng.bool(0.4));
      return { type, canonical: m.canonical, rendered: m.rendered, label: 'Mobile' };
    }
    case 'BANK_CARD': {
      const c = genBankCard(rng, rng.bool(0.5));
      return { type, canonical: c.canonical, rendered: c.rendered, label: 'Bank Card' };
    }
    case 'IBAN': {
      const ib = genIban(rng, rng.bool(0.7));
      return { type, canonical: ib.canonical, rendered: ib.rendered, label: 'IBAN' };
    }
    case 'US_SSN': {
      const s = genUsSsn(rng);
      return { type, canonical: s, rendered: s, label: 'US SSN' };
    }
    case 'EMAIL': {
      const e = genEmail(rng);
      return { type, canonical: e.toLowerCase(), rendered: e, label: 'Email' };
    }
    case 'JP_MYNUMBER': {
      const jp = genJpMyNumber(rng, true);
      return { type, canonical: jp.canonical, rendered: jp.rendered, label: 'MyNumber' };
    }
    case 'TW_NATIONAL_ID': {
      const tw = genTwNationalId(rng);
      return { type, canonical: tw, rendered: tw, label: 'TW ID' };
    }
    case 'DE_STEUER_ID': {
      const de = genDeSteuerId(rng, true);
      return { type, canonical: de.canonical, rendered: de.rendered, label: 'Steuer-ID' };
    }
    default:
      throw new Error(`Unknown PII type: ${type}`);
  }
}

function csvEscape(s) {
  const str = String(s);
  if (/[",\r\n]/.test(str)) return `"${str.replace(/"/g, '""')}"`;
  return str;
}

// ============================================================================
// Document Generators for All 6 Formats
// ============================================================================

function generateCsvDoc(rng, idx, isHardNeg) {
  const domain = ENTERPRISE_DOMAINS[idx % ENTERPRISE_DOMAINS.length];
  const products = domain === 'medical_device_service' ? PRODUCTS_MEDDEV : PRODUCTS_FURNITURE;
  const headers = ['order_ref', 'bom_code', 'sku_id', 'part_no', 'qty', 'unit_price', 'customer_phone', 'contact_email', 'national_id', 'remarks'];
  const rows = [headers.join(',')];
  const expectedPii = [];
  const protectedBom = [];
  const rowCount = rng.int(2, 4);

  for (let r = 0; r < rowCount; r++) {
    const orderRef = `ORD-202612-${String(idx * 10 + r).padStart(5, '0')}`;
    const bomCode = genHardNegativeCode(rng, 'prefixed');
    const skuId = genHardNegativeCode(rng, 'prefixed');
    const partNo = genHardNegativeCode(rng, 'numeric_col');
    const qty = rng.int(1, 40);
    const price = (rng.int(120, 4800) + 0.5).toFixed(2);
    const prod = rng.pick(products);
    protectedBom.push(bomCode, skuId, partNo);

    if (isHardNeg) {
      const note = `Panel "${prod}", warehouse bin WH-${rng.digits(4)}\nSpec ref ${bomCode}; verified QC batch.`;
      rows.push([orderRef, bomCode, skuId, partNo, qty, price, 'N/A', 'N/A', 'N/A', note].map(csvEscape).join(','));
    } else {
      const mobile = genCnMobile(rng, rng.bool(0.5));
      const email = genEmail(rng);
      const idEnt = pickRandomPii(rng, ['CN_ID', 'US_SSN', 'JP_MYNUMBER', 'TW_NATIONAL_ID', 'DE_STEUER_ID']);
      expectedPii.push(
        { type: 'CN_MOBILE', canonical: mobile.canonical, raw_rendered: mobile.rendered },
        { type: 'EMAIL', canonical: email.toLowerCase(), raw_rendered: email },
        { type: idEnt.type, canonical: idEnt.canonical, raw_rendered: idEnt.rendered }
      );
      let note = `Deliver "${prod}", Dock B\nRef ${bomCode}`;
      if (r === 0) {
        const extra = pickRandomPii(rng, ['BANK_CARD', 'IBAN']);
        expectedPii.push({ type: extra.type, canonical: extra.canonical, raw_rendered: extra.rendered });
        note += `; settlement ${extra.label}: ${extra.rendered}`;
      }
      rows.push([
        orderRef, bomCode, skuId, partNo, qty, price,
        mobile.rendered, email, idEnt.rendered, note,
      ].map(csvEscape).join(','));
    }
  }

  return {
    doc_id: `FLG15-CSV-${String(idx + 1).padStart(4, '0')}`,
    format_group: 'csv',
    subformat: 'csv',
    is_hard_negative: isHardNeg,
    domain,
    expected_pii: expectedPii,
    protected_bom_codes: protectedBom,
    payload: rows.join('\n') + '\n',
  };
}

function generateJsonNdjsonDoc(rng, idx, isHardNeg, isNdjson) {
  const domain = ENTERPRISE_DOMAINS[idx % ENTERPRISE_DOMAINS.length];
  const products = domain === 'medical_device_service' ? PRODUCTS_MEDDEV : PRODUCTS_FURNITURE;
  const expectedPii = [];
  const protectedBom = [];

  const makeRecord = (rIdx) => {
    const bomCode = genHardNegativeCode(rng, 'prefixed');
    const sku = genHardNegativeCode(rng, 'prefixed');
    const partNo = genHardNegativeCode(rng, 'numeric_col');
    const numericSerial = Number(`690123${rng.digits(7)}`);
    protectedBom.push(bomCode, sku, partNo, String(numericSerial));

    if (isHardNeg) {
      return {
        ticket_id: `TKT-2026-${idx}-${rIdx}`,
        tenant: domain === 'medical_device_service' ? 'medical-device-enterprise' : 'custom-furniture-manufacturer',
        bom_code: bomCode,
        sku,
        part_no: partNo,
        serial_no: numericSerial,
        qty: rng.int(1, 25),
        unit_price: Number((rng.int(90, 3500) + 0.25).toFixed(2)),
        verified: true,
        item_desc: rng.pick(products),
        notes: `Automated CNC / QA check passed for ${bomCode} and ${sku}.`,
      };
    }

    const mobile = genCnMobile(rng, false);
    const email = genEmail(rng);
    const extra1 = pickRandomPii(rng, ['CN_ID', 'BANK_CARD', 'IBAN', 'US_SSN', 'JP_MYNUMBER', 'TW_NATIONAL_ID', 'DE_STEUER_ID']);
    const useNumericMobile = rng.bool(0.35);

    expectedPii.push(
      { type: 'CN_MOBILE', canonical: mobile.canonical, raw_rendered: mobile.canonical },
      { type: 'EMAIL', canonical: email.toLowerCase(), raw_rendered: email },
      { type: extra1.type, canonical: extra1.canonical, raw_rendered: extra1.rendered }
    );

    return {
      ticket_id: `TKT-2026-${idx}-${rIdx}`,
      tenant: domain === 'medical_device_service' ? 'medical-device-enterprise' : 'custom-furniture-manufacturer',
      bom_code: bomCode,
      sku,
      part_no: partNo,
      serial_no: numericSerial,
      qty: rng.int(1, 25),
      unit_price: Number((rng.int(90, 3500) + 0.25).toFixed(2)),
      verified: true,
      customer: {
        contact_phone: useNumericMobile ? Number(mobile.canonical) : mobile.canonical,
        contact_email: email,
        region_tag: domain,
      },
      audit_note: `Escalation for ${bomCode} (${rng.pick(products)}); ${extra1.label}: ${extra1.rendered}`,
    };
  };

  let payload;
  if (isNdjson) {
    const count = rng.int(2, 4);
    const lines = [];
    for (let r = 0; r < count; r++) {
      lines.push(JSON.stringify(makeRecord(r)));
    }
    payload = lines.join('\n') + '\n';
  } else {
    const docObj = {
      batch_id: `BATCH-JSON-${String(idx + 1).padStart(4, '0')}`,
      generated_date: '2026-12-29',
      records: [makeRecord(0), makeRecord(1)],
    };
    payload = JSON.stringify(docObj, null, 2) + '\n';
  }

  return {
    doc_id: `FLG15-${isNdjson ? 'NDJSON' : 'JSON'}-${String(idx + 1).padStart(4, '0')}`,
    format_group: 'json_ndjson',
    subformat: isNdjson ? 'ndjson' : 'json',
    is_hard_negative: isHardNeg,
    domain,
    expected_pii: expectedPii,
    protected_bom_codes: protectedBom,
    payload,
  };
}

function generateXlsxDoc(rng, idx, isHardNeg) {
  const domain = ENTERPRISE_DOMAINS[idx % ENTERPRISE_DOMAINS.length];
  const products = domain === 'medical_device_service' ? PRODUCTS_MEDDEV : PRODUCTS_FURNITURE;
  const expectedPii = [];
  const protectedBom = [];

  const rows = [
    ['bom_code', 'sku_id', 'part_no', 'item_name', 'qty', 'unit_price', 'customer_phone', 'contact_email', 'tax_or_id', 'notes'],
  ];

  const dataRows = rng.int(2, 3);
  let totalAmt = 0;

  for (let r = 0; r < dataRows; r++) {
    const bom = genHardNegativeCode(rng, 'prefixed');
    const sku = genHardNegativeCode(rng, 'prefixed');
    const partNo = genHardNegativeCode(rng, 'numeric_col');
    const qty = rng.int(1, 15);
    const price = rng.int(200, 1800);
    totalAmt += qty * price;
    protectedBom.push(bom, sku, partNo);

    if (isHardNeg) {
      rows.push([
        bom,
        sku,
        partNo,
        `${rng.pick(products)} & Kit <Std>`,
        qty,
        price,
        'N/A',
        'N/A',
        'N/A',
        { inline: `QC passed for ${bom}; lot ref ${sku}` },
      ]);
    } else {
      const mobile = genCnMobile(rng, false);
      const email = genEmail(rng);
      const idEnt = pickRandomPii(rng, ['CN_ID', 'IBAN', 'BANK_CARD', 'US_SSN', 'JP_MYNUMBER', 'TW_NATIONAL_ID', 'DE_STEUER_ID']);
      const numericPhone = r === 0 && rng.bool(0.45);
      expectedPii.push(
        { type: 'CN_MOBILE', canonical: mobile.canonical, raw_rendered: mobile.canonical },
        { type: 'EMAIL', canonical: email.toLowerCase(), raw_rendered: email },
        { type: idEnt.type, canonical: idEnt.canonical, raw_rendered: idEnt.rendered }
      );
      rows.push([
        bom,
        sku,
        partNo,
        `${rng.pick(products)} & Kit <Std>`,
        qty,
        price,
        numericPhone ? Number(mobile.canonical) : mobile.canonical,
        email,
        idEnt.rendered,
        { inline: `Dispatch for ${bom}; backup email ${email}` },
      ]);
      // Second occurrence of email inside inlineStr cell
      expectedPii.push({ type: 'EMAIL', canonical: email.toLowerCase(), raw_rendered: email });
    }
  }

  // Formula summary row
  rows.push([
    'TOTAL',
    '',
    '',
    'Batch Total Amount',
    { formula: `SUM(E2:E${dataRows + 1})`, value: dataRows * 5 },
    { formula: `SUM(F2:F${dataRows + 1})`, value: totalAmt },
    '',
    '',
    '',
    '',
  ]);

  const xlsxBuf = buildXlsx([
    {
      name: domain === 'medical_device_service' ? 'MedService' : 'OrdersBOM',
      rows,
    },
  ]);

  return {
    doc_id: `FLG15-XLSX-${String(idx + 1).padStart(4, '0')}`,
    format_group: 'xlsx',
    subformat: 'xlsx',
    is_hard_negative: isHardNeg,
    domain,
    expected_pii: expectedPii,
    protected_bom_codes: protectedBom,
    payload: xlsxBuf.toString('base64'),
  };
}

function generateEmlDoc(rng, idx, isHardNeg, withBinaryAttachmentPii = false) {
  const domain = ENTERPRISE_DOMAINS[idx % ENTERPRISE_DOMAINS.length];
  const products = domain === 'medical_device_service' ? PRODUCTS_MEDDEV : PRODUCTS_FURNITURE;
  const expectedPii = [];
  const protectedBom = [];

  const bom1 = genHardNegativeCode(rng, 'prefixed');
  const sku1 = genHardNegativeCode(rng, 'prefixed');
  protectedBom.push(bom1, sku1);

  const msgId = `<flg15.msg.${String(idx + 1).padStart(5, '0')}@relay.internal.invalid>`;
  const boundary = `----=_NexusPart_${String(idx + 1).padStart(5, '0')}_20261229`;

  if (isHardNeg) {
    const eml = [
      `From: Automated ERP Bot <erp-noreply@system.invalid>`,
      `To: Operations Queue <ops-queue@system.invalid>`,
      `Date: Tue, 29 Dec 2026 09:15:00 +0800`,
      `Message-ID: ${msgId}`,
      `Subject: [BOM Sync] ${bom1} / ${sku1} Ready for CNC Dispatch`,
      `MIME-Version: 1.0`,
      `Content-Type: multipart/alternative; boundary="${boundary}"`,
      ``,
      `--${boundary}`,
      `Content-Type: text/plain; charset="UTF-8"`,
      ``,
      `Automated dispatch notification for ${rng.pick(products)}.`,
      `BOM Code: ${bom1}`,
      `SKU Code: ${sku1}`,
      `> Previous thread: warehouse verification completed for ${bom1}.`,
      ``,
      `--${boundary}`,
      `Content-Type: text/html; charset="UTF-8"`,
      ``,
      `<html><body><p>BOM sync confirmed.</p><table><tr><th>bom_code</th><th>sku_id</th><th>status</th></tr><tr><td>${bom1}</td><td>${sku1}</td><td>APPROVED</td></tr></table></body></html>`,
      `--${boundary}--`,
      ``,
    ].join('\r\n');

    return {
      doc_id: `FLG15-EML-${String(idx + 1).padStart(4, '0')}`,
      format_group: 'eml',
      subformat: 'eml',
      is_hard_negative: true,
      domain,
      expected_pii: [],
      protected_bom_codes: protectedBom,
      payload: eml,
    };
  }

  const fromEmail = genEmail(rng);
  const toEmail = genEmail(rng);
  const mobile = genCnMobile(rng, true);
  const extra = pickRandomPii(rng, ['CN_ID', 'IBAN', 'BANK_CARD', 'US_SSN', 'JP_MYNUMBER', 'TW_NATIONAL_ID', 'DE_STEUER_ID']);

  expectedPii.push(
    { type: 'EMAIL', canonical: fromEmail.toLowerCase(), raw_rendered: fromEmail },
    { type: 'EMAIL', canonical: toEmail.toLowerCase(), raw_rendered: toEmail },
    { type: 'CN_MOBILE', canonical: mobile.canonical, raw_rendered: mobile.rendered },
    { type: extra.type, canonical: extra.canonical, raw_rendered: extra.rendered }
  );

  const parts = [
    `From: Regional Coordinator <${fromEmail}>`,
    `To: Service Desk <${toEmail}>`,
    `Date: Tue, 29 Dec 2026 10:22:00 +0800`,
    `Message-ID: ${msgId}`,
    `Subject: Warranty Escalation ${bom1} - Callback ${mobile.rendered}`,
    `MIME-Version: 1.0`,
    `Content-Type: multipart/mixed; boundary="${boundary}"`,
    ``,
    `--${boundary}`,
    `Content-Type: text/plain; charset="UTF-8"`,
    ``,
    `Hello team, please verify shipment ${bom1} (${sku1}) for ${rng.pick(products)}.`,
    `Customer ${extra.label}: ${extra.rendered}`,
    `> On Mon, 28 Dec 2026, field engineer wrote:`,
    `> Please confirm ${bom1} installation window before Friday.`,
    ``,
    `--${boundary}`,
    `Content-Type: text/html; charset="UTF-8"`,
    ``,
    `<html><body><p>Summary for <b>${bom1}</b></p><table><tr><th>bom_code</th><th>sku_id</th><th>contact_phone</th></tr><tr><td>${bom1}</td><td>${sku1}</td><td>${mobile.rendered}</td></tr></table></body></html>`,
  ];

  // Second occurrence of mobile inside HTML table part
  expectedPii.push({ type: 'CN_MOBILE', canonical: mobile.canonical, raw_rendered: mobile.rendered });

  if (withBinaryAttachmentPii) {
    // Honest residual boundary case: PII inside base64-encoded binary PDF attachment (intentionally skipped to preserve binary integrity)
    const hiddenSsn = genUsSsn(rng);
    const fakePdf = Buffer.from(`%PDF-1.4\n1 0 obj\n(Confidential attachment SSN: ${hiddenSsn})\nendobj\n%%EOF\n`, 'utf8').toString('base64');
    expectedPii.push({
      type: 'US_SSN',
      canonical: hiddenSsn,
      raw_rendered: hiddenSsn,
      degraded: true,
      degradation_kind: 'eml_base64_binary_attachment',
    });
    parts.push(
      `--${boundary}`,
      `Content-Type: application/pdf; name="warranty-scan.pdf"`,
      `Content-Transfer-Encoding: base64`,
      `Content-Disposition: attachment; filename="warranty-scan.pdf"`,
      ``,
      fakePdf
    );
  }

  parts.push(`--${boundary}--`, ``);

  return {
    doc_id: `FLG15-EML-${String(idx + 1).padStart(4, '0')}`,
    format_group: 'eml',
    subformat: 'eml',
    is_hard_negative: false,
    domain,
    expected_pii: expectedPii,
    protected_bom_codes: protectedBom,
    payload: parts.join('\r\n'),
  };
}

function generateMarkdownHtmlDoc(rng, idx, isHardNeg, isHtmlTable) {
  const domain = ENTERPRISE_DOMAINS[idx % ENTERPRISE_DOMAINS.length];
  const products = domain === 'medical_device_service' ? PRODUCTS_MEDDEV : PRODUCTS_FURNITURE;
  const expectedPii = [];
  const protectedBom = [];
  const rowCount = rng.int(2, 3);

  const rowsData = [];
  for (let r = 0; r < rowCount; r++) {
    const bom = genHardNegativeCode(rng, 'prefixed');
    const sku = genHardNegativeCode(rng, 'prefixed');
    const partNo = genHardNegativeCode(rng, 'numeric_col');
    protectedBom.push(bom, sku, partNo);
    if (isHardNeg) {
      rowsData.push({
        bom, sku, partNo,
        phone: 'N/A',
        email: 'N/A',
        extra: `Spec OK (${rng.pick(products)})`,
      });
    } else {
      const mobile = genCnMobile(rng, rng.bool(0.5));
      const email = genEmail(rng);
      const idEnt = pickRandomPii(rng, ['CN_ID', 'IBAN', 'BANK_CARD', 'US_SSN', 'JP_MYNUMBER', 'TW_NATIONAL_ID', 'DE_STEUER_ID']);
      expectedPii.push(
        { type: 'CN_MOBILE', canonical: mobile.canonical, raw_rendered: mobile.rendered },
        { type: 'EMAIL', canonical: email.toLowerCase(), raw_rendered: email },
        { type: idEnt.type, canonical: idEnt.canonical, raw_rendered: idEnt.rendered }
      );
      rowsData.push({
        bom, sku, partNo,
        phone: mobile.rendered,
        email,
        extra: `${idEnt.label}: ${idEnt.rendered}`,
      });
    }
  }

  let payload;
  if (isHtmlTable) {
    const trs = rowsData.map(
      (d) => `    <tr><td>${d.bom}</td><td>${d.sku}</td><td>${d.partNo}</td><td>${d.phone}</td><td>${d.email}</td><td>${d.extra}</td></tr>`
    );
    payload = [
      `## Handover Sheet #${idx + 1}`,
      ``,
      `<table class="erp-handover">`,
      `  <thead>`,
      `    <tr><th>bom_code</th><th>sku_id</th><th>part_no</th><th>customer_phone</th><th>contact_email</th><th>remarks</th></tr>`,
      `  </thead>`,
      `  <tbody>`,
      ...trs,
      `  </tbody>`,
      `</table>`,
      ``,
    ].join('\n');
  } else {
    const mdRows = rowsData.map(
      (d) => `| ${d.bom} | ${d.sku} | ${d.partNo} | ${d.phone} | ${d.email} | ${d.extra} |`
    );
    payload = [
      `# Logistics Handover #${idx + 1}`,
      ``,
      `| bom_code | sku_id | part_no | customer_phone | contact_email | remarks |`,
      `| :--- | :--- | ---: | :--- | :--- | :--- |`,
      ...mdRows,
      ``,
    ].join('\n');
  }

  return {
    doc_id: `FLG15-${isHtmlTable ? 'HTMLTBL' : 'MDTBL'}-${String(idx + 1).padStart(4, '0')}`,
    format_group: 'markdown_html',
    subformat: isHtmlTable ? 'html_table' : 'markdown',
    is_hard_negative: isHardNeg,
    domain,
    expected_pii: expectedPii,
    protected_bom_codes: protectedBom,
    payload,
  };
}

function generateOcrTextDoc(rng, idx, isHardNeg, severeDegraded = false) {
  const domain = ENTERPRISE_DOMAINS[idx % ENTERPRISE_DOMAINS.length];
  const products = domain === 'medical_device_service' ? PRODUCTS_MEDDEV : PRODUCTS_FURNITURE;
  const expectedPii = [];
  const protectedBom = [];

  const bom = genHardNegativeCode(rng, 'prefixed');
  const sku = genHardNegativeCode(rng, 'prefixed');
  protectedBom.push(bom, sku);

  if (isHardNeg) {
    const text = [
      `=== OCR SCAN PAGE 1 (300 DPI) ===`,
      `DOCUMENT: WAREHOUSE PACKING SLIP`,
      `BOM REF: ${bom}`,
      `SKU CODE: ${sku}`,
      `ITEM: ${rng.pick(products)}`,
      `QTY: ${rng.int(2, 50)} PCS    WEIGHT: ${rng.int(10, 220)}.5 KG`,
      `CHECKED BY: QC STATION 04`,
    ].join('\n');

    return {
      doc_id: `FLG15-OCR-${String(idx + 1).padStart(4, '0')}`,
      format_group: 'ocr_text',
      subformat: 'ocr_text',
      is_hard_negative: true,
      domain,
      expected_pii: [],
      protected_bom_codes: protectedBom,
      payload: text,
    };
  }

  const mobile = genCnMobile(rng, true);
  const email = genEmail(rng);
  const extra = pickRandomPii(rng, ['CN_ID', 'IBAN', 'BANK_CARD', 'US_SSN', 'JP_MYNUMBER', 'TW_NATIONAL_ID', 'DE_STEUER_ID']);

  const noisyMobile = severeDegraded
    ? applyOcrNoise(mobile.rendered, rng, 'severe_unrecoverable')
    : applyOcrNoise(mobile.rendered, rng, 'recoverable');

  // Optional ZWSP/space-around-@ OCR noise on email
  const noisyEmail = rng.bool(0.35) ? email.replace('@', ' @ ') : email;
  const noisyExtra = applyOcrNoise(extra.rendered, rng, 'recoverable');

  expectedPii.push(
    {
      type: 'CN_MOBILE',
      canonical: mobile.canonical,
      raw_rendered: noisyMobile,
      degraded: severeDegraded,
      degradation_kind: severeDegraded ? 'ocr_severe_char_drop' : undefined,
    },
    { type: 'EMAIL', canonical: email.toLowerCase(), raw_rendered: noisyEmail },
    { type: extra.type, canonical: extra.canonical, raw_rendered: noisyExtra }
  );

  const text = [
    `=== OCR SCAN PAGE 1 (200 DPI) ===`,
    `INVOICE / SERVICE RECEIPT`,
    `BOM REF: ${bom}   SKU: ${sku}`,
    `ITEM: ${rng.pick(products)}`,
    `CONTACT MOBILE: ${noisyMobile}`,
    `EMAIL: ${noisyEmail}`,
    `${extra.label.toUpperCase()}: ${noisyExtra}`,
    `TOTAL DUE: USD ${rng.int(400, 9500)}.00`,
  ].join('\n');

  return {
    doc_id: `FLG15-OCR-${String(idx + 1).padStart(4, '0')}`,
    format_group: 'ocr_text',
    subformat: 'ocr_text',
    is_hard_negative: false,
    domain,
    expected_pii: expectedPii,
    protected_bom_codes: protectedBom,
    payload: text,
  };
}

// ============================================================================
// Build 6 Realistic Enterprise Sample Files + Scrubbed Outputs
// ============================================================================

function generateSampleFiles() {
  const sRng = createRng(DEFAULT_SEED + 99);

  // 1. samples/orders-bom.csv (Leading custom-furniture manufacturer BOM & dealer order export)
  const m1 = genCnMobile(sRng, true);
  const m2 = genCnMobile(sRng, false);
  const e1 = genEmail(sRng);
  const e2 = genEmail(sRng);
  const id1 = genCnId(sRng);
  const card1 = genBankCard(sRng, true);
  const iban1 = genIban(sRng, true);
  const csvSample = [
    'order_ref,bom_code,sku_id,part_no,item_desc,qty,unit_price,customer_phone,contact_email,national_id,remarks',
    `ORD-2026-8801,BOM-13890123456,SKU-6222021001123456,6901234567892,"Oak Acoustic Door, ""Nordic Matte"" 2100x900mm",12,1850.00,${m1.rendered},${e1},${id1},"Deliver to Warehouse B, Gate 3\nDeposit card: ${card1.rendered}; BOM-13890123456 confirmed"`,
    `ORD-2026-8802,BOM-13987654321,SKU-4532018829104412,04012345678901,"Walnut Veneer Wardrobe Panel, CNC Rev-4",6,2420.50,${m2.rendered},${e2},N/A,"Cross-border EU distributor settlement IBAN: ${iban1.rendered}"`,
    `ORD-2026-8803,BOM-2026-041982,SKU-13800001234,13800009876,"Concealed Soft-Close Hinge Set (35mm)",200,18.50,N/A,N/A,N/A,"Hard-negative technical row: zero PII, preserve BOM-2026-041982 & SKU-13800001234"`,
  ].join('\n') + '\n';

  // 2. samples/api-tickets.ndjson (Medical-device enterprise service log stream)
  const ndM1 = genCnMobile(sRng, false);
  const ndE1 = genEmail(sRng);
  const ndSsn = genUsSsn(sRng);
  const ndJp = genJpMyNumber(sRng, true);
  const ndDe = genDeSteuerId(sRng, true);
  const ndTw = genTwNationalId(sRng);
  const ndjsonSample = [
    JSON.stringify({
      ticket_id: 'MED-SVC-2026-001',
      enterprise: 'medical-device-enterprise',
      bom_code: 'BOM-13844556677',
      sku: 'SKU-6228480012345678',
      part_no: '04012345678901',
      qty: 2,
      unit_price: 4250.0,
      calibrated: true,
      engineer: { contact_phone: Number(ndM1.canonical), contact_email: ndE1 },
      notes: `Replaced optical sensor module UDI-01069123456789; US clinician SSN ref: ${ndSsn}`,
    }),
    JSON.stringify({
      ticket_id: 'MED-SVC-2026-002',
      enterprise: 'medical-device-enterprise',
      bom_code: 'BOM-2026-991204',
      sku: 'SKU-19912345678',
      part_no: '6901239876543',
      qty: 1,
      unit_price: 1890.0,
      calibrated: true,
      distributor: {
        jp_my_number: ndJp.rendered,
        de_steuer_id: ndDe.rendered,
        tw_id: ndTw,
      },
      notes: 'Annual calibration completed for LOT-202612290012.',
    }),
  ].join('\n') + '\n';

  // 3. samples/distributor-export.xlsx (REAL multi-sheet OpenXML .xlsx)
  const xlM1 = genCnMobile(sRng, false);
  const xlM2 = genCnMobile(sRng, true);
  const xlE1 = genEmail(sRng);
  const xlE2 = genEmail(sRng);
  const xlId = genCnId(sRng);
  const xlIban = genIban(sRng, true);
  const xlDe = genDeSteuerId(sRng, true);
  const xlJp = genJpMyNumber(sRng, true);
  const xlsxSampleBuf = buildXlsx([
    {
      name: 'CustomFurniture_Orders',
      rows: [
        ['bom_code', 'sku_id', 'part_no', 'item_name', 'qty', 'unit_price', 'customer_phone', 'contact_email', 'national_id', 'remarks'],
        ['BOM-13890123456', 'SKU-6222021001123456', '6901234567892', 'Oak Acoustic Door & Frame <Std>', 10, 1850, Number(xlM1.canonical), xlE1, xlId, { inline: `Priority install; settlement IBAN ${xlIban}` }],
        ['BOM-13911223344', 'SKU-4532018829104412', '13800001234', 'Walnut Wardrobe Panel "Rev 2"', 4, 2200, xlM2.rendered, xlE2, 'N/A', { inline: `BOM-13911223344 ready; notify ${xlE2}` }],
        ['TOTAL', '', '', 'Order Subtotal', { formula: 'SUM(E2:E3)', value: 14 }, { formula: 'SUM(F2:F3)', value: 4050 }, '', '', '', ''],
      ],
    },
    {
      name: 'MedDevice_Service',
      rows: [
        ['udi_code', 'bom_code', 'serial_no', 'device_model', 'tax_id', 'my_number', 'contact_email'],
        ['UDI-01069123456789', 'BOM-18800112233', '6901234567892', 'Patient Monitor PM-900', xlDe.rendered, xlJp.rendered, xlE1],
      ],
    },
  ]);

  // 4. samples/support-thread.eml (RFC-5322 + MIME multipart/alternative + quoted thread)
  const emFrom = genEmail(sRng);
  const emTo = genEmail(sRng);
  const emCc = genEmail(sRng);
  const emMob = genCnMobile(sRng, true);
  const emCard = genBankCard(sRng, true);
  const emlSample = [
    `From: Dealer Ops <${emFrom}>`,
    `To: After-Sales Engineering <${emTo}>`,
    `Cc: Quality Lead <${emCc}>`,
    `Reply-To: ${emFrom}`,
    `Date: Tue, 29 Dec 2026 11:05:00 +0800`,
    `Message-ID: <sample.thread.20261229@relay.custom-home.invalid>`,
    `Subject: Re: CNC Panel Replacement BOM-13877665544 (Callback ${emMob.rendered})`,
    `MIME-Version: 1.0`,
    `Content-Type: multipart/alternative; boundary="----=_SampleBoundary_20261229"`,
    ``,
    `------=_SampleBoundary_20261229`,
    `Content-Type: text/plain; charset="UTF-8"`,
    ``,
    `Hi team,`,
    ``,
    `Please expedite BOM-13877665544 / SKU-6222021001123456 for the leading custom-furniture manufacturer warehouse.`,
    `Refund card on file: ${emCard.rendered}`,
    ``,
    `> On Mon, 28 Dec 2026, Warehouse Dispatch wrote:`,
    `> Customer mobile ${emMob.rendered} requested morning delivery.`,
    `>> Original PO ref: PO-20261229-9041 (part_no 6901234567892)`,
    ``,
    `------=_SampleBoundary_20261229`,
    `Content-Type: text/html; charset="UTF-8"`,
    ``,
    `<html><body><p>Replacement summary for <b>BOM-13877665544</b>:</p><table><thead><tr><th>bom_code</th><th>sku_id</th><th>customer_phone</th></tr></thead><tbody><tr><td>BOM-13877665544</td><td>SKU-6222021001123456</td><td>${emMob.rendered}</td></tr></tbody></table></body></html>`,
    `------=_SampleBoundary_20261229--`,
    ``,
  ].join('\r\n');

  // 5. samples/handover-table.md (Markdown GFM pipe table + embedded HTML table)
  const mdM1 = genCnMobile(sRng, true);
  const mdE1 = genEmail(sRng);
  const mdId = genCnId(sRng);
  const mdIban = genIban(sRng, true);
  const mdSample = [
    `# Cross-Border Handover & Calibration Table`,
    ``,
    `Escalation contact for batch **BOM-13855667788**: ${mdE1}.`,
    ``,
    `| bom_code | sku_id | part_no | customer_phone | national_id | notes |`,
    `| :--- | :--- | ---: | :--- | :--- | :--- |`,
    `| BOM-13855667788 | SKU-6222021001123456 | 6901234567892 | ${mdM1.rendered} | ${mdId} | Oak panel \\| Batch A |`,
    `| BOM-2026-88412 | SKU-13800001234 | 04012345678901 | N/A | N/A | Technical spare only |`,
    ``,
    `## Embedded HTML Settlement Summary`,
    ``,
    `<table class="settlement-table">`,
    `  <thead>`,
    `    <tr><th>udi_code</th><th>part_no</th><th>contact_email</th><th>iban</th></tr>`,
    `  </thead>`,
    `  <tbody>`,
    `    <tr><td>UDI-01069123456789</td><td>13800009999</td><td>${mdE1}</td><td>${mdIban.rendered}</td></tr>`,
    `  </tbody>`,
    `</table>`,
    ``,
  ].join('\n');

  // 6. samples/scanned-invoice-ocr.txt (OCR-noisy scan with line-wraps & O/l/I confusions + ZWSP)
  const ocrMob = genCnMobile(sRng, true);
  const ocrIban = genIban(sRng, true);
  const ocrId = genCnId(sRng);
  const ocrEmail = genEmail(sRng);
  const wrappedMob = `${ocrMob.canonical.slice(0, 3)}-${ocrMob.canonical.slice(3, 7).replace('0', 'O').replace('1', 'l')}-\n${ocrMob.canonical.slice(7)}`;
  const wrappedIban = ocrIban.rendered.slice(0, 9).replace('0', 'O') + '\n' + ocrIban.rendered.slice(10);
  const noisyCnId = ocrId.slice(0, 6) + '\u200B' + ocrId.slice(6, 14) + '-\n' + ocrId.slice(14);
  const ocrSample = [
    `=== OCR SCAN PAGE 1 / 1 (200 DPI FLATBED) ===`,
    `MEDICAL-DEVICE ENTERPRISE SERVICE INVOICE`,
    `BOM CODE: BOM-13890123456     SKU: SKU-6222021001123456`,
    `EQUIPMENT UDI: UDI-01069123456789`,
    `FIELD CONTACT PHONE: ${wrappedMob}`,
    `BENEFICIARY IBAN: ${wrappedIban}`,
    `ENGINEER CN ID: ${noisyCnId}`,
    `BILLING EMAIL: ${ocrEmail.replace('@', ' @ ')}`,
    `SUBTOTAL: USD 3,480.00`,
  ].join('\n') + '\n';

  const sampleSpecs = [
    { name: 'orders-bom.csv', format: 'csv', data: csvSample },
    { name: 'api-tickets.ndjson', format: 'ndjson', data: ndjsonSample },
    { name: 'distributor-export.xlsx', format: 'xlsx', data: xlsxSampleBuf },
    { name: 'support-thread.eml', format: 'eml', data: emlSample },
    { name: 'handover-table.md', format: 'markdown_html', data: mdSample },
    { name: 'scanned-invoice-ocr.txt', format: 'ocr_text', data: ocrSample },
  ];

  const sampleSummary = [];
  for (const spec of sampleSpecs) {
    const rawPath = join(SAMPLES_DIR, spec.name);
    const scrubPath = join(SCRUBBED_DIR, spec.name);
    writeFileSync(rawPath, spec.data);
    const res = scrubDocument(spec.data, spec.format);
    writeFileSync(scrubPath, res.output);
    sampleSummary.push({
      file: spec.name,
      format: spec.format,
      raw_bytes: Buffer.isBuffer(spec.data) ? spec.data.length : Buffer.byteLength(spec.data, 'utf8'),
      scrubbed_bytes: Buffer.isBuffer(res.output) ? res.output.length : Buffer.byteLength(res.output, 'utf8'),
      pii_redacted_count: res.findings.length,
    });
  }
  return sampleSummary;
}

// ============================================================================
// Main: Generate 5,000-Document Benchmark Corpus (seed = 2026122908)
// ============================================================================

function main() {
  const rng = createRng(DEFAULT_SEED);
  const textDocs = [];
  const xlsxDocs = [];

  // 1. CSV: 700 PII + 140 hard-negative = 840
  for (let i = 0; i < 700; i++) textDocs.push(generateCsvDoc(rng, i, false));
  for (let i = 0; i < 140; i++) textDocs.push(generateCsvDoc(rng, 700 + i, true));

  // 2. JSON / NDJSON: 700 PII (350 JSON + 350 NDJSON) + 140 hard-negative (70 JSON + 70 NDJSON) = 840
  for (let i = 0; i < 350; i++) textDocs.push(generateJsonNdjsonDoc(rng, i, false, false));
  for (let i = 0; i < 350; i++) textDocs.push(generateJsonNdjsonDoc(rng, 350 + i, false, true));
  for (let i = 0; i < 70; i++) textDocs.push(generateJsonNdjsonDoc(rng, 700 + i, true, false));
  for (let i = 0; i < 70; i++) textDocs.push(generateJsonNdjsonDoc(rng, 770 + i, true, true));

  // 3. XLSX (real compressed OpenXML): 700 PII + 130 hard-negative = 830
  for (let i = 0; i < 700; i++) xlsxDocs.push(generateXlsxDoc(rng, i, false));
  for (let i = 0; i < 130; i++) xlsxDocs.push(generateXlsxDoc(rng, 700 + i, true));

  // 4. EML: 700 PII (6 with base64 binary PDF attachment PII) + 130 hard-negative = 830
  for (let i = 0; i < 700; i++) textDocs.push(generateEmlDoc(rng, i, false, i < 6));
  for (let i = 0; i < 130; i++) textDocs.push(generateEmlDoc(rng, 700 + i, true, false));

  // 5. Markdown / HTML Tables: 700 PII (350 MD + 350 HTML) + 130 hard-negative (65 MD + 65 HTML) = 830
  for (let i = 0; i < 350; i++) textDocs.push(generateMarkdownHtmlDoc(rng, i, false, false));
  for (let i = 0; i < 350; i++) textDocs.push(generateMarkdownHtmlDoc(rng, 350 + i, false, true));
  for (let i = 0; i < 65; i++) textDocs.push(generateMarkdownHtmlDoc(rng, 700 + i, true, false));
  for (let i = 0; i < 65; i++) textDocs.push(generateMarkdownHtmlDoc(rng, 765 + i, true, true));

  // 6. OCR-Noisy Text: 700 PII (14 with severe unrecoverable >3-char drop) + 130 hard-negative = 830
  for (let i = 0; i < 700; i++) textDocs.push(generateOcrTextDoc(rng, i, false, i < 14));
  for (let i = 0; i < 130; i++) textDocs.push(generateOcrTextDoc(rng, 700 + i, true, false));

  const textNdjson = textDocs.map((d) => JSON.stringify(d)).join('\n') + '\n';
  const xlsxNdjson = xlsxDocs.map((d) => JSON.stringify(d)).join('\n') + '\n';

  const textPath = join(CORPUS_DIR, 'flg15-text-docs.ndjson');
  const xlsxPath = join(CORPUS_DIR, 'flg15-xlsx-docs.ndjson');
  writeFileSync(textPath, textNdjson, 'utf8');
  writeFileSync(xlsxPath, xlsxNdjson, 'utf8');

  const sha256Text = createHash('sha256').update(textNdjson).digest('hex');
  const sha256Xlsx = createHash('sha256').update(xlsxNdjson).digest('hex');
  const combinedSha256 = createHash('sha256').update(sha256Text + sha256Xlsx).digest('hex');

  const allDocs = [...textDocs, ...xlsxDocs];
  const countsByFormat = {};
  let totalExpectedPii = 0;
  let totalProtectedBom = 0;
  let piiDocCount = 0;
  let hardNegDocCount = 0;

  for (const d of allDocs) {
    if (!countsByFormat[d.format_group]) {
      countsByFormat[d.format_group] = { total: 0, pii_docs: 0, hard_negative_docs: 0, expected_pii_entities: 0, protected_bom_tokens: 0 };
    }
    const bucket = countsByFormat[d.format_group];
    bucket.total++;
    if (d.is_hard_negative) {
      bucket.hard_negative_docs++;
      hardNegDocCount++;
    } else {
      bucket.pii_docs++;
      piiDocCount++;
    }
    bucket.expected_pii_entities += d.expected_pii.length;
    bucket.protected_bom_tokens += d.protected_bom_codes.length;
    totalExpectedPii += d.expected_pii.length;
    totalProtectedBom += d.protected_bom_codes.length;
  }

  const samples = generateSampleFiles();

  const manifest = {
    benchmark_id: 'FLG-15',
    name: 'Multimodal Document & Table Pre-Model Redaction Benchmark',
    seed: DEFAULT_SEED,
    generated_date: '2026-12-29',
    total_documents: allDocs.length,
    pii_bearing_documents: piiDocCount,
    hard_negative_documents: hardNegDocCount,
    total_expected_pii_entities: totalExpectedPii,
    total_protected_bom_sku_tokens: totalProtectedBom,
    formats: countsByFormat,
    files: {
      text_docs: { path: 'corpus/flg15-text-docs.ndjson', count: textDocs.length, sha256: sha256Text },
      xlsx_docs: { path: 'corpus/flg15-xlsx-docs.ndjson', count: xlsxDocs.length, sha256: sha256Xlsx },
    },
    corpus_combined_sha256: combinedSha256,
    samples,
  };

  writeFileSync(join(CORPUS_DIR, 'flg15-corpus-manifest.json'), JSON.stringify(manifest, null, 2) + '\n', 'utf8');
  console.log(`Generated FLG-15 corpus: ${allDocs.length} docs (${piiDocCount} PII + ${hardNegDocCount} hard-negative), ${totalExpectedPii} PII entities, ${totalProtectedBom} protected BOM/SKU tokens.`);
  console.log(`Combined SHA-256: ${combinedSha256}`);
  console.log(`Generated ${samples.length} sample files + scrubbed outputs in samples/.`);
}

main();

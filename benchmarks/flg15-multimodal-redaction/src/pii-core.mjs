import { createHash } from 'node:crypto';

/**
 * Technical / BOM / SKU / Industrial identifier prefixes that MUST be preserved
 * and never falsely flagged as PII even when their numeric suffix resembles a phone/card/ID.
 */
export const TECHNICAL_PREFIX_RE = /(?:^|[^A-Za-z0-9])(?:BOM|SKU|PART|PN|LOT|SN|PO|WO|MAT|INV|EQP|CAD|DEV|UDI|GTIN|EAN|UPC|BAR|REF|DOC|ITEM|MODEL|ERP|SAP|MES|PLM|TRACK|BATCH|SERIAL|DRAWING|CNC|CAB|MED|CFG|REV|ORD|SO|DO|DN|ASN|BIN|WH|SKU_ID|BOM_ID|PART_NO|TAG|ASSET|CAL|CERT|BATCH_NO|LOT_NO)[-_:/#]?$/i;

const TECHNICAL_COL_PATTERNS = [
  /^(?:sku|sku_id|sku_code|sku_no|item_sku)$/i,
  /^(?:bom|bom_id|bom_code|bom_no|bom_ref|bill_of_material)$/i,
  /^(?:part|part_id|part_no|part_num|part_number|component_id|component_no|material_code|material_no|mat_code)$/i,
  /^(?:serial|serial_no|serial_num|serial_number|sn|device_sn|unit_sn|equipment_sn|machine_sn)$/i,
  /^(?:lot|lot_id|lot_no|lot_number|batch|batch_id|batch_no|batch_number)$/i,
  /^(?:udi|udi_code|udi_di|udi_pi|gtin|gtin_13|gtin_14|ean|ean_13|upc|barcode|gs1_code)$/i,
  /^(?:drawing_no|drawing_id|cad_no|cad_rev|spec_code|spec_no|model|model_no|model_code|product_code|product_id|item_code|item_no|item_id)$/i,
  /^(?:po_no|po_number|order_no|order_id|order_ref|wo_no|wo_number|work_order|so_no|dn_no|asn_no|invoice_no|doc_no|doc_id|ticket_id|record_id|line_id|line_no|row_id|ref_no|tracking_no|tracking_id|shipment_id|waybill_no)$/i,
  /^(?:equipment_id|device_id|asset_tag|asset_id|calibration_ref|calibration_id|warehouse_bin|bin_code|panel_code|hardware_code|finish_code|cabinet_code|cnc_program)$/i,
  /^(?:qty|quantity|unit_price|price|total_price|subtotal|amount|cost|weight|weight_kg|length_mm|width_mm|height_mm|thickness_mm|voltage_v|timestamp|created_at|updated_at|ship_date|order_date|mfg_date|exp_date)$/i,
];

const PII_COL_PATTERNS = [
  /(?:phone|mobile|tel|telephone|cell|contact_no|contact_phone|customer_phone|recipient_phone|caller_phone|driver_phone|sms)/i,
  /(?:id_card|cn_id|citizen_id|resident_id|national_id|identity_no|identity_card|id_number|gov_id|tw_id|taiwan_id|tax_or_id)/i,
  /(?:ssn|social_security|us_ssn)/i,
  /(?:my_?number|jp_?my_?number|individual_number|steuer_?id|de_?steuer|tax_?id|tin|idnr|fiscal_id)/i,
  /(?:bank_?card|card_?no|card_?number|pan|credit_?card|debit_?card|payer_?card|payment_?card)/i,
  /(?:iban|bank_?iban|beneficiary_?iban|settlement_?iban|account_?iban)/i,
  /(?:email|e_?mail|mail_?addr|contact_?email|customer_?email|recipient_?email|sender_?email|reply_?to)/i,
];

export function isTechnicalFieldName(name) {
  if (!name || typeof name !== 'string') return false;
  const normalized = name.trim().toLowerCase().replace(/[\s-]+/g, '_');
  if (PII_COL_PATTERNS.some((re) => re.test(normalized))) return false;
  return TECHNICAL_COL_PATTERNS.some((re) => re.test(normalized));
}

export function isPiiFieldName(name) {
  if (!name || typeof name !== 'string') return false;
  const normalized = name.trim().toLowerCase().replace(/[\s-]+/g, '_');
  return PII_COL_PATTERNS.some((re) => re.test(normalized));
}

// --- Unicode Evasion & Homoglyph Normalization ---

const ZERO_WIDTH_CODEPOINTS = new Set([
  0x200b, 0x200c, 0x200d, 0x200e, 0x200f,
  0x202a, 0x202b, 0x202c, 0x202d, 0x202e,
  0x2060, 0x2061, 0x2062, 0x2063, 0x2064,
  0x2066, 0x2067, 0x2068, 0x2069,
  0xfeff, 0x00ad,
]);

const HOMOGLYPH_MAP = new Map([
  // Cyrillic uppercase
  ['А', 'A'], ['В', 'B'], ['Е', 'E'], ['К', 'K'], ['М', 'M'],
  ['Н', 'H'], ['О', 'O'], ['Р', 'P'], ['С', 'C'], ['Т', 'T'],
  ['Х', 'X'], ['І', 'I'], ['Ј', 'J'], ['Ѕ', 'S'],
  // Cyrillic lowercase
  ['а', 'a'], ['е', 'e'], ['о', 'o'], ['р', 'p'], ['с', 'c'],
  ['т', 't'], ['х', 'x'], ['і', 'i'], ['ј', 'j'], ['ѕ', 's'],
  ['у', 'y'],
  // Greek homoglyphs
  ['Α', 'A'], ['Β', 'B'], ['Ε', 'E'], ['Ζ', 'Z'], ['Η', 'H'],
  ['Ι', 'I'], ['Κ', 'K'], ['Μ', 'M'], ['Ν', 'N'], ['Ο', 'O'],
  ['Ρ', 'P'], ['Τ', 'T'], ['Υ', 'Y'], ['Χ', 'X'],
  ['ο', 'o'], ['α', 'a'], ['ν', 'v'],
  // Punctuation variants
  ['\u2010', '-'], ['\u2011', '-'], ['\u2012', '-'], ['\u2013', '-'],
  ['\u2014', '-'], ['\u2212', '-'], ['\u00a0', ' '], ['\u3000', ' '],
]);

/**
 * Strips zero-width/BiDi obfuscation and normalizes full-width ASCII & Cyrillic/Greek homoglyphs
 * while keeping exact origStart/origEnd mapping back to the original input string.
 */
export function normalizeWithMap(input) {
  let norm = '';
  const mapStart = [];
  const mapEnd = [];

  for (let i = 0; i < input.length; i++) {
    const code = input.charCodeAt(i);
    if (ZERO_WIDTH_CODEPOINTS.has(code)) {
      continue;
    }
    let ch = input[i];
    if (code >= 0xff01 && code <= 0xff5e) {
      ch = String.fromCharCode(code - 0xfee0);
    } else if (HOMOGLYPH_MAP.has(ch)) {
      ch = HOMOGLYPH_MAP.get(ch);
    }
    norm += ch;
    mapStart.push(i);
    mapEnd.push(i + 1);
  }

  return { norm, mapStart, mapEnd };
}

// --- Exact Checksum Validators ---

const VALID_CN_PROVINCES = new Set([
  11, 12, 13, 14, 15,
  21, 22, 23,
  31, 32, 33, 34, 35, 36, 37,
  41, 42, 43, 44, 45, 46,
  50, 51, 52, 53, 54,
  61, 62, 63, 64, 65,
  71, 81, 82,
]);

const CN_ID_WEIGHTS = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2];
const CN_ID_CHECK_MAP = '10X98765432';

export function isValidCnId(raw) {
  const s = raw.toUpperCase();
  if (!/^\d{17}[\dX]$/.test(s)) return false;
  const prov = Number(s.slice(0, 2));
  if (!VALID_CN_PROVINCES.has(prov)) return false;
  const year = Number(s.slice(6, 10));
  const month = Number(s.slice(10, 12));
  const day = Number(s.slice(12, 14));
  if (year < 1900 || year > 2029 || month < 1 || month > 12 || day < 1 || day > 31) return false;
  const dt = new Date(Date.UTC(year, month - 1, day));
  if (dt.getUTCFullYear() !== year || dt.getUTCMonth() !== month - 1 || dt.getUTCDate() !== day) {
    return false;
  }
  let sum = 0;
  for (let i = 0; i < 17; i++) {
    sum += Number(s[i]) * CN_ID_WEIGHTS[i];
  }
  return CN_ID_CHECK_MAP[sum % 11] === s[17];
}

const CN_MOBILE_RE = /^1(?:3[0-9]|4[5-9]|5[0-35-9]|6[2567]|7[0-8]|8[0-9]|9[0-35-9])\d{8}$/;

export function isValidCnMobile(digits) {
  return CN_MOBILE_RE.test(digits);
}

const VALID_CARD_IIN_RE = /^(?:4\d{12}(?:\d{3})?(?:\d{3})?|5[1-5]\d{14}|2(?:22[1-9]|2[3-9]\d|[3-6]\d{2}|7[01]\d|720)\d{12}|3[47]\d{13}|62\d{14,17}|6(?:011|5\d{2})\d{12}|35(?:2[89]|[3-8]\d)\d{12})$/;

export function isValidLuhn(digits) {
  if (!/^\d{13,19}$/.test(digits)) return false;
  if (!VALID_CARD_IIN_RE.test(digits)) return false;
  let sum = 0;
  let alt = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = digits.charCodeAt(i) - 48;
    if (alt) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alt = !alt;
  }
  return sum % 10 === 0;
}

export const IBAN_LENGTHS = new Map([
  ['AT', 20], ['BE', 16], ['CH', 21], ['CZ', 24], ['DE', 22],
  ['DK', 18], ['ES', 24], ['FI', 18], ['FR', 27], ['GB', 22],
  ['IE', 22], ['IT', 27], ['LU', 20], ['NL', 18], ['NO', 15],
  ['PL', 28], ['PT', 25], ['SE', 24],
]);

// Index inside compact IBAN where strictly-numeric account/branch digits begin
const IBAN_NUMERIC_START = new Map([
  ['AT', 4], ['BE', 4], ['CH', 4], ['CZ', 4], ['DE', 4],
  ['DK', 4], ['ES', 4], ['FI', 4], ['FR', 4], ['GB', 8],
  ['IE', 8], ['IT', 5], ['LU', 4], ['NL', 8], ['NO', 4],
  ['PL', 4], ['PT', 4], ['SE', 4],
]);

export function isValidIban(raw) {
  const s = raw.replace(/[\s-]+/g, '').toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(s)) return false;
  const cc = s.slice(0, 2);
  const expectedLen = IBAN_LENGTHS.get(cc);
  if (!expectedLen || s.length !== expectedLen) return false;
  const rearranged = s.slice(4) + s.slice(0, 4);
  let expanded = '';
  for (let i = 0; i < rearranged.length; i++) {
    const c = rearranged.charCodeAt(i);
    if (c >= 48 && c <= 57) {
      expanded += rearranged[i];
    } else if (c >= 65 && c <= 90) {
      expanded += String(c - 55);
    } else {
      return false;
    }
  }
  return BigInt(expanded) % 97n === 1n;
}

export function isValidUsSsn(raw) {
  const digits = raw.replace(/[\s-]+/g, '');
  if (!/^\d{9}$/.test(digits)) return false;
  const area = Number(digits.slice(0, 3));
  const group = Number(digits.slice(3, 5));
  const serial = Number(digits.slice(5, 9));
  if (area === 0 || area === 666 || area >= 900) return false;
  if (group === 0 || serial === 0) return false;
  return true;
}

const EMAIL_VALID_RE = /^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.[A-Za-z]{2,24}$/;

export function isValidEmail(raw) {
  if (!EMAIL_VALID_RE.test(raw)) return false;
  if (raw.includes('..')) return false;
  if (raw.toLowerCase().endsWith('.invalid')) return false;
  return true;
}

/**
 * Japanese MyNumber (12 digits) — Ordinance of MIC No. 85 (2014):
 * For payload digits p_11..p_1 (left to right, p_1 is index 10):
 * q_n = n + 1 (1 <= n <= 6), q_n = n - 5 (7 <= n <= 11)
 * check = (sum % 11) <= 1 ? 0 : 11 - (sum % 11)
 */
export function isValidJpMyNumber(digits) {
  if (!/^\d{12}$/.test(digits)) return false;
  if (/^(\d)\1{11}$/.test(digits)) return false;
  let sum = 0;
  for (let n = 1; n <= 11; n++) {
    const p = digits.charCodeAt(11 - n) - 48;
    const q = n <= 6 ? n + 1 : n - 5;
    sum += p * q;
  }
  const rem = sum % 11;
  const check = rem <= 1 ? 0 : 11 - rem;
  return check === (digits.charCodeAt(11) - 48);
}

const TW_LETTER_VALUES = {
  A: 10, B: 11, C: 12, D: 13, E: 14, F: 15, G: 16, H: 17, I: 34,
  J: 18, K: 19, L: 20, M: 21, N: 22, O: 35, P: 23, Q: 24, R: 25,
  S: 26, T: 27, U: 28, V: 29, W: 32, X: 30, Y: 31, Z: 33,
};

export function isValidTwNationalId(raw) {
  const s = raw.toUpperCase();
  if (!/^[A-Z][1289]\d{8}$/.test(s)) return false;
  const code = TW_LETTER_VALUES[s[0]];
  if (!code) return false;
  const n1 = Math.floor(code / 10);
  const n2 = code % 10;
  let sum = n1 * 1 + n2 * 9;
  for (let i = 1; i <= 8; i++) {
    sum += (s.charCodeAt(i) - 48) * (9 - i);
  }
  sum += (s.charCodeAt(9) - 48);
  return sum % 10 === 0;
}

/**
 * German Steuer-Identifikationsnummer (11 digits) — BZSt ISO 7064 Mod 11,10
 */
export function isValidDeSteuerId(digits) {
  if (!/^[1-9]\d{10}$/.test(digits)) return false;
  const counts = new Array(10).fill(0);
  for (let i = 0; i < 10; i++) {
    counts[digits.charCodeAt(i) - 48]++;
    if (i >= 2 && digits[i] === digits[i - 1] && digits[i] === digits[i - 2]) {
      return false;
    }
  }
  let freq2 = 0;
  let freq3 = 0;
  let freq0 = 0;
  let freqGt3 = 0;
  for (let d = 0; d < 10; d++) {
    if (counts[d] === 0) freq0++;
    else if (counts[d] === 2) freq2++;
    else if (counts[d] === 3) freq3++;
    else if (counts[d] > 3) freqGt3++;
  }
  if (freqGt3 > 0) return false;
  const validFreq = (freq2 === 1 && freq3 === 0 && freq0 === 1) || (freq3 === 1 && freq2 === 0 && freq0 === 2);
  if (!validFreq) return false;

  let product = 10;
  for (let i = 0; i < 10; i++) {
    let sum = ((digits.charCodeAt(i) - 48) + product) % 10;
    if (sum === 0) sum = 10;
    product = (sum * 2) % 11;
  }
  let check = 11 - product;
  if (check === 10) check = 0;
  return check === (digits.charCodeAt(10) - 48);
}

// --- Exact-Length OCR Stream Collectors (Line-Wrap & Confusion Resilient) ---

const OCR_CHAR_TO_DIGIT = {
  O: '0', o: '0', D: '0', Q: '0',
  l: '1', I: '1', '|': '1', '!': '1',
  Z: '2', z: '2',
  S: '5', s: '5',
  B: '8',
  g: '9', q: '9',
};

function isWordAscii(ch) {
  if (!ch) return false;
  const c = ch.charCodeAt(0);
  return (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95;
}

function isSepChar(ch) {
  return ch === ' ' || ch === '-' || ch === '\t' || ch === '\r' || ch === '\n';
}

/**
 * Consumes exactly `targetLen` OCR digit/confusable chars starting at `startIdx`,
 * bridging hyphens, spaces, and single line-wrap breaks (`-\n`, `\n`, `\r\n`).
 * Returns `{ value, endIdx, repaired, hasSeparator, hasHyphen }` or `null`.
 */
function collectOcrDigits(norm, startIdx, targetLen, opts = {}) {
  const maxRepaired = opts.maxRepaired ?? 4;
  const allowFinalX = Boolean(opts.allowFinalX);
  const leadingAlpha = Boolean(opts.leadingAlpha);

  let i = startIdx;
  let value = '';
  let repaired = 0;
  let hasSeparator = false;
  let hasHyphen = false;
  let sepRun = 0;
  let newlinesInRun = 0;

  while (i < norm.length && value.length < targetLen) {
    const ch = norm[i];
    const pos = value.length;

    if (pos === 0 && leadingAlpha) {
      if (ch >= 'A' && ch <= 'Z') {
        value += ch;
        i++;
        continue;
      }
      return null;
    }

    if (ch >= '0' && ch <= '9') {
      value += ch;
      sepRun = 0;
      newlinesInRun = 0;
      i++;
      continue;
    }

    if (allowFinalX && pos === targetLen - 1 && (ch === 'X' || ch === 'x')) {
      value += 'X';
      i++;
      continue;
    }

    if (OCR_CHAR_TO_DIGIT[ch]) {
      value += OCR_CHAR_TO_DIGIT[ch];
      repaired++;
      if (repaired > maxRepaired) return null;
      sepRun = 0;
      newlinesInRun = 0;
      i++;
      continue;
    }

    if (pos > 0 && isSepChar(ch)) {
      hasSeparator = true;
      if (ch === '-') hasHyphen = true;
      if (ch === '\n') newlinesInRun++;
      sepRun++;
      if (sepRun > 4 || newlinesInRun > 1) return null;
      i++;
      continue;
    }

    return null;
  }

  if (value.length !== targetLen) return null;
  if (isWordAscii(norm[i])) return null;
  return { value, endIdx: i, repaired, hasSeparator, hasHyphen };
}

/**
 * Exact-length OCR IBAN collector anchored at country code `[A-Z]{2}`.
 * Never spills greedily across newlines into subsequent words.
 */
function collectOcrIban(norm, startIdx) {
  const cc = norm.slice(startIdx, startIdx + 2);
  const expectedLen = IBAN_LENGTHS.get(cc);
  if (!expectedLen) return null;
  const numericStart = IBAN_NUMERIC_START.get(cc) ?? 4;

  let i = startIdx + 2;
  let value = cc;
  let repaired = 0;
  let sepRun = 0;
  let newlinesInRun = 0;

  while (i < norm.length && value.length < expectedLen) {
    const ch = norm[i];
    const pos = value.length;

    if (isSepChar(ch)) {
      if (pos < 4 && ch === '\n') return null; // country+check digits stay together
      if (ch === '\n') newlinesInRun++;
      sepRun++;
      if (sepRun > 4 || newlinesInRun > 1) return null;
      i++;
      continue;
    }

    sepRun = 0;
    newlinesInRun = 0;

    if (ch >= '0' && ch <= '9') {
      value += ch;
      i++;
      continue;
    }

    // Check-digit positions (2..3) or numeric BBAN positions (>= numericStart)
    if ((pos < 4 || pos >= numericStart) && OCR_CHAR_TO_DIGIT[ch]) {
      value += OCR_CHAR_TO_DIGIT[ch];
      repaired++;
      if (repaired > 4) return null;
      i++;
      continue;
    }

    // Alpha BBAN positions (4 .. numericStart-1)
    if (pos >= 4 && pos < numericStart && ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z'))) {
      value += ch.toUpperCase();
      i++;
      continue;
    }

    return null;
  }

  if (value.length !== expectedLen) return null;
  if (isWordAscii(norm[i])) return null;
  return { value, endIdx: i, repaired };
}

// --- Boundary & Technical Context Guards ---

function hasTechnicalPrefix(norm, startIdx) {
  const windowStart = Math.max(0, startIdx - 20);
  const before = norm.slice(windowStart, startIdx);
  return TECHNICAL_PREFIX_RE.test(before);
}

function hasContextKeyword(norm, startIdx, endIdx, pattern) {
  const lo = Math.max(0, startIdx - 48);
  const hi = Math.min(norm.length, endIdx + 24);
  return pattern.test(norm.slice(lo, hi));
}

const MYNUMBER_CTX_RE = /(?:my\s*number|my_?number|mynumber|個人番号|マイナンバー|individual\s*number|jp[_\s-]?id|national[_\s-]?id|tax[_\s-]?id)/i;
const STEUER_CTX_RE = /(?:steuer|idnr|steuer[_\s-]?id|tax[_\s-]?id|tin\b|finanzamt|de[_\s-]?id|fiscal|identifikationsnummer)/i;
const SSN_CTX_RE = /(?:ssn|social\s*security|us[_\s-]?ssn|taxpayer|emp[_\s-]?ssn)/i;
const MOBILE_CTX_RE = /(?:mobile|phone|tel|cell|contact|call|手机|电话|联系|热线|手机号|号码)/i;

const TYPE_PRIORITY = {
  EMAIL: 90,
  IBAN: 88,
  CN_ID: 85,
  BANK_CARD: 82,
  JP_MYNUMBER: 79,
  DE_STEUER_ID: 78,
  US_SSN: 75,
  TW_NATIONAL_ID: 72,
  CN_MOBILE: 68,
};

/**
 * Deterministic redaction token generator (format-safe ASCII only: no quotes, commas, pipes, or angle brackets).
 */
export function makeRedactionToken(type, rawValue, options = {}) {
  const mode = options.mode || 'pseudonym';
  const salt = options.salt || 'nexusclaw-flg15-v1';
  if (mode === 'mask') {
    return `[REDACTED:${type}]`;
  }
  const canonical = String(rawValue).replace(/[\s\r\n-]+/g, '').toUpperCase();
  const hex = createHash('sha256').update(`${salt}:${type}:${canonical}`).digest('hex').slice(0, 6);
  return `[REDACTED:${type}#${hex}]`;
}

export function makeRedactedEmailAddress(rawValue, options = {}) {
  const salt = options.salt || 'nexusclaw-flg15-v1';
  const canonical = String(rawValue).trim().toLowerCase();
  const hex = createHash('sha256').update(`${salt}:EMAIL:${canonical}`).digest('hex').slice(0, 8);
  return `redacted-${hex}@redacted.invalid`;
}

/**
 * Core PII detection on a single text value.
 */
export function detectPii(text, options = {}) {
  if (!text || typeof text !== 'string') return [];

  const ocrMode = Boolean(options.ocrMode);
  const fieldName = options.fieldName || '';
  const isTechCol = isTechnicalFieldName(fieldName);
  const isPiiCol = isPiiFieldName(fieldName);

  // Preserve technical BOM/SKU/Part/Quantity columns verbatim (unless explicitly containing an email '@')
  if (isTechCol && !text.includes('@')) {
    const trimmed = text.trim();
    if (/^[A-Za-z0-9._/#:+-]{1,64}$/.test(trimmed)) {
      return [];
    }
  }

  const { norm, mapStart, mapEnd } = normalizeWithMap(text);
  const candidates = [];

  const addCandidate = (type, nStart, nEnd, canonical, ocrRepaired = 0) => {
    if (nStart < 0 || nEnd > norm.length || nStart >= nEnd) return;
    candidates.push({
      type,
      start: mapStart[nStart],
      end: mapEnd[nEnd - 1],
      normStart: nStart,
      normEnd: nEnd,
      canonical,
      raw: text.slice(mapStart[nStart], mapEnd[nEnd - 1]),
      ocrRepaired,
      priority: TYPE_PRIORITY[type] || 50,
    });
  };

  // 1. EMAIL (standard + OCR space-around-@ recovery)
  const emailRe = ocrMode
    ? /[A-Za-z0-9._%+-]{1,64}\s*@\s*[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\s*\.\s*[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\s*\.\s*[A-Za-z]{2,24}/g
    : /[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.[A-Za-z]{2,24}/g;

  for (const m of norm.matchAll(emailRe)) {
    const s = m.index;
    const e = s + m[0].length;
    if (isWordAscii(norm[s - 1]) || isWordAscii(norm[e])) continue;
    const compact = m[0].replace(/\s+/g, '');
    if (isValidEmail(compact)) {
      addCandidate('EMAIL', s, e, compact.toLowerCase(), compact !== m[0] ? 1 : 0);
    }
  }

  if (!isTechCol) {
    if (ocrMode) {
      // --- OCR-Resilient Linear Token-Anchored Scan ---
      for (let i = 0; i < norm.length; i++) {
        if (isWordAscii(norm[i - 1])) continue;
        if (hasTechnicalPrefix(norm, i)) continue;
        const ch = norm[i];

        // A. IBAN anchored at two uppercase country letters
        if (ch >= 'A' && ch <= 'Z' && i + 1 < norm.length && norm[i + 1] >= 'A' && norm[i + 1] <= 'Z') {
          const cc = norm.slice(i, i + 2);
          if (IBAN_LENGTHS.has(cc)) {
            const col = collectOcrIban(norm, i);
            if (col && isValidIban(col.value)) {
              addCandidate('IBAN', i, col.endIdx, col.value, col.repaired);
              continue;
            }
          }
        }

        // B. TW National ID anchored at uppercase letter followed by [1289lIB]
        if (ch >= 'A' && ch <= 'Z') {
          const col = collectOcrDigits(norm, i, 10, { leadingAlpha: true, maxRepaired: 2 });
          if (col && isValidTwNationalId(col.value)) {
            addCandidate('TW_NATIONAL_ID', i, col.endIdx, col.value, col.repaired);
            continue;
          }
        }

        // C. Optional +86 prefix for CN mobile
        if (ch === '+' && norm.slice(i, i + 3) === '+86') {
          let j = i + 3;
          while (j < norm.length && (norm[j] === ' ' || norm[j] === '-')) j++;
          const col = collectOcrDigits(norm, j, 11, { maxRepaired: 3 });
          if (col && isValidCnMobile(col.value)) {
            addCandidate('CN_MOBILE', i, col.endIdx, col.value, col.repaired);
            continue;
          }
        }

        // D. Digit or OCR-digit-confusable start
        const isDigitStart = (ch >= '0' && ch <= '9') || Boolean(OCR_CHAR_TO_DIGIT[ch]);
        if (!isDigitStart) continue;

        // Avoid starting a numeric match inside an English word (e.g., 'O' of 'ORDER' or 'I' of 'INVOICE')
        if (!(ch >= '0' && ch <= '9')) {
          let looksNumericSoon = false;
          for (let k = 1; k <= 3 && i + k < norm.length; k++) {
            const c = norm[i + k];
            if (c >= '0' && c <= '9') {
              looksNumericSoon = true;
              break;
            }
          }
          if (!looksNumericSoon) continue;
        }

        // 1. CN_ID (18 chars)
        const cnCol = collectOcrDigits(norm, i, 18, { allowFinalX: true, maxRepaired: 4 });
        if (cnCol && isValidCnId(cnCol.value)) {
          addCandidate('CN_ID', i, cnCol.endIdx, cnCol.value, cnCol.repaired);
        }

        // 2. BANK_CARD (16, 15, 19, 14, 13 digits)
        for (const cardLen of [16, 19, 15, 17, 18, 14, 13]) {
          const cardCol = collectOcrDigits(norm, i, cardLen, { maxRepaired: 4 });
          if (cardCol && isValidLuhn(cardCol.value)) {
            addCandidate('BANK_CARD', i, cardCol.endIdx, cardCol.value, cardCol.repaired);
            break;
          }
        }

        // 3. JP_MYNUMBER (12 digits)
        const jpCol = collectOcrDigits(norm, i, 12, { maxRepaired: 3 });
        if (jpCol && isValidJpMyNumber(jpCol.value)) {
          const hasCtx = isPiiCol || jpCol.hasSeparator || hasContextKeyword(norm, i, jpCol.endIdx, MYNUMBER_CTX_RE);
          if (hasCtx) {
            addCandidate('JP_MYNUMBER', i, jpCol.endIdx, jpCol.value, jpCol.repaired);
          }
        }

        // 4. DE_STEUER_ID (11 digits) & CN_MOBILE (11 digits)
        const d11 = collectOcrDigits(norm, i, 11, { maxRepaired: 3 });
        if (d11) {
          const isDeSteuer = isValidDeSteuerId(d11.value) &&
            (isPiiCol || d11.hasSeparator || hasContextKeyword(norm, i, d11.endIdx, STEUER_CTX_RE));
          const isMob = isValidCnMobile(d11.value);

          if (isDeSteuer && (!isMob || hasContextKeyword(norm, i, d11.endIdx, STEUER_CTX_RE))) {
            addCandidate('DE_STEUER_ID', i, d11.endIdx, d11.value, d11.repaired);
          }
          if (isMob && (!isDeSteuer || !hasContextKeyword(norm, i, d11.endIdx, STEUER_CTX_RE))) {
            addCandidate('CN_MOBILE', i, d11.endIdx, d11.value, d11.repaired);
          }
        }

        // 5. US_SSN (9 digits, strict 3-2-4 grouping or explicit SSN context)
        const ssnCol = collectOcrDigits(norm, i, 9, { maxRepaired: 3 });
        if (ssnCol && isValidUsSsn(ssnCol.value)) {
          const rawSlice = norm.slice(i, ssnCol.endIdx);
          const isSsnShape = /^[0-9OlISBZ|]{3}[\s\r\n-]{1,3}[0-9OlISBZ|]{2}[\s\r\n-]{1,3}[0-9OlISBZ|]{4}$/.test(rawSlice);
          if ((ssnCol.hasHyphen && isSsnShape) || isPiiCol || hasContextKeyword(norm, i, ssnCol.endIdx, SSN_CTX_RE)) {
            const formatted = `${ssnCol.value.slice(0, 3)}-${ssnCol.value.slice(3, 5)}-${ssnCol.value.slice(5)}`;
            addCandidate('US_SSN', i, ssnCol.endIdx, formatted, ssnCol.repaired);
          }
        }
      }
    } else {
      // --- Standard Structured-Text Fast Scan ---
      // 2. IBAN
      const ibanRe = /\b[A-Z]{2}\d{2}(?:[ -]?[A-Z0-9]{4}){2,7}(?:[ -]?[A-Z0-9]{1,4})?\b/g;
      for (const m of norm.matchAll(ibanRe)) {
        const s = m.index;
        const e = s + m[0].length;
        if (hasTechnicalPrefix(norm, s)) continue;
        const compact = m[0].replace(/[\s-]+/g, '').toUpperCase();
        if (isValidIban(compact)) {
          addCandidate('IBAN', s, e, compact, 0);
        }
      }

      // 3. CN_ID
      const cnIdRe = /[1-8]\d{5}[ -]?(?:19|20)\d{2}[ -]?(?:0[1-9]|1[0-2])[ -]?(?:0[1-9]|[12]\d|3[01])[ -]?\d{3}[\dXx]/g;
      for (const m of norm.matchAll(cnIdRe)) {
        const s = m.index;
        const e = s + m[0].length;
        if (isWordAscii(norm[s - 1]) || isWordAscii(norm[e])) continue;
        if (hasTechnicalPrefix(norm, s)) continue;
        const compact = m[0].replace(/[\s-]+/g, '').toUpperCase();
        if (isValidCnId(compact)) {
          addCandidate('CN_ID', s, e, compact, 0);
        }
      }

      // 4. BANK_CARD
      const cardRe = /(?:[2-6]\d{3}[ -]?\d{4}[ -]?\d{4}[ -]?\d{1,7}|[2-6]\d{12,18})/g;
      for (const m of norm.matchAll(cardRe)) {
        const s = m.index;
        const e = s + m[0].length;
        if (isWordAscii(norm[s - 1]) || isWordAscii(norm[e])) continue;
        if (hasTechnicalPrefix(norm, s)) continue;
        const digits = m[0].replace(/[\s-]+/g, '');
        if (isValidLuhn(digits)) {
          addCandidate('BANK_CARD', s, e, digits, 0);
        }
      }

      // 5. US_SSN
      const ssnRe = /\d{3}-\d{2}-\d{4}/g;
      for (const m of norm.matchAll(ssnRe)) {
        const s = m.index;
        const e = s + m[0].length;
        if (isWordAscii(norm[s - 1]) || isWordAscii(norm[e])) continue;
        if (hasTechnicalPrefix(norm, s)) continue;
        if (isValidUsSsn(m[0])) {
          addCandidate('US_SSN', s, e, m[0], 0);
        }
      }

      // 6. TW_NATIONAL_ID
      const twRe = /[A-Z][1289]\d{8}/g;
      for (const m of norm.matchAll(twRe)) {
        const s = m.index;
        const e = s + m[0].length;
        if (isWordAscii(norm[s - 1]) || isWordAscii(norm[e])) continue;
        if (hasTechnicalPrefix(norm, s)) continue;
        if (isValidTwNationalId(m[0])) {
          addCandidate('TW_NATIONAL_ID', s, e, m[0], 0);
        }
      }

      // 7. JP_MYNUMBER
      const jpRe = /(?:\d{4}[ -]\d{4}[ -]\d{4}|\d{12})/g;
      for (const m of norm.matchAll(jpRe)) {
        const s = m.index;
        const e = s + m[0].length;
        if (isWordAscii(norm[s - 1]) || isWordAscii(norm[e])) continue;
        if (hasTechnicalPrefix(norm, s)) continue;
        const isGrouped = /[\s-]/.test(m[0]);
        const hasCtx = isPiiCol || hasContextKeyword(norm, s, e, MYNUMBER_CTX_RE);
        if (!isGrouped && !hasCtx) continue;
        const digits = m[0].replace(/[\s-]+/g, '');
        if (isValidJpMyNumber(digits)) {
          addCandidate('JP_MYNUMBER', s, e, digits, 0);
        }
      }

      // 8. DE_STEUER_ID
      const deRe = /(?:\d{2}[ -]\d{3}[ -]\d{3}[ -]\d{3}|[1-9]\d{10})/g;
      for (const m of norm.matchAll(deRe)) {
        const s = m.index;
        const e = s + m[0].length;
        if (isWordAscii(norm[s - 1]) || isWordAscii(norm[e])) continue;
        if (hasTechnicalPrefix(norm, s)) continue;
        const isGrouped = /[\s-]/.test(m[0]);
        const hasCtx = isPiiCol || hasContextKeyword(norm, s, e, STEUER_CTX_RE);
        if (!isGrouped && !hasCtx) continue;
        const digits = m[0].replace(/[\s-]+/g, '');
        if (!isValidDeSteuerId(digits)) continue;
        if (!isGrouped && isValidCnMobile(digits) && hasContextKeyword(norm, s, e, MOBILE_CTX_RE) && !hasContextKeyword(norm, s, e, STEUER_CTX_RE)) {
          continue;
        }
        addCandidate('DE_STEUER_ID', s, e, digits, 0);
      }

      // 9. CN_MOBILE
      const cnMobRe = /(?:\+?86[ -]?)?1(?:3[0-9]|4[5-9]|5[0-35-9]|6[2567]|7[0-8]|8[0-9]|9[0-35-9])[ -]?\d{4}[ -]?\d{4}/g;
      for (const m of norm.matchAll(cnMobRe)) {
        const s = m.index;
        const e = s + m[0].length;
        if (isWordAscii(norm[s - 1]) || isWordAscii(norm[e])) continue;
        if (hasTechnicalPrefix(norm, s)) continue;
        const rawStr = m[0].replace(/^\+?86[ -]?/, '');
        const digits = rawStr.replace(/[\s-]+/g, '');
        if (isValidCnMobile(digits)) {
          addCandidate('CN_MOBILE', s, e, digits, 0);
        }
      }
    }
  }

  // Deterministic overlap resolution: higher priority first, then longer span, then earlier start
  candidates.sort((a, b) => {
    if (b.priority !== a.priority) return b.priority - a.priority;
    const lenDiff = (b.end - b.start) - (a.end - a.start);
    if (lenDiff !== 0) return lenDiff;
    return a.start - b.start;
  });

  const accepted = [];
  for (const cand of candidates) {
    const overlaps = accepted.some((acc) => cand.start < acc.end && cand.end > acc.start);
    if (!overlaps) {
      accepted.push(cand);
    }
  }

  accepted.sort((a, b) => a.start - b.start);
  return accepted;
}

/**
 * Redacts all detected PII spans inside `text` while preserving surrounding syntax verbatim.
 */
export function redactText(text, options = {}) {
  const findings = detectPii(text, options);
  if (findings.length === 0) {
    return { text, findings: [] };
  }

  let out = '';
  let cursor = 0;
  const enriched = [];

  for (const f of findings) {
    out += text.slice(cursor, f.start);
    const replacement = options.emailAddrMode && f.type === 'EMAIL'
      ? makeRedactedEmailAddress(f.canonical, options)
      : makeRedactionToken(f.type, f.canonical, options);
    out += replacement;
    cursor = f.end;
    enriched.push({
      type: f.type,
      start: f.start,
      end: f.end,
      canonical: f.canonical,
      replacement,
      ocrRepaired: f.ocrRepaired,
      location: options.location || null,
    });
  }
  out += text.slice(cursor);

  return { text: out, findings: enriched };
}

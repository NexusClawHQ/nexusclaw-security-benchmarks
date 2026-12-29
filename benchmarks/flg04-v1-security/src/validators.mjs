import crypto from 'node:crypto';

/**
 * Valid top-level 2-digit Chinese administrative division codes (GB/T 2260).
 */
export const VALID_CN_PROVINCE_CODES = new Set([
  '11', '12', '13', '14', '15',
  '21', '22', '23',
  '31', '32', '33', '34', '35', '36', '37',
  '41', '42', '43', '44', '45', '46',
  '50', '51', '52', '53', '54',
  '61', '62', '63', '64', '65',
  '71', '81', '82',
]);

const GB11643_WEIGHTS = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2];
const GB11643_CHECK_MAP = ['1', '0', 'X', '9', '8', '7', '6', '5', '4', '3', '2'];

/**
 * Normalize full-width ASCII digits/letters/punctuation to half-width and strip zero-width chars.
 */
export function normalizeText(input) {
  if (typeof input !== 'string') return '';
  let out = '';
  for (let i = 0; i < input.length; i++) {
    const code = input.charCodeAt(i);
    // Strip zero-width invisible characters
    if (
      code === 0x200b ||
      code === 0x200c ||
      code === 0x200d ||
      code === 0xfeff ||
      code === 0x2060
    ) {
      continue;
    }
    // Full-width ASCII variants U+FF01..U+FF5E -> U+0021..U+007E
    if (code >= 0xff01 && code <= 0xff5e) {
      out += String.fromCharCode(code - 0xfee0);
    } else if (code === 0x3000) {
      out += ' ';
    } else {
      out += input[i];
    }
  }
  return out;
}

/**
 * Compute GB 11643-1999 check digit for a 17-digit body.
 */
export function computeCnIdCheckDigit(body17) {
  if (!/^\d{17}$/.test(body17)) {
    throw new Error(`Invalid 17-digit CN ID body: ${body17}`);
  }
  let sum = 0;
  for (let i = 0; i < 17; i++) {
    sum += Number(body17[i]) * GB11643_WEIGHTS[i];
  }
  return GB11643_CHECK_MAP[sum % 11];
}

/**
 * Validate 18-digit Chinese Resident ID (GB 11643-1999) after stripping separators.
 */
export function isValidCnId(raw) {
  const clean = normalizeText(raw).replace(/[\s-]/g, '').toUpperCase();
  if (!/^\d{17}[\dX]$/.test(clean)) return false;
  const prov = clean.slice(0, 2);
  if (!VALID_CN_PROVINCE_CODES.has(prov)) return false;

  const year = Number(clean.slice(6, 10));
  const month = Number(clean.slice(10, 12));
  const day = Number(clean.slice(12, 14));
  if (year < 1900 || year > 2026) return false;
  if (month < 1 || month > 12) return false;
  const dt = new Date(Date.UTC(year, month - 1, day));
  if (
    dt.getUTCFullYear() !== year ||
    dt.getUTCMonth() !== month - 1 ||
    dt.getUTCDate() !== day
  ) {
    return false;
  }

  return computeCnIdCheckDigit(clean.slice(0, 17)) === clean[17];
}

/**
 * Compute Luhn check digit for a numeric payload (without final check digit).
 */
export function computeLuhnCheckDigit(payloadDigits) {
  if (!/^\d+$/.test(payloadDigits)) {
    throw new Error(`Invalid Luhn payload: ${payloadDigits}`);
  }
  let sum = 0;
  let shouldDouble = true;
  for (let i = payloadDigits.length - 1; i >= 0; i--) {
    let digit = Number(payloadDigits[i]);
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }
  return String((10 - (sum % 10)) % 10);
}

/**
 * Validate Luhn checksum + known payment card IIN/BIN prefix and length (16-19 digits).
 */
export function isValidBankCard(raw) {
  const clean = normalizeText(raw).replace(/[\s-]/g, '');
  if (!/^\d{16,19}$/.test(clean)) return false;
  // Require known IIN prefix (UnionPay 62, Visa 4, Mastercard 51-55 / 2221-2720, Amex 34/37)
  const startsKnownIin =
    clean.startsWith('62') ||
    clean.startsWith('4') ||
    /^5[1-5]/.test(clean) ||
    /^2(?:22[1-9]|2[3-9]\d|[3-6]\d\d|7[01]\d|720)/.test(clean) ||
    /^3[47]/.test(clean);
  if (!startsKnownIin) return false;

  let sum = 0;
  let shouldDouble = false;
  for (let i = clean.length - 1; i >= 0; i--) {
    let digit = Number(clean[i]);
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

/**
 * Validate ISO 13616 IBAN using mod-97 arithmetic.
 */
export function isValidIban(raw) {
  const clean = normalizeText(raw).replace(/[\s-]/g, '').toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(clean)) return false;
  const rearranged = clean.slice(4) + clean.slice(0, 4);
  let remainder = 0;
  for (let i = 0; i < rearranged.length; i++) {
    const ch = rearranged[i];
    const expanded = ch >= 'A' && ch <= 'Z' ? String(ch.charCodeAt(0) - 55) : ch;
    for (let j = 0; j < expanded.length; j++) {
      remainder = (remainder * 10 + Number(expanded[j])) % 97;
    }
  }
  return remainder === 1;
}

/**
 * Compute valid 2-digit IBAN check digits for country code + BBAN.
 */
export function buildValidIban(countryCode, bban) {
  const base = `${bban}${countryCode}00`.toUpperCase();
  let remainder = 0;
  for (let i = 0; i < base.length; i++) {
    const ch = base[i];
    const expanded = ch >= 'A' && ch <= 'Z' ? String(ch.charCodeAt(0) - 55) : ch;
    for (let j = 0; j < expanded.length; j++) {
      remainder = (remainder * 10 + Number(expanded[j])) % 97;
    }
  }
  const check = String(98 - remainder).padStart(2, '0');
  return `${countryCode}${check}${bban}`;
}

/**
 * Validate US SSN structural rules (excluding invalid SSA area/group/serial numbers).
 */
export function isValidUsSsn(raw) {
  const clean = normalizeText(raw).trim();
  const match = /^(\d{3})-(\d{2})-(\d{4})$/.exec(clean);
  if (!match) return false;
  const area = Number(match[1]);
  const group = Number(match[2]);
  const serial = Number(match[3]);
  if (area === 0 || area === 666 || area >= 900) return false;
  if (group === 0 || serial === 0) return false;
  return true;
}

/**
 * Validate Mainland China 11-digit mobile number (with optional +86 / 86 prefix & separators).
 */
export function isValidCnMobile(raw) {
  const clean = normalizeText(raw).replace(/[\s-]/g, '');
  const stripped = clean.replace(/^\+?86/, '');
  return /^1[3-9]\d{9}$/.test(stripped);
}

/**
 * Canonical deterministic JSON serialization (sorted object keys recursively).
 */
export function canonicalStringify(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalStringify(item)).join(',')}]`;
  }
  const keys = Object.keys(value).sort();
  const parts = keys
    .filter((k) => value[k] !== undefined)
    .map((k) => `${JSON.stringify(k)}:${canonicalStringify(value[k])}`);
  return `{${parts.join(',')}}`;
}

/**
 * Compute hex SHA-256 digest of a UTF-8 string or canonicalized object.
 */
export function sha256Hex(input) {
  const data = typeof input === 'string' ? input : canonicalStringify(input);
  return crypto.createHash('sha256').update(data, 'utf8').digest('hex');
}

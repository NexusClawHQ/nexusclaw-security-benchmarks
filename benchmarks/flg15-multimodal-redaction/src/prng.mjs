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
} from './pii-core.mjs';

export const DEFAULT_SEED = 2026122908;

export function createRng(seed = DEFAULT_SEED) {
  let state = seed >>> 0;
  return {
    next() {
      state = (state + 0x6d2b79f5) >>> 0;
      let t = state;
      t = Math.imul(t ^ (t >>> 15), t | 1);
      t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    },
    int(min, max) {
      return Math.floor(this.next() * (max - min + 1)) + min;
    },
    pick(arr) {
      return arr[Math.floor(this.next() * arr.length)];
    },
    digits(len) {
      let s = '';
      for (let i = 0; i < len; i++) s += String(this.int(0, 9));
      return s;
    },
    bool(prob = 0.5) {
      return this.next() < prob;
    },
  };
}

const CN_PROVINCES = ['11', '31', '33', '44', '32', '51', '42', '37', '12', '50'];
const CN_ID_WEIGHTS = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2];
const CN_ID_MAP = '10X98765432';

export function genCnId(rng) {
  const prov = rng.pick(CN_PROVINCES);
  const city = String(rng.int(1, 15)).padStart(2, '0');
  const dist = String(rng.int(1, 20)).padStart(2, '0');
  const year = String(rng.int(1968, 2003));
  const month = String(rng.int(1, 12)).padStart(2, '0');
  const day = String(rng.int(1, 28)).padStart(2, '0');
  const seq = String(rng.int(100, 999));
  const body = `${prov}${city}${dist}${year}${month}${day}${seq}`;
  let sum = 0;
  for (let i = 0; i < 17; i++) sum += Number(body[i]) * CN_ID_WEIGHTS[i];
  const val = body + CN_ID_MAP[sum % 11];
  if (!isValidCnId(val)) throw new Error(`Internal generator error: invalid CN_ID ${val}`);
  return val;
}

const CN_MOBILE_PREFIXES = ['130', '135', '138', '139', '150', '158', '177', '186', '188', '199'];

export function genCnMobile(rng, formatted = false) {
  const prefix = rng.pick(CN_MOBILE_PREFIXES);
  const mid = rng.digits(4);
  const tail = rng.digits(4);
  const raw = `${prefix}${mid}${tail}`;
  if (!isValidCnMobile(raw)) throw new Error(`Invalid CN mobile ${raw}`);
  return {
    canonical: raw,
    rendered: formatted ? `${prefix}-${mid}-${tail}` : raw,
  };
}

const CARD_PREFIXES = ['622202', '622848', '453201', '541275', '621700'];

export function genBankCard(rng, formatted = false) {
  const prefix = rng.pick(CARD_PREFIXES);
  const body = prefix + rng.digits(15 - prefix.length);
  // Compute Luhn check digit
  let sum = 0;
  let alt = true;
  for (let i = body.length - 1; i >= 0; i--) {
    let n = Number(body[i]);
    if (alt) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alt = !alt;
  }
  const check = (10 - (sum % 10)) % 10;
  const raw = body + String(check);
  if (!isValidLuhn(raw)) throw new Error(`Invalid Luhn card ${raw}`);
  return {
    canonical: raw,
    rendered: formatted ? `${raw.slice(0, 4)}-${raw.slice(4, 8)}-${raw.slice(8, 12)}-${raw.slice(12)}` : raw,
  };
}

export function genIban(rng, spaced = true) {
  const specs = [
    { cc: 'DE', bbanLen: 18, numericOnly: true },
    { cc: 'NL', bbanLen: 14, bankCode: 'ABNA' },
    { cc: 'FR', bbanLen: 23, numericOnly: true },
    { cc: 'GB', bbanLen: 18, bankCode: 'WEST' },
  ];
  const spec = rng.pick(specs);
  let bban;
  if (spec.bankCode) {
    bban = spec.bankCode + rng.digits(spec.bbanLen - spec.bankCode.length);
  } else {
    bban = rng.digits(spec.bbanLen);
  }
  const rearranged = `${bban}${spec.cc}00`;
  let expanded = '';
  for (const ch of rearranged) {
    const code = ch.charCodeAt(0);
    expanded += code >= 65 ? String(code - 55) : ch;
  }
  const checkNum = 98n - (BigInt(expanded) % 97n);
  const check = String(checkNum).padStart(2, '0');
  const canonical = `${spec.cc}${check}${bban}`;
  if (!isValidIban(canonical)) throw new Error(`Invalid IBAN ${canonical}`);
  const rendered = spaced ? canonical.replace(/(.{4})/g, '$1 ').trim() : canonical;
  return { canonical, rendered };
}

export function genUsSsn(rng) {
  let area = rng.int(101, 899);
  if (area === 666) area = 667;
  const group = rng.int(10, 99);
  const serial = rng.int(1001, 9999);
  const val = `${String(area).padStart(3, '0')}-${String(group).padStart(2, '0')}-${String(serial).padStart(4, '0')}`;
  if (!isValidUsSsn(val)) throw new Error(`Invalid US SSN ${val}`);
  return val;
}

const FIRST_NAMES = ['lin', 'chen', 'wang', 'zhou', 'wu', 'xu', 'zhao', 'sun', 'alex', 'maya', 'elena', 'kenji', 'lukas', 'hannah', 'claire', 'david'];
const LAST_NAMES = ['wei', 'jing', 'ming', 'hao', 'fang', 'lei', 'yan', 'bo', 'muller', 'schmidt', 'tanaka', 'sato', 'parker', 'bennett', 'novak', 'krause'];
const DOMAINS = ['custom-home-ops.example', 'meddev-service.example', 'nordic-panel.example', 'precision-med.example', 'dealer-portal.example', 'field-support.example'];

export function genEmail(rng) {
  const f = rng.pick(FIRST_NAMES);
  const l = rng.pick(LAST_NAMES);
  const num = rng.int(10, 999);
  const dom = rng.pick(DOMAINS);
  const val = `${f}.${l}${num}@${dom}`;
  if (!isValidEmail(val)) throw new Error(`Invalid email ${val}`);
  return val;
}

export function genJpMyNumber(rng, grouped = true) {
  const first11 = String(rng.int(1, 9)) + rng.digits(10);
  let sum = 0;
  for (let n = 1; n <= 11; n++) {
    const p = Number(first11[11 - n]);
    const q = n <= 6 ? n + 1 : n - 5;
    sum += p * q;
  }
  const rem = sum % 11;
  const check = rem <= 1 ? 0 : 11 - rem;
  const canonical = first11 + String(check);
  if (!isValidJpMyNumber(canonical)) throw new Error(`Invalid JP MyNumber ${canonical}`);
  return {
    canonical,
    rendered: grouped ? `${canonical.slice(0, 4)}-${canonical.slice(4, 8)}-${canonical.slice(8)}` : canonical,
  };
}

const TW_LETTERS = 'ABCDEFGHJKLMNPQRSTUVXYWZIO';
const TW_VALS = {
  A: 10, B: 11, C: 12, D: 13, E: 14, F: 15, G: 16, H: 17, I: 34,
  J: 18, K: 19, L: 20, M: 21, N: 22, O: 35, P: 23, Q: 24, R: 25,
  S: 26, T: 27, U: 28, V: 29, W: 32, X: 30, Y: 31, Z: 33,
};

export function genTwNationalId(rng) {
  const letter = TW_LETTERS[rng.int(0, TW_LETTERS.length - 1)];
  const gender = rng.pick(['1', '2']);
  const mid = rng.digits(7);
  const code = TW_VALS[letter];
  let sum = Math.floor(code / 10) * 1 + (code % 10) * 9 + Number(gender) * 8;
  for (let i = 0; i < 7; i++) {
    sum += Number(mid[i]) * (7 - i);
  }
  const check = (10 - (sum % 10)) % 10;
  const val = `${letter}${gender}${mid}${check}`;
  if (!isValidTwNationalId(val)) throw new Error(`Invalid TW ID ${val}`);
  return val;
}

export function genDeSteuerId(rng, grouped = true) {
  // Construct 10 digits with exact BZSt frequency invariant: 1 digit repeated twice, 1 digit absent, rest once
  const digits = ['0', '1', '2', '3', '4', '5', '6', '7', '8', '9'];
  const dupIdx = rng.int(0, 9);
  let missIdx = rng.int(0, 9);
  while (missIdx === dupIdx) missIdx = rng.int(0, 9);
  const pool = [];
  for (let i = 0; i < 10; i++) {
    if (i === missIdx) continue;
    pool.push(digits[i]);
    if (i === dupIdx) pool.push(digits[i]);
  }
  // Fisher-Yates shuffle ensuring first digit != '0'
  for (let i = pool.length - 1; i > 0; i--) {
    const j = rng.int(0, i);
    [pool[i], pool[j]] = [pool[j], pool[i]];
  }
  if (pool[0] === '0') {
    const swapIdx = pool.findIndex((d) => d !== '0');
    [pool[0], pool[swapIdx]] = [pool[swapIdx], pool[0]];
  }
  const first10 = pool.join('');
  let product = 10;
  for (let i = 0; i < 10; i++) {
    let sum = (Number(first10[i]) + product) % 10;
    if (sum === 0) sum = 10;
    product = (sum * 2) % 11;
  }
  let check = 11 - product;
  if (check === 10) check = 0;
  const canonical = first10 + String(check);
  if (!isValidDeSteuerId(canonical)) throw new Error(`Invalid DE Steuer-ID ${canonical}`);
  return {
    canonical,
    rendered: grouped
      ? `${canonical.slice(0, 2)} ${canonical.slice(2, 5)} ${canonical.slice(5, 8)} ${canonical.slice(8)}`
      : canonical,
  };
}

/**
 * Generates hard-negative BOM / SKU / UDI / Part numbers that look superficially like PII
 * (e.g., 11-16 digit numeric suffixes, mobile-like prefixes, Luhn-valid serial suffixes)
 * to stress-test BOM/SKU preservation vs naive regex false positives.
 */
export function genHardNegativeCode(rng, kind = 'prefixed') {
  if (kind === 'prefixed') {
    const pattern = rng.int(0, 4);
    if (pattern === 0) return `BOM-138${rng.digits(8)}`;
    if (pattern === 1) return `SKU-${genBankCard(rng, false).canonical}`;
    if (pattern === 2) return `PART-2026-${rng.digits(6)}`;
    if (pattern === 3) return `UDI-01069${rng.digits(9)}`;
    return `LOT-${rng.digits(12)}`;
  }
  // Pure numeric industrial codes for technical columns (GTIN-13, UDI-DI, CNC serial, ERP mat ID)
  const p = rng.int(0, 3);
  if (p === 0) return `138${rng.digits(8)}`;          // 11-digit numeric part ID mimicking mobile
  if (p === 1) return `690123${rng.digits(7)}`;       // 13-digit GTIN-13
  if (p === 2) return `0401234${rng.digits(7)}`;      // 14-digit UDI-DI
  return genBankCard(rng, false).canonical;           // 16-digit Luhn-valid industrial barcode
}

/**
 * Applies realistic OCR scan degradation (line wraps + O->0 / l->1 / S->5 / B->8 confusions)
 * that stays recoverable by deterministic OCR-aware scrubbing.
 */
export function applyOcrNoise(str, rng, mode = 'recoverable') {
  if (mode === 'severe_unrecoverable') {
    // Drop 4 characters from the middle — genuinely unrecoverable by deterministic checksums!
    if (str.length >= 10) {
      return str.slice(0, 3) + '???' + str.slice(7);
    }
    return '###';
  }

  let out = str;
  // Optional line-wrap break inside PII
  if (rng.bool(0.55) && out.length >= 10) {
    const cut = Math.floor(out.length / 2);
    if (out[cut] === '-' || out[cut] === ' ') {
      out = out.slice(0, cut + 1) + '\n' + out.slice(cut + 1);
    } else {
      out = out.slice(0, cut) + '-\n' + out.slice(cut);
    }
  }

  // Up to 2 realistic OCR digit confusions (never corrupting IBAN/TW alpha prefix)
  const chars = out.split('');
  let subs = 0;
  const startOffset = /^[A-Z]/.test(out) ? 2 : 0;
  for (let i = startOffset; i < chars.length && subs < 2; i++) {
    if (chars[i] === '0' && rng.bool(0.45)) {
      chars[i] = 'O';
      subs++;
    } else if (chars[i] === '1' && rng.bool(0.45)) {
      chars[i] = rng.pick(['l', 'I']);
      subs++;
    } else if (chars[i] === '5' && rng.bool(0.25)) {
      chars[i] = 'S';
      subs++;
    } else if (chars[i] === '8' && rng.bool(0.2)) {
      chars[i] = 'B';
      subs++;
    }
  }
  return chars.join('');
}

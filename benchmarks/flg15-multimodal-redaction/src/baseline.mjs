/**
 * Realistic Naive Baseline: `raw_regex_text_replace`
 *
 * Represents the standard ~35-line regex text-replacement middleware teams commonly deploy
 * before building format-aware parsers:
 * - Treats every incoming document payload as raw UTF-8 text (corrupting binary `.xlsx` ZIPs)
 * - Runs unparsed regex patterns with Presidio-style `<REDACTED_...>` placeholders
 * - Lacks JSON/CSV/XML/MIME/Markdown AST parsing, BOM/SKU prefix & column awareness,
 *   checksum verification, Unicode evasion normalization, and OCR noise recovery
 */

const NAIVE_PATTERNS = [
  { type: 'EMAIL', re: /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g },
  { type: 'IBAN', re: /[A-Z]{2}\d{2}(?:[\s-]?[A-Z0-9]{4}){3,6}(?:[\s-]?[A-Z0-9]{1,4})?/g },
  { type: 'CN_ID', re: /[1-8]\d{16}[\dXx]/g },
  { type: 'BANK_CARD', re: /\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4,7}/g },
  { type: 'US_SSN', re: /\d{3}-\d{2}-\d{4}/g },
  { type: 'TW_NATIONAL_ID', re: /[A-Z][12]\d{8}/g },
  { type: 'JP_MYNUMBER', re: /\d{4}[\s-]?\d{4}[\s-]?\d{4}/g },
  { type: 'CN_MOBILE', re: /1[3-9]\d[\s-]?\d{4}[\s-]?\d{4}/g },
  { type: 'DE_STEUER_ID', re: /\d{2}[\s-]?\d{3}[\s-]?\d{3}[\s-]?\d{3}/g },
];

export function scrubWithRawRegexBaseline(input, format) {
  const isBuf = Buffer.isBuffer(input);
  let text = isBuf ? input.toString('utf8') : String(input);
  const findings = [];

  for (const { type, re } of NAIVE_PATTERNS) {
    re.lastIndex = 0;
    text = text.replace(re, (match) => {
      findings.push({ type, raw: match, replacement: `<${type}>` });
      return `<${type}>`;
    });
  }

  return {
    output: isBuf ? Buffer.from(text, 'utf8') : text,
    findings,
  };
}

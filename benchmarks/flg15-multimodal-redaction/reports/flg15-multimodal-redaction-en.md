# FLG-15 Technical Report: Zero-Dependency Multimodal Document & Table Pre-Model Redaction Engine and 5,000-Document Benchmark

**Date:** 2026-12-29  
**Benchmark ID:** `FLG-15`  
**Deterministic Seed:** `2026122908`  
**Corpus Combined SHA-256:** `7b12e34787871aa45a9c8720c12eadf0741930cff70607e952b5375b5ab95ed1`  
**Runtime:** Node.js `v24.10.0` (0 external runtime dependencies; independent test verification via Python 3 stdlib `zipfile`, `xml.etree.ElementTree`, and `email.parser`)

---

## 1. Executive Summary & Objective Applicability Boundaries

Enterprise AI adoption rarely deals with clean, plain-text chat messages. Production workflows across a **leading custom-furniture manufacturer** (CNC panel BOM exports, dealer order workbooks, handover tables) or a **medical-device enterprise** (UDI service NDJSON logs, clinical escalation email threads, scanned calibration invoices) pass **structured files and noisy OCR exports** into retrieval pipelines and foundation models.

### Applicability Boundaries First

Before committing engineering effort to a format-preserving pre-model gateway, teams should apply objective selection criteria:

1. **When lightweight tools are the better choice**: For **1-to-2 week POCs**, personal productivity tasks, or single-team internal prototypes without strict cross-department PII audit obligations, lightweight builders such as **Dify**, **Coze**, or **n8n** deliver faster iteration with far lower operational overhead.
2. **When format-preserving pre-model redaction is required**: Multi-department production deployments ingesting CSV, JSON/NDJSON, OpenXML `.xlsx`, RFC-5322 `.eml`, Markdown/HTML tables, and OCR scans where downstream parsers, RAG chunkers, or analytics scripts require **100% file syntax validity** AND industrial identifiers (BOM, SKU, Part-No, UDI, GTIN-13) must survive untouched.
3. **Hard limitations**: Deterministic parsing and checksum validation cannot inspect rasterized image-only PDFs without an upstream OCR layer, cannot open password-encrypted OLE2 `.xlsx` archives without KMS decryption, and intentionally decline to guess severely truncated (>3 dropped character) OCR spans.

---

## 2. Why Naive Raw-Text Regex Redaction Fails in Production

When engineering teams plug a conventional ~35-line regex text scrubber (`raw_regex_text_replace`) in front of document uploads, four distinct structural failure modes emerge immediately:

1. **Binary Office Container Destruction (`.xlsx`)**: Running UTF-8 text regex directly over compressed `.xlsx` bytes corrupts DEFLATE streams with replacement characters (`0.00%` structural validity, `0.00%` recall). Even in our diagnostic ablation (`n = 100`) where a naive script unzips the archive first and applies `<TYPE>` regex replacement across raw XML strings, **100% (`100 / 100`) fail XML well-formedness** due to unescaped `<...>` angle brackets and invalid non-numeric values inside OpenXML `<v>` numeric cells.
2. **JSON / NDJSON Syntax Breakage**: Legacy ERP APIs frequently serialize mobile numbers or serial numbers as unquoted JSON integers (`"contact_phone": 13812345678`, `"serial_no": 6901234567892`). Raw regex substitutes unquoted `<CN_MOBILE>` directly into JSON syntax, yielding **0.00% `JSON.parse()` validity** across 840 JSON/NDJSON documents.
3. **RFC-5322 & HTML Table Corruption**: Naive email regexes mangle `Message-ID` routing headers and turn `From: Coordinator <a@b.example>` into double-bracketed `<<EMAIL>>` (`0.00%` `.eml` validity). Inside HTML `<table>` cells, unescaped `<EMAIL>` tokens inject unclosed pseudo-tags that break strict HTML/XHTML DOM parsing (`0.00%` validity on HTML tables -> `50.00%` combined on Markdown/HTML).
4. **Industrial BOM / SKU / UDI Destruction**: Without `\b`-bounded technical prefix guards (`BOM-`, `SKU-`, `PART-`, `UDI-`, `LOT-`) and column/field-header awareness (`part_no`, `sku_id`, `bom_code`, `serial_no`), naive regexes misclassify 11-to-16 digit industrial codes as phone numbers, bank cards, or tax IDs — destroying **89.48%** of protected BOM/SKU tokens (`10.52%` preservation) and triggering **99.63% false positives** (`797 / 800`) on clean hard-negative documents.

---

## 3. Architecture of the Zero-Dependency Engine

All components run purely on Node.js 22+ built-ins (`node:zlib`, `node:crypto`, `node:fs`, `node:path`).

### 3.1 Deterministic Checksum & Normalization Core (`src/pii-core.mjs`)

- **Offset-Preserving Evasion Normalizer**: Strips zero-width/BiDi characters (`U+200B..U+200F`, `U+202A..U+202E`, `U+2060..U+2069`, `U+FEFF`, `U+00AD`), folds full-width ASCII (`U+FF01..U+FF5E`), and maps Cyrillic/Greek homoglyphs back to ASCII while tracking exact original byte/character offsets (`mapStart`/`mapEnd`).
- **9 Mathematical Checksum & Format Validators**:
  1. **CN Resident ID (`CN_ID`)**: GB 11643-1999 province table, leap-year calendar validation, ISO 7064 Mod 11-2 check digit (`10X98765432`).
  2. **CN Mobile (`CN_MOBILE`)**: Validated 3-digit carrier prefix + 8 digits, optional `+86` prefix.
  3. **Bank Card (`BANK_CARD`)**: Validated IIN/BIN prefix (UnionPay `62`, Visa `4`, Mastercard `51-55`/`2221-2720`, Amex `34`/`37`, Discover, JCB) + Luhn Mod-10 checksum.
  4. **IBAN (`IBAN`)**: ISO 13616 per-country exact length enforcement + BigInt `Mod-97-10 === 1n`.
  5. **US SSN (`US_SSN`)**: Reserved area/group/serial filtering (`000`/`666`/`900-999`) + strict `3-2-4` shape check in OCR mode.
  6. **Email (`EMAIL`)**: RFC-5322 practical syntax + OCR space-around-`@` recovery; excludes `.invalid` redacted placeholders.
  7. **Japanese MyNumber (`JP_MYNUMBER`)**: Ordinance of MIC No. 85 (2014) weighted Mod-11 check digit.
  8. **Taiwan National ID (`TW_NATIONAL_ID`)**: Letter-code expansion + weighted Mod-10 check digit.
  9. **German Steuer-ID (`DE_STEUER_ID`)**: BZSt digit-frequency invariant (exact duplicate/triple constraint, no 3 consecutive identical digits) + ISO 7064 Mod 11,10 checksum.
- **Format-Safe Deterministic Tokens**: Outputs `[REDACTED:TYPE#hex6]` (ASCII only: zero quotes, commas, pipes, newlines, or XML angle brackets) or RFC-5322 compliant `redacted-hex8@redacted.invalid` for email address headers.
- **Dual-Layer BOM/SKU Protection**: Combines `TECHNICAL_PREFIX_RE` (`BOM-`, `SKU-`, `PART-`, `PN-`, `UDI-`, `LOT-`, `SN-`, `PO-`, `WO-`, etc.) with tabular/JSON schema awareness (`isTechnicalFieldName`).

### 3.2 Pure Zero-Dependency ZIP + OpenXML `.xlsx` Codec (`src/xlsx-codec.mjs`)

Implements a complete standards-compliant ZIP reader/writer (`node:zlib` `inflateRawSync`/`deflateRawSync`, IEEE 802.3 CRC-32 verification, Local File Headers, Central Directory, EOCD) plus OpenXML `.xlsx` builder and scrubber:

- Reads Row 1 headers per worksheet to separate BOM/SKU/Part columns from PII and free-text columns.
- Scrubs PII in **shared strings (`xl/sharedStrings.xml`)**, **inline strings (`t="inlineStr"`)**, and **formula-cached strings (`t="str"`)** while escaping `&amp;`, `&lt;`, `&gt;`, `&quot;`, `&apos;`.
- Detects Excel-numeric-formatted PII cells (e.g., `<c r="G2"><v>13812345678</v></c>`) in non-technical columns and cleanly converts them into valid OOXML `<c r="G2" t="inlineStr"><is><t>[REDACTED:CN_MOBILE#...]</t></is></c>`, preserving schema validity.
- Preserves all `<f>...</f>` formulas (`SUM(...)`) verbatim and zeroes out unreferenced raw PII entries in `xl/sharedStrings.xml` so zero raw PII lingers inside the compressed archive.

### 3.3 Five Additional Format-Preserving Scrubbers (`src/format-scrubbers.mjs`)

- **CSV (`scrubCsv`)**: Full RFC-4180 state-machine parser/serializer handling quoted commas, embedded newlines, escaped `""`, and column-header routing; fails closed on unclosed quotes.
- **JSON / NDJSON (`scrubJson`, `scrubNdjson`)**: Recursive AST traversal preserving exact key order, numeric/boolean types, and pretty/compact layout while reporting exact JSONPaths (`$.records[0].customer.contact_phone`, `line[1].$.distributor.de_steuer_id`).
- **Email (`.eml`) (`scrubEml`)**: RFC-5322 header unfolding, routing-header preservation (`Message-ID`, `Date`, `MIME-Version`, `Content-Type` boundaries), recursive MIME multipart traversal (`text/plain` with preserved `> ` quote depth + `text/html` table-aware scrubbing), and safe pass-through + audit warning for binary base64 attachments.
- **Markdown / HTML Tables (`scrubMarkdownTable`)**: Preserves GFM pipe column counts, alignment rows (`| :--- | ---: |`), escaped `\|`, and HTML `<table>` DOM structure & attributes.
- **OCR-Noisy Text (`scrubOcrText`)**: Exact-length linear token collectors (`collectOcrDigits`, `collectOcrIban`) that bridge arbitrary line-wrap breaks (`-\n`, `\n`) and repair bounded OCR substitutions (`O`->`0`, `l`/`I`/`|`->`1`, `S`->`5`, `B`->`8`, `Z`->`2`) without greedy spillover across adjacent lines.

---

## 4. `FLG-15` 5,000-Document Benchmark Methodology & Exact Results

### 4.1 Corpus Composition (`seed = 2026122908`)

- **5,000 total documents** (`5.53 MB` raw serialized payload across 6 formats):
  - `4,200` PII-bearing documents (`700` per format) containing `30,257` expected PII entities.
  - `800` hard-negative documents (`140` CSV, `140` JSON/NDJSON, `130` `.xlsx`, `130` `.eml`, `130` MD/HTML, `130` OCR) containing zero PII and dense BOM/SKU/UDI/GTIN codes (`31,886` protected tokens total).
  - Includes **20 intentionally unrecoverable/out-of-scope boundary entities** inside the main corpus (`14` severely truncated >3-char-drop OCR mobile numbers + `6` PII tokens inside base64-encoded binary PDF email attachments) to keep recall reporting grounded and transparent.

### 4.2 Exact Measured Performance Across All 6 Formats

| System | Format | Docs | Validity % | TP | FP | FN | Precision % | Recall % | F1 % | Hard-Neg FP % | BOM Preserved % | Throughput (docs/s) | MB/s | p50 (ms) | p95 (ms) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `raw_regex_text_replace` | `csv` | 840 | 100.00% | 7,036 | 8,551 | 0 | 45.14% | 100.00% | 62.20% | 100.00% | 13.61% | 51,341.7 | 38.65 | 0.0190 | 0.0288 |
| `raw_regex_text_replace` | `json_ndjson` | 840 | 0.00% | 5,283 | 9,636 | 0 | 35.41% | 100.00% | 52.30% | 100.00% | 9.75% | 41,855.8 | 52.44 | 0.0214 | 0.0353 |
| `raw_regex_text_replace` | `xlsx` | 830 | 0.00% | 0 | 0 | 7,040 | 100.00% | 0.00% | 0.00% | 100.00% | 0.00% | 24,991.1 | 62.02 | 0.0389 | 0.0497 |
| `raw_regex_text_replace` | `eml` | 830 | 0.00% | 3,500 | 5,658 | 6 | 38.22% | 99.83% | 55.27% | 100.00% | 21.08% | 55,928.8 | 56.84 | 0.0170 | 0.0225 |
| `raw_regex_text_replace` | `markdown_html` | 830 | 50.00% | 5,292 | 5,463 | 0 | 49.21% | 100.00% | 65.96% | 100.00% | 13.20% | 87,341.4 | 49.31 | 0.0113 | 0.0161 |
| `raw_regex_text_replace` | `ocr_text` | 830 | 100.00% | 537 | 1,444 | 1,563 | 27.11% | 25.57% | 26.32% | 97.69% | 19.10% | 200,199.2 | 51.27 | 0.0049 | 0.0062 |
| **`raw_regex_text_replace`** | **`overall`** | **5,000** | **41.70%** | **21,648** | **30,752** | **8,609** | **41.31%** | **71.55%** | **52.38%** | **99.63%** | **10.52%** | **26,901.5** | **28.35** | **0.0173** | **0.0415** |
| `nexusclaw_gateway` | `csv` | 840 | **100.00%** | 7,036 | 0 | 0 | **100.00%** | **100.00%** | **100.00%** | **0.00%** | **100.00%** | 14,846.1 | 11.18 | 0.0632 | 0.1093 |
| `nexusclaw_gateway` | `json_ndjson` | 840 | **100.00%** | 5,283 | 0 | 0 | **100.00%** | **100.00%** | **100.00%** | **0.00%** | **100.00%** | 15,339.1 | 19.22 | 0.0574 | 0.1068 |
| `nexusclaw_gateway` | `xlsx` | 830 | **100.00%** | 7,040 | 0 | 0 | **100.00%** | **100.00%** | **100.00%** | **0.00%** | **100.00%** | 3,835.5 | 9.52 | 0.2506 | 0.3598 |
| `nexusclaw_gateway` | `eml` | 830 | **100.00%** | 3,500 | 0 | 6 | **100.00%** | **99.83%** | **99.91%** | **0.00%** | **100.00%** | 9,390.4 | 9.54 | 0.0994 | 0.1388 |
| `nexusclaw_gateway` | `markdown_html` | 830 | **100.00%** | 5,292 | 0 | 0 | **100.00%** | **100.00%** | **100.00%** | **0.00%** | **100.00%** | 21,395.6 | 12.08 | 0.0430 | 0.0670 |
| `nexusclaw_gateway` | `ocr_text` | 830 | **100.00%** | 2,086 | 0 | 14 | **100.00%** | **99.33%** | **99.67%** | **0.00%** | **100.00%** | 26,574.5 | 6.81 | 0.0338 | 0.0652 |
| **`nexusclaw_gateway`** | **`overall`** | **5,000** | **100.00%** | **30,237** | **0** | **20** | **100.00%** | **99.93%** | **99.97%** | **0.00%** | **100.00%** | **6,657.1** | **7.02** | **0.0637** | **0.2767** |

---

## 5. Honest Residual Failure Audit (22 Documented Boundary Cases)

Rather than claiming blanket protection across arbitrary files, `results/residual-failure-audit.json` records **22 live-probed boundary cases** organized by root cause and architectural mitigation:

| Severity | Key Residual Failure Modes | Root Cause | Recommended Gateway Mitigation |
| :--- | :--- | :--- | :--- |
| **High** | Severely degraded OCR (`>3` dropped chars, e.g. `138???5678`), rasterized image-only PDFs, encrypted OLE2 `.xlsx` streams, base64 binary `.eml` attachments, colloquial phonetic dictation (`"one three eight..."`) | Deterministic text/OOXML engines cannot read pixel bitmaps or AES-encrypted containers, and intentionally avoid wild guesses on heavily mutilated strings | Enforce OCR word-confidence quarantine (`<0.80`), fail-closed HTTP 422 on encrypted OOXML, recursive attachment sandboxing, and ASR numeral normalization for voice logs |
| **Medium** | Cross-cell split PII (`col_a="13812"`, `col_b="345678"`), Excel formula concatenation (`=CONCATENATE(...)`), steganographic JSON key splitting, malformed CSV/CRC fail-closed inputs, rotated 90-deg OCR column interleave, base64-encoded JSON strings, `quoted-printable` `=\r\n` soft breaks, HTML decimal entity obfuscation (`&#49;`), nested `.csv.gz` archives, quasi-identifier linkage, cross-document stitched exfiltration | Cell/field isolation prioritizes schema safety and low false positives; arbitrary nested decompression carries zip-bomb DoS risk | Pair per-document format scrubber with session-level prompt-assembly DLP, zip-bomb-bounded archive unpacking (`depth<=2`, `ratio<=20x`), and optional `quoted-printable`/numeric-entity decoders |
| **Low** | Bare unlabeled 11-digit numeric part ID copied into unstructured free-text `remarks` (conservative redaction), legacy checksum-free 15-digit CN IDs, unlabeled compact 9-digit SSNs, inline SVG `<path>` outline text | Inherent ambiguity between bare numeric strings and unprefixed industrial IDs when column metadata is absent | Enforce canonical `BOM-`/`SKU-`/`PN-` prefixes in free-text remarks and strip inline `<svg>` graphics prior to text prompts |

---

## 6. Independent Verification & Reproducibility

Every generated and scrubbed `.xlsx` workbook (including `samples/distributor-export.xlsx`, `samples/scrubbed/distributor-export.xlsx`, and 25 randomly sampled scrubbed corpus `.xlsx` files) is independently validated in `test/multimodal.test.mjs` using Python 3's standard library `zipfile.ZipFile.testzip()` and `xml.etree.ElementTree.fromstring()`. Scrubbed `.eml` output is independently parsed via Python 3 `email.parser.BytesParser`.

Execute the entire reproducible pipeline (`gen` + `bench` + `charts` + `test`) with:

```bash
npm run all
```

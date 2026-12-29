# FLG-15: Zero-Dependency Multimodal Document & Table Pre-Model Redaction Engine + 5,000-Document Benchmark

[![Zero Runtime Dependencies](https://img.shields.io/badge/dependencies-0%20runtime-0F766E)](#architecture)
[![Node.js 22+](https://img.shields.io/badge/node-%3E%3D22.0.0-2563EB)](#reproducibility)
[![License Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-475569)](./package.json)

A **100% zero-dependency** Node.js 22+ format-preserving pre-model PII redaction engine and deterministic **5,000-document benchmark (`seed = 2026122908`)** covering six real enterprise document and tabular formats:

1. **RFC-4180 CSV** (`scrubCsv`) — quoted commas, embedded multiline notes, escaped `""`, header-aware BOM/SKU column preservation.
2. **JSON & NDJSON** (`scrubJson`, `scrubNdjson`) — recursive AST traversal, exact JSONPath reporting, numeric/boolean type preservation, safe numeric PII field conversion.
3. **Real OpenXML `.xlsx`** (`scrubXlsx` + `src/xlsx-codec.mjs`) — pure zero-dep ZIP (`node:zlib` DEFLATE + IEEE 802.3 CRC-32) and OOXML workbook scrubber rewriting `xl/sharedStrings.xml`, inline strings (`t="inlineStr"`), and raw Excel numeric PII cells into valid OOXML `inlineStr` while preserving live formulas (`SUM(...)`), XML escaping, and BOM/SKU columns.
4. **RFC-5322 + MIME `.eml` Email** (`scrubEml`) — preserves `Message-ID` and MIME multipart boundaries, maintains valid RFC-5322 `addr-spec` in `From`/`To`/`Cc`/`Reply-To`, scrubs `Subject`, quoted threads (`> `, `>> `), and HTML table parts, while auditing skipped binary base64 attachments.
5. **Markdown & HTML Tables** (`scrubMarkdownTable`) — preserves GFM pipe column counts, alignment separator rows (`| :--- | ---: |`), escaped pipes `\|`, HTML `<table>/<thead>/<tbody>/<tr>/<th>/<td>` DOM integrity, and BOM/SKU columns.
6. **OCR-Noisy Text** (`scrubOcrText`) — linear exact-length token collector resilient to hyphenated/whitespace line wraps (`138-1234-\n5678`, `DE89 3704\n0044 ...`), OCR confusions (`O`->`0`, `l`/`I`->`1`, `S`->`5`, `B`->`8`), ZWSP/BiDi/full-width obfuscation, and spaced email addresses while preserving industrial BOM/SKU/UDI identifiers.

---

## Objective Applicability Boundaries (Read Before Adopting)

- **When NOT to use this engine**: For **1-to-2 week single-team POCs**, personal productivity automations, or non-regulated internal chatbots handling plain short chat prompts, lightweight workflow tools such as **Dify**, **Coze**, or **n8n** are simpler to operate and faster to ship.
- **When this engine IS appropriate**: Regulated multi-department enterprise pipelines (such as a leading custom-furniture manufacturer exporting BOM/dealer workbooks, a medical-device enterprise syncing UDI service logs, or cross-border ERP teams processing `.xlsx`, `.csv`, `.ndjson`, `.eml`, HTML tables, and OCR invoices) where raw text regex redaction either corrupts machine-readable file formats or destroys BOM/SKU/Part numbers.
- **What deterministic redaction cannot cover alone**: Rasterized image-only PDFs without an OCR text layer, password-encrypted OLE2 `.xlsx` streams, severe >3-character-drop OCR scans, binary MIME attachments, and colloquial phonetic dictation require upstream OCR/KMS/sandbox or NER layers (see the 22-case [Residual Failure Audit](./results/residual-failure-audit.json)).

---

## Headline 5,000-Document Benchmark Results (`seed = 2026122908`, `Node.js v24.10.0`)

Corpus: **5,000 synthetic desensitized enterprise documents** (`4,200` PII-bearing + `800` hard-negative BOM/SKU/UDI docs, **30,257** checksum-valid PII entities across 9 identifier families, **31,886** protected technical codes; combined SHA-256 `7b12e34787871aa45a9c8720c12eadf0741930cff70607e952b5375b5ab95ed1`).

![FLG-15 Overall Structural Validity and F1](./charts/flg15-syntax-validity-and-f1.svg)

| Metric (5,000 Documents) | Baseline (`raw_regex_text_replace`) | NexusClaw (`format_preserving_gateway`) | Delta |
| :--- | ---: | ---: | ---: |
| **Post-Redaction Structural Validity** | 41.70% (2,085 / 5,000) | **100.00% (5,000 / 5,000)** | **+58.30 pp** |
| **Entity Precision** | 41.31% (30,752 FP) | **100.00% (0 FP)** | **+58.69 pp** |
| **Entity Recall** | 71.55% (8,609 FN) | **99.93% (20 boundary FN)** | **+28.38 pp** |
| **Entity F1 Score** | 52.38% | **99.97%** | **+47.59 pp** |
| **Hard-Negative Doc FP Rate (`n=800`)** | 99.63% (797 / 800) | **0.00% (0 / 800)** | **-99.63 pp** |
| **BOM / SKU Preservation (`n=31,886`)** | 10.52% (3,353 / 31,886) | **100.00% (31,886 / 31,886)** | **+89.48 pp** |
| **Throughput (Single Thread)** | 26,901.5 docs/s (28.35 MB/s) | **6,657.1 docs/s (7.02 MB/s)** | Real ZIP+AST parsing |
| **Latency (p50 / p95 / p99)** | 0.0173 / 0.0415 / 0.0494 ms | **0.0637 / 0.2767 / 0.3528 ms** | Sub-millisecond |

### Per-Format Breakdown Across All 6 Formats

![FLG-15 Per-Format Comparison](./charts/flg15-per-format-comparison.svg)

| Format | Docs | Baseline Validity | NexusClaw Validity | Baseline F1 | NexusClaw F1 (P / R) | Baseline BOM Preserved | NexusClaw BOM Preserved | NexusClaw Throughput | NexusClaw p50 / p95 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **CSV (RFC-4180)** | 840 | 100.00% | **100.00%** | 62.20% | **100.00%** (100.00% / 100.00%) | 13.61% | **100.00%** | 14,846.1 docs/s (11.18 MB/s) | 0.0632 / 0.1093 ms |
| **JSON / NDJSON** | 840 | 0.00% | **100.00%** | 52.30% | **100.00%** (100.00% / 100.00%) | 9.75% | **100.00%** | 15,339.1 docs/s (19.22 MB/s) | 0.0574 / 0.1068 ms |
| **OpenXML `.xlsx`** | 830 | 0.00% | **100.00%** | 0.00% | **100.00%** (100.00% / 100.00%) | 0.00% | **100.00%** | 3,835.5 docs/s (9.52 MB/s) | 0.2506 / 0.3598 ms |
| **Email (`.eml`)** | 830 | 0.00% | **100.00%** | 55.27% | **99.91%** (100.00% / 99.83%) | 21.08% | **100.00%** | 9,390.4 docs/s (9.54 MB/s) | 0.0994 / 0.1388 ms |
| **MD / HTML Tables** | 830 | 50.00% | **100.00%** | 65.96% | **100.00%** (100.00% / 100.00%) | 13.20% | **100.00%** | 21,395.6 docs/s (12.08 MB/s) | 0.0430 / 0.0670 ms |
| **OCR-Noisy Text** | 830 | 100.00% | **100.00%** | 26.32% | **99.67%** (100.00% / 99.33%) | 19.10% | **100.00%** | 26,574.5 docs/s (6.81 MB/s) | 0.0338 / 0.0652 ms |

> Diagnostic `.xlsx` Ablation (`n = 100`): Even if a naive script unzips `.xlsx` archives before running raw `<TYPE>` regex replacement on inner XML files, **0.00% (0 / 100)** remain valid XML (`100 / 100` fail strict XML well-formedness due to unescaped angle brackets and numeric `<v>` schema corruption).

![FLG-15 Throughput and Latency](./charts/flg15-throughput-latency.svg)

---

## Real Enterprise Samples & Verified Scrubbed Outputs

Six realistic desensitized enterprise sample documents and their scrubbed counterparts are included under `samples/` and `samples/scrubbed/`:

| Raw Sample | Scrubbed Output | Format | Verified Properties |
| :--- | :--- | :--- | :--- |
| [`samples/orders-bom.csv`](./samples/orders-bom.csv) | [`samples/scrubbed/orders-bom.csv`](./samples/scrubbed/orders-bom.csv) | RFC-4180 CSV | Quoted commas, embedded newlines, escaped `""`, BOM/SKU/Part columns preserved |
| [`samples/api-tickets.ndjson`](./samples/api-tickets.ndjson) | [`samples/scrubbed/api-tickets.ndjson`](./samples/scrubbed/api-tickets.ndjson) | NDJSON | Valid per-line `JSON.parse()`, exact JSONPaths, UDI/BOM preserved, numeric mobile safely converted |
| [`samples/distributor-export.xlsx`](./samples/distributor-export.xlsx) | [`samples/scrubbed/distributor-export.xlsx`](./samples/scrubbed/distributor-export.xlsx) | Real OpenXML `.xlsx` | Multi-sheet ZIP+XML verified by Python `zipfile.testzip()` + `xml.etree.ElementTree`, live `SUM()` formulas intact |
| [`samples/support-thread.eml`](./samples/support-thread.eml) | [`samples/scrubbed/support-thread.eml`](./samples/scrubbed/support-thread.eml) | RFC-5322 + MIME | Verified by Python `email.parser.BytesParser`, MIME boundaries & `Message-ID` preserved, quoted `> ` threads intact |
| [`samples/handover-table.md`](./samples/handover-table.md) | [`samples/scrubbed/handover-table.md`](./samples/scrubbed/handover-table.md) | Markdown + HTML Table | Pipe column alignment, escaped `\|`, and embedded `<table class="settlement-table">` DOM intact |
| [`samples/scanned-invoice-ocr.txt`](./samples/scanned-invoice-ocr.txt) | [`samples/scrubbed/scanned-invoice-ocr.txt`](./samples/scrubbed/scanned-invoice-ocr.txt) | OCR-Noisy Text | Line-wrapped mobile/IBAN/CN-ID, `O`->`0`/`l`->`1`, ZWSP, and spaced email redacted; BOM/SKU/UDI intact |

---

## Quick Usage (Zero Dependencies)

```js
import { readFileSync, writeFileSync } from 'node:fs';
import {
  scrubCsv,
  scrubJson,
  scrubNdjson,
  scrubXlsx,
  scrubEml,
  scrubMarkdownTable,
  scrubOcrText,
} from './src/index.mjs';

const xlsxBuf = readFileSync('./samples/distributor-export.xlsx');
const { output, findings } = scrubXlsx(xlsxBuf);
writeFileSync('./out-scrubbed.xlsx', output);
console.log(`Redacted ${findings.length} PII entities across OpenXML sheets.`);
```

---

## Reproducibility & Repository Layout

Run the full pipeline (deterministic corpus & sample generation, 5,000-document benchmark, SVG chart generation, and 28 automated tests including Python `zipfile`/`ElementTree`/`email.parser` verification):

```bash
npm run all
```

```text
49-multimodal-document-and-table-redaction-engine/
  src/
    pii-core.mjs             # 9 checksum PII validators, Unicode/homoglyph normalizer, OCR collector, BOM/SKU guard
    xlsx-codec.mjs           # Pure zero-dep ZIP (CRC-32 + DEFLATE) + OpenXML .xlsx reader/writer/scrubber
    format-scrubbers.mjs     # RFC-4180 CSV, JSON/NDJSON AST, XLSX, RFC-5322 EML, MD/HTML Table, OCR scrubbers
    baseline.mjs             # Realistic raw_regex_text_replace baseline
    validators.mjs           # Independent strict structural validators for all 6 formats
    prng.mjs                 # Deterministic Mulberry32 PRNG (seed=2026122908) & synthetic checksum generators
    index.mjs                # Unified public API entrypoint
  scripts/
    generate-corpus.mjs      # Generates 5,000-doc corpus + 6 enterprise samples & scrubbed outputs
    run-benchmark.mjs        # Runs 5,000-doc benchmark + diagnostic XLSX ablation + 22-case residual audit
    generate-charts.mjs      # Generates 3 pure-English SVG charts
  samples/                   # 6 real enterprise sample files + samples/scrubbed/ verified outputs
  corpus/                    # Deterministic manifest + 5,000 synthetic docs (including 830 real .xlsx buffers)
  results/                   # flg15-benchmark-results.json, format-metrics.csv, residual-failure-audit.json
  charts/                    # 3 pure-English SVG charts
  dataset-cards/             # Hugging Face, Zenodo, and ModelScope dataset cards
  reports/                   # Technical reports in English (EN) and Simplified Chinese (ZH)
  test/
    multimodal.test.mjs      # 28 automated tests including independent Python zipfile/ElementTree/email verification
```

---

## Reports & Dataset Cards

- Technical Report (English): [`reports/flg15-multimodal-redaction-en.md`](./reports/flg15-multimodal-redaction-en.md)
- Technical Report (Chinese): [`reports/flg15-multimodal-redaction-zh.md`](./reports/flg15-multimodal-redaction-zh.md)
- Residual Failure Audit (22 Cases): [`results/residual-failure-audit.json`](./results/residual-failure-audit.json)
- Hugging Face Card: [`dataset-cards/huggingface-dataset-card.md`](./dataset-cards/huggingface-dataset-card.md)
- Zenodo Metadata: [`dataset-cards/zenodo-metadata.json`](./dataset-cards/zenodo-metadata.json)
- ModelScope Card: [`dataset-cards/modelscope-dataset-card-zh.md`](./dataset-cards/modelscope-dataset-card-zh.md)

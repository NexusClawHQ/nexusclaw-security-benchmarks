---
license: apache-2.0
task_categories:
  - token-classification
  - text-classification
language:
  - en
  - zh
  - de
  - ja
tags:
  - pii-redaction
  - format-preserving-dlp
  - openxml-xlsx
  - rfc4180-csv
  - rfc5322-eml
  - ocr-pii-scrubbing
  - enterprise-ai-governance
  - benchmark
  - synthetic
size_categories:
  - 1K<n<10K
pretty_name: "FLG-15: Multimodal Document & Table Pre-Model Redaction Benchmark (5,000 Documents)"
---

# FLG-15: Multimodal Document & Table Pre-Model Redaction Benchmark

## Applicability Boundaries First

Before adopting a format-preserving pre-model redaction gateway, evaluate whether your deployment actually needs it:

- **1-to-2 week single-team POCs, personal automations, or non-regulated prototypes**: Lightweight workflow builders such as **Dify**, **Coze**, or **n8n** with built-in prompt templates are faster to stand up and operationally simpler.
- **Enterprise multi-department production workflows**: When manufacturing, medical-device, or cross-border operations feed CSV BOM exports, JSON/NDJSON ERP streams, real OpenXML `.xlsx` workbooks, RFC-5322 `.eml` support threads, Markdown/HTML handover tables, and OCR-noisy scans into external or private LLMs, naive raw-text regex redaction corrupts structured files and destroys industrial BOM/SKU/UDI codes. That is the engineering scope addressed by `FLG-15`.

## Dataset Summary

`FLG-15` is a deterministic, 100% synthetic and desensitized 5,000-document benchmark (`seed = 2026122908`, combined SHA-256 `7b12e34787871aa45a9c8720c12eadf0741930cff70607e952b5375b5ab95ed1`) designed to evaluate **format-preserving pre-model PII redaction** across six enterprise document modalities:

- **4,200 PII-bearing documents** (`700` per format) containing **30,257** mathematically valid synthetic PII entities spanning 9 regional identifier families: GB 11643-1999 CN Resident ID, CN Mobile, Luhn-validated Bank Card, ISO 13616 IBAN (Mod-97), US SSN, Email, Japanese MyNumber (Ordinance No. 85 Mod-11), Taiwan National ID (weighted Mod-10), and German Steuer-ID (BZSt ISO 7064 Mod 11,10).
- **800 hard-negative documents** (`140` CSV, `140` JSON/NDJSON, `130` `.xlsx`, `130` `.eml`, `130` Markdown/HTML tables, `130` OCR text) packed with realistic industrial BOM, SKU, Part-Number, UDI, GTIN-13, and Luhn-passing serial codes (**31,886** protected technical tokens across all 5,000 docs) to expose false-positive destruction in naive scrubbers.
- **Desensitized enterprise domains**: leading custom-furniture manufacturer BOM/order workflows, medical-device enterprise field-service/UDI workflows, and cross-border industrial settlement exports. **Zero real PII and zero real customer names.**

## Format Distribution & Measured Results (`Node.js v24.10.0`, Zero Dependencies)

| Format | Docs (PII / Hard-Neg) | Baseline Validity | NexusClaw Validity | Baseline F1 | NexusClaw F1 (P / R) | Baseline BOM Preserved | NexusClaw BOM Preserved | NexusClaw Hard-Neg FP | NexusClaw Throughput |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| CSV (RFC-4180) | 840 (700 / 140) | 100.00% | **100.00%** | 62.20% | **100.00%** (100.00% / 100.00%) | 13.61% | **100.00%** | **0.00%** | 14,846.1 docs/s |
| JSON / NDJSON | 840 (700 / 140) | 0.00% | **100.00%** | 52.30% | **100.00%** (100.00% / 100.00%) | 9.75% | **100.00%** | **0.00%** | 15,339.1 docs/s |
| Real OpenXML `.xlsx` | 830 (700 / 130) | 0.00% | **100.00%** | 0.00% | **100.00%** (100.00% / 100.00%) | 0.00% | **100.00%** | **0.00%** | 3,835.5 docs/s |
| Email (`.eml` RFC-5322) | 830 (700 / 130) | 0.00% | **100.00%** | 55.27% | **99.91%** (100.00% / 99.83%) | 21.08% | **100.00%** | **0.00%** | 9,390.4 docs/s |
| MD / HTML Tables | 830 (700 / 130) | 50.00% | **100.00%** | 65.96% | **100.00%** (100.00% / 100.00%) | 13.20% | **100.00%** | **0.00%** | 21,395.6 docs/s |
| OCR-Noisy Text | 830 (700 / 130) | 100.00% | **100.00%** | 26.32% | **99.67%** (100.00% / 99.33%) | 19.10% | **100.00%** | **0.00%** | 26,574.5 docs/s |
| **Overall (5,000 Docs)** | **5,000 (4,200 / 800)** | **41.70%** | **100.00%** | **52.38%** | **99.97%** (100.00% / 99.93%) | **10.52%** | **100.00%** | **0.00%** | **6,657.1 docs/s (7.02 MB/s)** |

## Honest Residual Failure Audit (22 Documented Boundary Cases)

In the 5,000-document run, the NexusClaw gateway recorded **0 false positives** and **20 false negatives** (`30,237 / 30,257` entities):

- **14 OCR entities** with severe >3-character drop (`138???5678`) where deterministic checksum recovery intentionally refuses guessing to avoid false positives.
- **6 EML entities** embedded inside base64-encoded binary `application/pdf` attachments where the text/MIME gateway preserves binary integrity and emits a `SKIPPED_BINARY_BASE64_ATTACHMENT` audit warning.

An additional 22 executable boundary probes are archived in `results/residual-failure-audit.json`, documenting rasterized image-only PDFs, encrypted OLE2/CFB `.xlsx` workbooks, colloquial phonetic dictation, cross-cell split PII, Excel formula-derived concatenation, quoted-printable soft line breaks, and cross-document stitched exfiltration.

## Reproducibility

```bash
npm run all
```

Zero external runtime dependencies (Node.js 22+ built-ins only; Python 3 stdlib `zipfile`, `xml.etree.ElementTree`, and `email.parser` used solely for independent test verification).

## License

Apache-2.0

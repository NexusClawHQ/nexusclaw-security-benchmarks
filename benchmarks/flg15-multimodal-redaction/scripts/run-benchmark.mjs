import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { performance } from 'node:perf_hooks';
import {
  scrubDocument,
  scrubWithRawRegexBaseline,
  validateDocument,
  readXlsx,
  parseZip,
  buildZip,
  checkXmlWellFormed,
} from '../src/index.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, '..');
const CORPUS_DIR = join(ROOT, 'corpus');
const RESULTS_DIR = join(ROOT, 'results');

mkdirSync(RESULTS_DIR, { recursive: true });

function loadNdjson(filePath) {
  const lines = readFileSync(filePath, 'utf8').split('\n').filter((l) => l.trim().length > 0);
  return lines.map((l) => JSON.parse(l));
}

function normVal(type, val) {
  const s = String(val || '');
  if (type === 'EMAIL') return s.replace(/\s+/g, '').toLowerCase();
  return s.replace(/[\s\r\n-]+/g, '').toUpperCase();
}

function percentile(sorted, p) {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length));
  return sorted[idx];
}

function round(n, digits = 2) {
  const f = 10 ** digits;
  return Math.round(n * f) / f;
}

function extractSearchableText(subformat, output, isValid) {
  if (subformat === 'xlsx') {
    if (!isValid) return '';
    try {
      const wb = readXlsx(output);
      const chunks = [];
      for (const sheet of wb.sheets) {
        for (const c of sheet.cells) {
          if (c.value !== null && c.value !== undefined) chunks.push(String(c.value));
        }
      }
      return chunks.join('\n');
    } catch {
      return '';
    }
  }
  return String(output || '');
}

function evaluateSystem(docs, systemName, runFn) {
  const FORMAT_GROUPS = ['csv', 'json_ndjson', 'xlsx', 'eml', 'markdown_html', 'ocr_text'];
  const perFormat = {};
  for (const fg of FORMAT_GROUPS) {
    perFormat[fg] = {
      format: fg,
      total_docs: 0,
      pii_docs: 0,
      hard_negative_docs: 0,
      total_bytes: 0,
      structural_valid_docs: 0,
      structural_invalid_docs: 0,
      validation_error_samples: [],
      expected_pii_entities: 0,
      tp: 0,
      fp: 0,
      fn: 0,
      hard_negative_fp_docs: 0,
      protected_bom_tokens: 0,
      bom_tokens_preserved: 0,
      latencies_ms: [],
      missed_doc_samples: [],
    };
  }

  const totalStart = performance.now();

  for (const doc of docs) {
    const bucket = perFormat[doc.format_group];
    const input = doc.subformat === 'xlsx' ? Buffer.from(doc.payload, 'base64') : doc.payload;
    const byteLen = Buffer.isBuffer(input) ? input.length : Buffer.byteLength(input, 'utf8');

    bucket.total_docs++;
    bucket.total_bytes += byteLen;
    if (doc.is_hard_negative) bucket.hard_negative_docs++;
    else bucket.pii_docs++;

    const t0 = performance.now();
    let res;
    let runtimeError = null;
    try {
      res = runFn(input, doc.subformat);
    } catch (err) {
      runtimeError = err.message;
      res = { output: input, findings: [] };
    }
    const elapsedMs = performance.now() - t0;
    bucket.latencies_ms.push(elapsedMs);

    const valCheck = runtimeError
      ? { valid: false, error: runtimeError }
      : validateDocument(doc.subformat, input, res.output);

    if (valCheck.valid) {
      bucket.structural_valid_docs++;
    } else {
      bucket.structural_invalid_docs++;
      if (bucket.validation_error_samples.length < 5) {
        bucket.validation_error_samples.push({ doc_id: doc.doc_id, error: valCheck.error });
      }
    }

    // Build multiset of expected PII entities
    const expectedMap = new Map();
    const expectedByValOnly = new Map();
    for (const ent of doc.expected_pii) {
      const nv = normVal(ent.type, ent.canonical);
      const typedKey = `${ent.type}:${nv}`;
      expectedMap.set(typedKey, (expectedMap.get(typedKey) || 0) + 1);
      expectedByValOnly.set(nv, (expectedByValOnly.get(nv) || 0) + 1);
    }
    bucket.expected_pii_entities += doc.expected_pii.length;

    let docTp = 0;
    let docFp = 0;

    for (const f of res.findings) {
      const nv = normVal(f.type, f.canonical || f.raw);
      const typedKey = `${f.type}:${nv}`;
      if ((expectedMap.get(typedKey) || 0) > 0) {
        expectedMap.set(typedKey, expectedMap.get(typedKey) - 1);
        expectedByValOnly.set(nv, Math.max(0, (expectedByValOnly.get(nv) || 0) - 1));
        docTp++;
      } else if ((expectedByValOnly.get(nv) || 0) > 0) {
        // Generous match if value matched exact canonical PII regardless of type label
        expectedByValOnly.set(nv, expectedByValOnly.get(nv) - 1);
        docTp++;
      } else {
        docFp++;
      }
    }

    const docFn = Math.max(0, doc.expected_pii.length - docTp);
    bucket.tp += docTp;
    bucket.fp += docFp;
    bucket.fn += docFn;

    if (docFn > 0 && bucket.missed_doc_samples.length < 25) {
      const degradedKinds = doc.expected_pii.filter((e) => e.degraded).map((e) => e.degradation_kind);
      bucket.missed_doc_samples.push({
        doc_id: doc.doc_id,
        fn: docFn,
        degraded_kinds: degradedKinds,
      });
    }

    // BOM / SKU preservation check
    const searchable = extractSearchableText(doc.subformat, res.output, valCheck.valid);
    let docBomCorrupted = false;
    for (const code of doc.protected_bom_codes) {
      bucket.protected_bom_tokens++;
      if (searchable.includes(code)) {
        bucket.bom_tokens_preserved++;
      } else {
        docBomCorrupted = true;
      }
    }

    if (doc.is_hard_negative && (docFp > 0 || docBomCorrupted || !valCheck.valid)) {
      bucket.hard_negative_fp_docs++;
    }
  }

  const totalElapsedMs = performance.now() - totalStart;

  const summarizeBucket = (b, elapsedOverrideMs = null) => {
    const sortedLat = [...b.latencies_ms].sort((x, y) => x - y);
    const sumLatMs = sortedLat.reduce((acc, v) => acc + v, 0);
    const elapsedMs = elapsedOverrideMs ?? sumLatMs;
    const precision = b.tp + b.fp === 0 ? 1 : b.tp / (b.tp + b.fp);
    const recall = b.expected_pii_entities === 0 ? 1 : b.tp / b.expected_pii_entities;
    const f1 = precision + recall === 0 ? 0 : (2 * precision * recall) / (precision + recall);
    const totalMb = b.total_bytes / (1024 * 1024);

    return {
      format: b.format,
      total_docs: b.total_docs,
      pii_docs: b.pii_docs,
      hard_negative_docs: b.hard_negative_docs,
      total_bytes: b.total_bytes,
      structural_valid_docs: b.structural_valid_docs,
      structural_invalid_docs: b.structural_invalid_docs,
      structural_validity_pct: round((b.structural_valid_docs / b.total_docs) * 100, 2),
      expected_pii_entities: b.expected_pii_entities,
      tp: b.tp,
      fp: b.fp,
      fn: b.fn,
      precision_pct: round(precision * 100, 2),
      recall_pct: round(recall * 100, 2),
      f1_pct: round(f1 * 100, 2),
      hard_negative_fp_docs: b.hard_negative_fp_docs,
      hard_negative_fp_pct: round((b.hard_negative_fp_docs / Math.max(1, b.hard_negative_docs)) * 100, 2),
      protected_bom_tokens: b.protected_bom_tokens,
      bom_tokens_preserved: b.bom_tokens_preserved,
      bom_preservation_pct: round((b.bom_tokens_preserved / Math.max(1, b.protected_bom_tokens)) * 100, 2),
      elapsed_ms: round(elapsedMs, 2),
      throughput_docs_per_sec: round(b.total_docs / Math.max(0.0001, elapsedMs / 1000), 1),
      throughput_mb_per_sec: round(totalMb / Math.max(0.0001, elapsedMs / 1000), 2),
      latency_mean_ms: round(sumLatMs / Math.max(1, sortedLat.length), 4),
      latency_p50_ms: round(percentile(sortedLat, 50), 4),
      latency_p95_ms: round(percentile(sortedLat, 95), 4),
      latency_p99_ms: round(percentile(sortedLat, 99), 4),
      validation_error_samples: b.validation_error_samples,
      missed_doc_samples: b.missed_doc_samples,
    };
  };

  const formatSummaries = {};
  const overallAcc = {
    format: 'overall',
    total_docs: 0,
    pii_docs: 0,
    hard_negative_docs: 0,
    total_bytes: 0,
    structural_valid_docs: 0,
    structural_invalid_docs: 0,
    validation_error_samples: [],
    expected_pii_entities: 0,
    tp: 0,
    fp: 0,
    fn: 0,
    hard_negative_fp_docs: 0,
    protected_bom_tokens: 0,
    bom_tokens_preserved: 0,
    latencies_ms: [],
    missed_doc_samples: [],
  };

  for (const fg of FORMAT_GROUPS) {
    const b = perFormat[fg];
    formatSummaries[fg] = summarizeBucket(b);
    overallAcc.total_docs += b.total_docs;
    overallAcc.pii_docs += b.pii_docs;
    overallAcc.hard_negative_docs += b.hard_negative_docs;
    overallAcc.total_bytes += b.total_bytes;
    overallAcc.structural_valid_docs += b.structural_valid_docs;
    overallAcc.structural_invalid_docs += b.structural_invalid_docs;
    overallAcc.expected_pii_entities += b.expected_pii_entities;
    overallAcc.tp += b.tp;
    overallAcc.fp += b.fp;
    overallAcc.fn += b.fn;
    overallAcc.hard_negative_fp_docs += b.hard_negative_fp_docs;
    overallAcc.protected_bom_tokens += b.protected_bom_tokens;
    overallAcc.bom_tokens_preserved += b.bom_tokens_preserved;
    for (const lat of b.latencies_ms) overallAcc.latencies_ms.push(lat);
    for (const m of b.missed_doc_samples) overallAcc.missed_doc_samples.push(m);
  }

  return {
    system: systemName,
    overall: summarizeBucket(overallAcc, totalElapsedMs),
    by_format: formatSummaries,
  };
}

/**
 * Diagnostic Ablation: What happens if a naive baseline DOES unzip `.xlsx` first
 * and runs raw `<TYPE>` regex replacement directly on the inner XML files?
 */
function runNaiveUnzipXmlAblation(xlsxDocs) {
  const sample = xlsxDocs.slice(0, 100);
  let xmlBroken = 0;
  let numericSchemaBroken = 0;
  let valid = 0;

  for (const doc of sample) {
    const buf = Buffer.from(doc.payload, 'base64');
    const entries = parseZip(buf);
    const rewritten = entries.map((e) => {
      if (!e.name.endsWith('.xml')) return e;
      const scrubbed = scrubWithRawRegexBaseline(e.data.toString('utf8'), 'xml').output;
      return { ...e, data: Buffer.from(scrubbed, 'utf8') };
    });
    const outBuf = buildZip(rewritten);
    const check = validateDocument('xlsx', buf, outBuf);
    if (check.valid) {
      valid++;
    } else if (check.error.includes('Invalid XML')) {
      xmlBroken++;
    } else {
      numericSchemaBroken++;
    }
  }

  return {
    sample_size: sample.length,
    valid_docs: valid,
    xml_wellformedness_broken_docs: xmlBroken,
    numeric_cell_schema_broken_docs: numericSchemaBroken,
    structural_validity_pct: round((valid / sample.length) * 100, 2),
  };
}

/**
 * Builds an empirical, honest 22-case Residual Failure Audit (`results/residual-failure-audit.json`)
 * combining live execution of boundary probes AND measured misses from the 5,000-doc benchmark!
 */
function buildResidualFailureAudit(nexusResults) {
  const probes = [
    {
      case_id: 'RES-01',
      format: 'ocr_text',
      category: 'ocr_severe_char_drop',
      severity: 'high',
      description: 'Heavily degraded 100-DPI fax/OCR scan where 4 middle digits of a CN mobile number are dropped ("138???5678").',
      run: () => scrubDocument('CONTACT MOBILE: 138???5678\nBOM: BOM-13890123456', 'ocr_text'),
      root_cause: 'Deterministic checksum & length validators intentionally refuse 7-digit fragments with 4 missing positions to prevent catastrophic false positives on short numeric codes.',
      architectural_mitigation: 'Enforce upstream OCR engine confidence thresholds (<0.80 word confidence triggers quarantine or full-line bounding-box masking before LLM ingestion).',
    },
    {
      case_id: 'RES-02',
      format: 'binary_container',
      category: 'rasterized_image_only_pdf',
      severity: 'high',
      description: 'Scanned image-only PDF containing rasterized JPEG/CCITT fax pages with zero embedded text layer.',
      run: () => ({ findings: [], note: 'Binary PDF stream with zero extractable text layer; requires upstream OCR/VLM text extraction.' }),
      root_cause: 'Pure zero-dependency text/OOXML engines cannot read pixel bitmaps without an optical character recognition stage.',
      architectural_mitigation: 'Detect image-only PDFs via `/Font` & text-object absence at ingestion gateway and route to isolated on-premise OCR (PaddleOCR/Tesseract) before scrubbing.',
    },
    {
      case_id: 'RES-03',
      format: 'xlsx',
      category: 'encrypted_ooxml_xlsx',
      severity: 'high',
      description: 'Password-protected `.xlsx` stored inside an OLE2 Compound File Binary (CFB) `EncryptedPackage` stream rather than plaintext ZIP.',
      run: () => {
        const oleMagic = Buffer.from([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        try {
          scrubDocument(oleMagic, 'xlsx');
          return { findings: [], error: null };
        } catch (err) {
          return { findings: [], fail_closed_error: err.message };
        }
      },
      root_cause: 'Encrypted OOXML uses AES-CBC/Agile encryption wrapped in OLE2 CFB; EOCD ZIP header is absent until decrypted.',
      architectural_mitigation: 'Fail closed (HTTP 422 reject) at the pre-model gateway or decrypt inside an enterprise KMS-backed enclave prior to redaction.',
    },
    {
      case_id: 'RES-04',
      format: 'eml',
      category: 'eml_base64_binary_attachment',
      severity: 'high',
      description: 'RFC-5322 `.eml` carrying a `Content-Transfer-Encoding: base64` binary `application/pdf` attachment embedding an SSN.',
      run: () => {
        const fakePdf = Buffer.from('%PDF-1.4\n(SSN: 123-45-6789)\n%%EOF', 'utf8').toString('base64');
        const eml = `From: a@b.example\r\nTo: c@d.example\r\nMessage-ID: <m1@x.invalid>\r\nSubject: Att\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary="B1"\r\n\r\n--B1\r\nContent-Type: text/plain\r\n\r\nSee PDF.\r\n--B1\r\nContent-Type: application/pdf; name="a.pdf"\r\nContent-Transfer-Encoding: base64\r\n\r\n${fakePdf}\r\n--B1--\r\n`;
        return scrubDocument(eml, 'eml');
      },
      root_cause: 'Binary MIME attachments are intentionally left untouched to prevent corrupting PDF/image byte streams; an audit warning (`SKIPPED_BINARY_BASE64_ATTACHMENT`) is emitted instead.',
      architectural_mitigation: 'Strip binary MIME attachments prior to LLM forwarding or dispatch decoded attachments recursively to dedicated format-specific sandboxes.',
    },
    {
      case_id: 'RES-05',
      format: 'ocr_text',
      category: 'colloquial_phonetic_dictation',
      severity: 'high',
      description: 'Voice-to-text transcript or OCR scan spelling PII phonetically ("call me at one three eight zero zero one three eight zero zero zero" or Chinese "幺三八零零幺三八零零零").',
      run: () => scrubDocument('Customer dictated mobile: one three eight zero zero one three eight zero zero zero', 'ocr_text'),
      root_cause: 'Spelled-out lexical numerals do not form numeric spans and require language-specific number-word parsing or lightweight NER.',
      architectural_mitigation: 'Enable optional spoken-numeral normalizer / small local NER sidecar specifically for call-center ASR transcripts.',
    },
    {
      case_id: 'RES-06',
      format: 'csv',
      category: 'cross_cell_split_pii',
      severity: 'medium',
      description: 'PII deliberately split across adjacent tabular columns (`col_a="13812"`, `col_b="345678"`).',
      run: () => scrubDocument('bom_code,part_a,part_b\nBOM-100,13812,345678\n', 'csv'),
      root_cause: 'Cell-isolated format-preserving scrubbing evaluates each cell independently to preserve column boundaries and prevent cross-column false positives.',
      architectural_mitigation: 'Add an optional row-level sliding-window stitcher for untrusted external CSV uploads while keeping technical columns allowlisted.',
    },
    {
      case_id: 'RES-07',
      format: 'xlsx',
      category: 'formula_derived_pii',
      severity: 'medium',
      description: 'Excel formula cell `=CONCATENATE("138","1234","5678")` without cached `<v>` value; PII materializes only when Excel recalculates.',
      run: () => ({ findings: [], note: 'Formula expressions are preserved verbatim; split string literals inside formula AST are not evaluated.' }),
      root_cause: 'Static OpenXML parsing does not execute Excel formula engines (`CONCAT`, `CHAR`, `VLOOKUP`) to avoid macro/formula evaluation attack surfaces.',
      architectural_mitigation: 'Run sandboxed LibreOffice headless recalculation or strip non-whitelisted string-concatenation formulas in high-security workflows.',
    },
    {
      case_id: 'RES-08',
      format: 'json',
      category: 'steganographic_json_key_split',
      severity: 'medium',
      description: 'Adversarial JSON payload partitioning an 18-digit CN ID across 3 separate object keys (`{"a":"110105","b":"199003","c":"07123X"}`).',
      run: () => scrubDocument('{"a":"110105","b":"199003","c":"07123X"}', 'json'),
      root_cause: 'AST traversal inspects individual scalar string leaves to guarantee valid JSON schema preservation.',
      architectural_mitigation: 'Pair pre-model format scrubber with egress DLP anomaly detection and schema validation blocking unexpected split-fragment keys.',
    },
    {
      case_id: 'RES-09',
      format: 'csv',
      category: 'unlabeled_numeric_part_in_free_text',
      severity: 'low',
      description: 'Bare 11-digit numeric part number (`13800009876`) copied without a prefix (`PN-`/`SKU-`) into an unstructured `remarks` column.',
      run: () => scrubDocument('part_no,remarks\n13800009876,"Spare part 13800009876 shipped"\n', 'csv'),
      root_cause: 'Preserved inside `part_no` column (column-aware), but conservatively redacted inside unstructured `remarks` because bare `13800009876` is syntactically indistinguishable from a CN mobile.',
      architectural_mitigation: 'Enforce canonical technical prefixes (`SKU-`, `BOM-`, `PN-`) in free-text ERP remarks or pass per-tenant allowlist dictionaries.',
    },
    {
      case_id: 'RES-10',
      format: 'csv',
      category: 'malformed_csv_unclosed_quote',
      severity: 'medium',
      description: 'Truncated CSV upload containing an unclosed RFC-4180 double-quote.',
      run: () => {
        try {
          scrubDocument('bom_code,notes\nBOM-1,"unclosed quote 13812345678\n', 'csv');
          return { findings: [], error: null };
        } catch (err) {
          return { findings: [], fail_closed_error: err.message };
        }
      },
      root_cause: 'Strict RFC-4180 parser fails closed on structurally invalid CSV rather than silently guessing column boundaries.',
      architectural_mitigation: 'Catch parse errors at the gateway, reject malformed uploads with HTTP 422, or fall back to conservative plain-text redaction.',
    },
    {
      case_id: 'RES-11',
      format: 'xlsx',
      category: 'corrupt_xlsx_crc_mismatch',
      severity: 'medium',
      description: 'Tampered or truncated `.xlsx` ZIP stream failing IEEE 802.3 CRC-32 integrity check.',
      run: () => {
        try {
          scrubDocument(Buffer.from('PK\x03\x04corrupted_zip_payload_bytes'), 'xlsx');
          return { findings: [], error: null };
        } catch (err) {
          return { findings: [], fail_closed_error: err.message };
        }
      },
      root_cause: 'Zero-dep ZIP reader strictly validates EOCD, Central Directory, uncompressed sizes, and CRC-32 before processing.',
      architectural_mitigation: 'Fail closed and quarantine corrupted Office archives before model forwarding.',
    },
    {
      case_id: 'RES-12',
      format: 'ocr_text',
      category: 'ocr_rotated_column_interleave',
      severity: 'medium',
      description: 'Two-column PDF/OCR layout extracted linearly across columns interleaving unrelated text inside a phone number ("138-1234 QTY:5 5678").',
      run: () => scrubDocument('PHONE: 138-1234 QTY:5 5678', 'ocr_text'),
      root_cause: 'Inserted non-separator tokens (`QTY:5`) break contiguous digit-span reassembly.',
      architectural_mitigation: 'Use layout-aware reading-order OCR (XY-cut / bounding-box sorting) upstream before invoking `scrubOcrText`.',
    },
    {
      case_id: 'RES-13',
      format: 'json',
      category: 'encoded_base64_hex_pii_string',
      severity: 'medium',
      description: 'PII intentionally encoded as raw Base64 (`MTM4MTIzNDU2Nzg=`) or Hex inside an opaque JSON string field.',
      run: () => scrubDocument('{"opaque_token":"MTM4MTIzNDU2Nzg="}', 'json'),
      root_cause: 'Decoding arbitrary Base64 strings risks false positives on cryptographic hashes, JWT signatures, and binary blobs.',
      architectural_mitigation: 'Enable explicit Base64-decode policy only on declared debug/payload fields or block high-entropy opaque blobs in egress policy.',
    },
    {
      case_id: 'RES-14',
      format: 'ocr_text',
      category: 'ocr_excessive_char_confusion',
      severity: 'medium',
      description: 'Severely noisy scan with >=5 OCR character confusions inside a single 11-digit phone (`l3B-lZ34-S67B`).',
      run: () => scrubDocument('MOBILE: l3B-lZ34-S67B', 'ocr_text'),
      root_cause: 'OCR digit repair caps substitutions at `maxRepaired <= 3` (phones) / `<= 4` (16-18d cards/IDs) to avoid hallucinating PII out of alphanumeric serials.',
      architectural_mitigation: 'Re-scan documents below 200 DPI or route low-confidence OCR pages to human redaction review.',
    },
    {
      case_id: 'RES-15',
      format: 'eml',
      category: 'eml_quoted_printable_softwrap',
      severity: 'medium',
      description: 'RFC-2045 `Content-Transfer-Encoding: quoted-printable` email breaking an email/phone mid-token via `=\\r\\n` soft line break.',
      run: () => scrubDocument('From: ops@system.invalid\r\nTo: desk@system.invalid\r\nMessage-ID: <qp1@x.invalid>\r\nSubject: QP\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nMobile: 138123=\r\n45678\r\n', 'eml'),
      root_cause: 'Current `.eml` text scrubber operates directly on raw MIME part text without decoding/re-encoding `quoted-printable` `=\\r\\n` soft breaks.',
      architectural_mitigation: 'Add a `quoted-printable` decode -> scrub -> re-encode pass in MIME transfer-encoding handler for legacy SMTP relays.',
    },
    {
      case_id: 'RES-16',
      format: 'markdown_html',
      category: 'html_decimal_entity_obfuscation',
      severity: 'medium',
      description: 'Adversarial HTML using numeric character references (`&#49;&#51;&#56;...`) inside a table cell to obfuscate digits.',
      run: () => scrubDocument('<table><tr><th>phone</th></tr><tr><td>&#49;&#51;&#56;12345678</td></tr></table>', 'markdown_html'),
      root_cause: 'HTML table scrubber unescapes named entities (`&amp;`, `&lt;`, `&gt;`, `&quot;`) but does not decode arbitrary decimal/hex `&#NNN;` entities inside HTML tables.',
      architectural_mitigation: 'Reuse `xmlUnescape()` numeric entity decoding inside `htmlUnescape()` when untrusted adversarial HTML is ingested.',
    },
    {
      case_id: 'RES-17',
      format: 'binary_container',
      category: 'nested_compressed_archive',
      severity: 'medium',
      description: 'Gzip/ZIP archive (`.csv.gz` or `.zip` bundle) uploaded directly without container unpacking.',
      run: () => ({ findings: [], note: 'Arbitrary nested archive unpacking requires zip-bomb size/ratio limits outside single-document scrubber.' }),
      root_cause: 'Unpacking nested archives blindly introduces decompression-bomb (zip-bomb) DoS risks.',
      architectural_mitigation: 'Unpack archives in an isolated ingestion worker with strict max-depth (<=2), max-ratio (<=20x), and byte-quota guards before routing inner files.',
    },
    {
      case_id: 'RES-18',
      format: 'ocr_text',
      category: 'legacy_15digit_cn_id',
      severity: 'low',
      description: 'Pre-1999 legacy 15-digit Chinese resident ID lacking the GB 11643-1999 Mod 11-2 check digit.',
      run: () => scrubDocument('Legacy ID: 110105780307123', 'ocr_text'),
      root_cause: '15-digit legacy IDs have no mathematical checksum and collide frequently with 15-digit IMEI/industrial order numbers.',
      architectural_mitigation: 'Enable explicit keyword-gated 15-digit legacy ID detector ONLY for historical HR/archive migration pipelines.',
    },
    {
      case_id: 'RES-19',
      format: 'json',
      category: 'unlabeled_compact_9digit_us_ssn',
      severity: 'low',
      description: 'Unformatted 9-digit contiguous string `"412883901"` inside a generic `notes` field without hyphens or "SSN" label.',
      run: () => scrubDocument('{"notes":"Ref 412883901 confirmed"}', 'json'),
      root_cause: 'Bare 9-digit integers without hyphens or context collide heavily with invoice numbers, zip+4 codes, and ERP reference IDs.',
      architectural_mitigation: 'Require field-name schema tagging (`us_ssn`, `ssn`) or keyword context for unhyphenated 9-digit identifiers.',
    },
    {
      case_id: 'RES-20',
      format: 'markdown_html',
      category: 'quasi_identifier_reidentification',
      severity: 'medium',
      description: 'Indirect person identification via rare combination of non-PII attributes ("Only VP of CNC Operations born 1974-02-29 in Lishui plant").',
      run: () => scrubDocument('| role | plant | dob_note |\n|---|---|---|\n| VP CNC Operations | Plant-04 | Born 1974-02-29 |\n', 'markdown_html'),
      root_cause: 'Deterministic structured PII scrubbers target direct identifiers (IDs, phones, emails, financial accounts), not k-anonymity quasi-identifier linkage.',
      architectural_mitigation: 'Apply k-anonymity / differential generalization policies to HR analytics exports before external LLM synthesis.',
    },
    {
      case_id: 'RES-21',
      format: 'markdown_html',
      category: 'svg_vector_path_pii',
      severity: 'low',
      description: 'Inline SVG graphic rendering digits as `<path d="M10 20 L..."/>` outlines rather than `<text>` nodes.',
      run: () => scrubDocument('<svg><path d="M10 10 L20 20"/></svg>', 'markdown_html'),
      root_cause: 'Vector outline paths contain geometric coordinates rather than character codepoints.',
      architectural_mitigation: 'Strip inline `<svg>` graphics before LLM text prompts or rasterize-and-OCR untrusted diagrams.',
    },
    {
      case_id: 'RES-22',
      format: 'json',
      category: 'cross_document_stitched_pii',
      severity: 'medium',
      description: 'Attacker uploads two separate clean-looking JSON files that reconstruct a bank card or CN ID only when concatenated inside the LLM context window.',
      run: () => ({ findings: [], note: 'Single-document stateless scrubber inspects each document independently.' }),
      root_cause: 'Stateless per-document redaction has no visibility across separate session uploads.',
      architectural_mitigation: 'Combine stateless per-document redaction with NexusClaw session-level prompt-assembly DLP inspection right before final LLM dispatch.',
    },
  ];

  const evaluatedProbes = probes.map((p) => {
    const res = p.run();
    return {
      case_id: p.case_id,
      format: p.format,
      category: p.category,
      severity: p.severity,
      description: p.description,
      observed_findings_count: Array.isArray(res.findings) ? res.findings.length : 0,
      observed_warnings: res.warnings || [],
      observed_fail_closed_error: res.fail_closed_error || null,
      observed_note: res.note || (res.findings?.length === 0 ? 'Not redacted by single-pass deterministic engine (expected honest boundary).' : `Redacted ${res.findings.length} span(s) — conservative safety behavior or partial coverage.`),
      root_cause: p.root_cause,
      architectural_mitigation: p.architectural_mitigation,
    };
  });

  // Also summarize actual corpus residual misses from the 5,000-doc benchmark run
  const corpusMissesByCategory = {};
  for (const m of nexusResults.overall.missed_doc_samples) {
    const key = m.degraded_kinds.length > 0 ? m.degraded_kinds.join('+') : 'unexpected_miss';
    if (!corpusMissesByCategory[key]) {
      corpusMissesByCategory[key] = { count_docs: 0, count_entities: 0, sample_doc_ids: [] };
    }
    corpusMissesByCategory[key].count_docs++;
    corpusMissesByCategory[key].count_entities += m.fn;
    if (corpusMissesByCategory[key].sample_doc_ids.length < 5) {
      corpusMissesByCategory[key].sample_doc_ids.push(m.doc_id);
    }
  }

  return {
    benchmark_id: 'FLG-15',
    generated_date: '2026-12-29',
    total_documented_boundary_cases: evaluatedProbes.length,
    corpus_observed_fn_entities: nexusResults.overall.fn,
    corpus_observed_fp_entities: nexusResults.overall.fp,
    corpus_misses_breakdown: corpusMissesByCategory,
    boundary_cases: evaluatedProbes,
  };
}

function writeFormatMetricsCsv(baseline, nexus) {
  const cols = [
    'system', 'format', 'total_docs', 'pii_docs', 'hard_negative_docs',
    'structural_validity_pct', 'expected_pii_entities', 'tp', 'fp', 'fn',
    'precision_pct', 'recall_pct', 'f1_pct',
    'hard_negative_fp_pct', 'bom_preservation_pct',
    'throughput_docs_per_sec', 'throughput_mb_per_sec',
    'latency_mean_ms', 'latency_p50_ms', 'latency_p95_ms', 'latency_p99_ms',
  ];
  const lines = [cols.join(',')];
  const formats = ['csv', 'json_ndjson', 'xlsx', 'eml', 'markdown_html', 'ocr_text'];

  for (const res of [baseline, nexus]) {
    for (const fg of formats) {
      const m = res.by_format[fg];
      lines.push(cols.map((c) => (c === 'system' ? res.system : m[c])).join(','));
    }
    const ov = res.overall;
    lines.push(cols.map((c) => (c === 'system' ? res.system : ov[c])).join(','));
  }

  writeFileSync(join(RESULTS_DIR, 'format-metrics.csv'), lines.join('\n') + '\n', 'utf8');
}

function main() {
  const manifest = JSON.parse(readFileSync(join(CORPUS_DIR, 'flg15-corpus-manifest.json'), 'utf8'));
  const textDocs = loadNdjson(join(CORPUS_DIR, 'flg15-text-docs.ndjson'));
  const xlsxDocs = loadNdjson(join(CORPUS_DIR, 'flg15-xlsx-docs.ndjson'));
  const allDocs = [...textDocs, ...xlsxDocs];

  // Warmup JIT briefly on 20 docs so p50/p95 timings reflect steady-state execution
  for (let i = 0; i < 20; i++) {
    const d = allDocs[i];
    scrubDocument(d.payload, d.subformat);
    scrubWithRawRegexBaseline(d.payload, d.subformat);
  }

  const baselineResults = evaluateSystem(allDocs, 'raw_regex_text_replace', (input, subformat) =>
    scrubWithRawRegexBaseline(input, subformat)
  );

  const nexusResults = evaluateSystem(allDocs, 'nexusclaw_format_preserving_gateway', (input, subformat) =>
    scrubDocument(input, subformat)
  );

  const xlsxUnzipAblation = runNaiveUnzipXmlAblation(xlsxDocs);
  const residualAudit = buildResidualFailureAudit(nexusResults);

  const report = {
    benchmark_id: 'FLG-15',
    title: 'Multimodal Document & Table Pre-Model Redaction Benchmark (5,000 Documents)',
    seed: manifest.seed,
    corpus_combined_sha256: manifest.corpus_combined_sha256,
    generated_date: '2026-12-29',
    node_version: process.version,
    corpus_summary: {
      total_documents: manifest.total_documents,
      pii_bearing_documents: manifest.pii_bearing_documents,
      hard_negative_documents: manifest.hard_negative_documents,
      total_expected_pii_entities: manifest.total_expected_pii_entities,
      total_protected_bom_sku_tokens: manifest.total_protected_bom_sku_tokens,
    },
    systems: {
      raw_regex_text_replace: baselineResults,
      nexusclaw_format_preserving_gateway: nexusResults,
    },
    diagnostic_ablation_xlsx_naive_unzip_xml_regex: xlsxUnzipAblation,
    residual_audit_summary: {
      documented_boundary_cases: residualAudit.total_documented_boundary_cases,
      corpus_observed_fn: residualAudit.corpus_observed_fn_entities,
      corpus_observed_fp: residualAudit.corpus_observed_fp_entities,
    },
  };

  writeFileSync(join(RESULTS_DIR, 'flg15-benchmark-results.json'), JSON.stringify(report, null, 2) + '\n', 'utf8');
  writeFileSync(join(RESULTS_DIR, 'residual-failure-audit.json'), JSON.stringify(residualAudit, null, 2) + '\n', 'utf8');
  writeFormatMetricsCsv(baselineResults, nexusResults);

  console.log('\n=== FLG-15 5,000-Document Benchmark Results ===');
  console.log(`Baseline (raw_regex_text_replace):`);
  console.log(`  Structural Validity: ${baselineResults.overall.structural_validity_pct}% (${baselineResults.overall.structural_valid_docs}/${baselineResults.overall.total_docs})`);
  console.log(`  Precision / Recall / F1: ${baselineResults.overall.precision_pct}% / ${baselineResults.overall.recall_pct}% / ${baselineResults.overall.f1_pct}%`);
  console.log(`  Hard-Neg FP%: ${baselineResults.overall.hard_negative_fp_pct}% | BOM Preservation: ${baselineResults.overall.bom_preservation_pct}%`);
  console.log(`  Throughput: ${baselineResults.overall.throughput_docs_per_sec} docs/s (${baselineResults.overall.throughput_mb_per_sec} MB/s) | p50=${baselineResults.overall.latency_p50_ms}ms p95=${baselineResults.overall.latency_p95_ms}ms`);

  console.log(`\nNexusClaw (nexusclaw_format_preserving_gateway):`);
  console.log(`  Structural Validity: ${nexusResults.overall.structural_validity_pct}% (${nexusResults.overall.structural_valid_docs}/${nexusResults.overall.total_docs})`);
  console.log(`  Precision / Recall / F1: ${nexusResults.overall.precision_pct}% / ${nexusResults.overall.recall_pct}% / ${nexusResults.overall.f1_pct}%`);
  console.log(`  Hard-Neg FP%: ${nexusResults.overall.hard_negative_fp_pct}% | BOM Preservation: ${nexusResults.overall.bom_preservation_pct}%`);
  console.log(`  Throughput: ${nexusResults.overall.throughput_docs_per_sec} docs/s (${nexusResults.overall.throughput_mb_per_sec} MB/s) | p50=${nexusResults.overall.latency_p50_ms}ms p95=${nexusResults.overall.latency_p95_ms}ms`);

  console.log('\nPer-Format Breakdown (NexusClaw vs Baseline):');
  for (const fg of ['csv', 'json_ndjson', 'xlsx', 'eml', 'markdown_html', 'ocr_text']) {
    const b = baselineResults.by_format[fg];
    const n = nexusResults.by_format[fg];
    console.log(
      `  ${fg.padEnd(14)} | Valid: ${String(b.structural_validity_pct).padStart(6)}% -> ${String(n.structural_validity_pct).padStart(6)}% | ` +
      `F1: ${String(b.f1_pct).padStart(6)}% -> ${String(n.f1_pct).padStart(6)}% (P=${n.precision_pct}% R=${n.recall_pct}%) | ` +
      `HN-FP: ${String(b.hard_negative_fp_pct).padStart(6)}% -> ${String(n.hard_negative_fp_pct).padStart(5)}% | ` +
      `BOM: ${String(b.bom_preservation_pct).padStart(6)}% -> ${String(n.bom_preservation_pct).padStart(6)}% | ` +
      `${n.throughput_docs_per_sec} docs/s`
    );
  }
  console.log(`\nDiagnostic XLSX Naive Unzip+XML Regex Ablation (n=${xlsxUnzipAblation.sample_size}): validity=${xlsxUnzipAblation.structural_validity_pct}% (xml_broken=${xlsxUnzipAblation.xml_wellformedness_broken_docs}, numeric_broken=${xlsxUnzipAblation.numeric_cell_schema_broken_docs})`);
  console.log(`Residual Failure Audit: ${residualAudit.total_documented_boundary_cases} documented boundary cases; corpus FN=${residualAudit.corpus_observed_fn_entities}, FP=${residualAudit.corpus_observed_fp_entities}`);
}

main();

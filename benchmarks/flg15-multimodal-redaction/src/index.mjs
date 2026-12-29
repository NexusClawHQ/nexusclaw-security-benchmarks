export * from './pii-core.mjs';
export * from './xlsx-codec.mjs';
export * from './format-scrubbers.mjs';
export * from './baseline.mjs';
export * from './validators.mjs';

import {
  scrubCsv,
  scrubJson,
  scrubNdjson,
  scrubXlsx,
  scrubEml,
  scrubMarkdownTable,
  scrubOcrText,
} from './format-scrubbers.mjs';

/**
 * Unified format-preserving document & table scrubber dispatcher.
 */
export function scrubDocument(input, format, options = {}) {
  switch (format) {
    case 'csv':
      return scrubCsv(input, options);
    case 'json':
      return scrubJson(input, options);
    case 'ndjson':
      return scrubNdjson(input, options);
    case 'xlsx':
      return scrubXlsx(input, options);
    case 'eml':
      return scrubEml(input, options);
    case 'markdown_html':
    case 'markdown':
    case 'html_table':
      return scrubMarkdownTable(input, options);
    case 'ocr_text':
      return scrubOcrText(input, options);
    default:
      throw new Error(`Unsupported document format: ${format}`);
  }
}

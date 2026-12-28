import { domainToASCII, domainToUnicode } from 'node:url';
import { normalizationError } from './models.js';
import { LIMITS } from './models.js';

const IDNA_DEVIATIONS = /[\u00AD\u200B\u200C\u200D\u2060\uFEFF]/u;
const ASCII_LABEL = /^[a-z0-9_-]+$/i;

/**
 * Canonicalize a domain while preserving the exact observed string.
 * Never invents a domain: failures return a structured NormalizationError.
 */
export function normalizeDomain(input) {
  const original = String(input ?? '');
  if (!original) return { error: normalizationError(original, 'empty domain') };
  if (original.includes('\0')) return { error: normalizationError(original, 'contains null byte') };
  if (/[\u0001-\u001f\u007f]/u.test(original)) return { error: normalizationError(original, 'contains control character') };
  if (IDNA_DEVIATIONS.test(original)) return { error: normalizationError(original, 'contains an IDNA mapping-only character') };
  let raw = original;
  if (raw.endsWith('.')) raw = raw.slice(0, -1);
  if (!raw) return { error: normalizationError(original, 'empty domain') };
  if (raw.length > LIMITS.MAX_DOMAIN_LENGTH) return { error: normalizationError(original, 'domain exceeds 253 characters') };
  const rawLabels = raw.split('.');
  if (rawLabels.some(label => !label)) return { error: normalizationError(original, 'empty label') };
  if (rawLabels.some(label => label.length > LIMITS.MAX_LABEL_LENGTH)) return { error: normalizationError(original, 'label exceeds 63 characters') };

  const canonicalLabels = [];
  const displayLabels = [];
  const warnings = [];
  let hasUnicode = false;
  for (const label of rawLabels) {
    let ascii;
    let display;
    if (/^[\x00-\x7f]*$/.test(label)) {
      if (!ASCII_LABEL.test(label)) return { error: normalizationError(original, 'invalid label characters') };
      ascii = label.toLowerCase();
      display = ascii;
      if (ascii.startsWith('xn--')) {
        const decoded = domainToUnicode(ascii);
        if (!decoded || decoded === ascii) return { error: normalizationError(original, 'invalid Punycode label') };
        display = decoded;
        hasUnicode = true;
      }
    } else {
      ascii = domainToASCII(label);
      if (!ascii) return { error: normalizationError(original, 'invalid IDNA2008 label') };
      if (!ASCII_LABEL.test(ascii)) return { error: normalizationError(original, 'encoded label contains invalid characters') };
      ascii = ascii.toLowerCase();
      display = label;
      hasUnicode = true;
    }
    canonicalLabels.push(ascii);
    displayLabels.push(display);
  }
  const canonical = canonicalLabels.join('.');
  if (!canonical || canonical.length > LIMITS.MAX_DOMAIN_LENGTH) return { error: normalizationError(original, 'canonical domain exceeds 253 characters') };
  if (canonicalLabels.some(label => label.length > LIMITS.MAX_LABEL_LENGTH)) return { error: normalizationError(original, 'encoded label exceeds 63 characters') };
  let unicodeForm = hasUnicode ? displayLabels.join('.') : null;
  if (!unicodeForm && canonical.includes('xn--')) unicodeForm = domainToUnicode(canonical) || null;
  if (unicodeForm === canonical) unicodeForm = null;
  if (unicodeForm && unicodeForm.includes('\0')) unicodeForm = null;
  return { value: { canonical, original, unicodeForm: unicodeForm || null }, warnings };
}

/** Final-step storage sanitizer: strips NULs and caps length; does not alter domains. */
export function sanitize(value, maxLength = 4096) {
  return String(value ?? '')
    .replaceAll('\0', '')
    .replace(/[\u0001-\u0008\u000b\u000c\u000e-\u001f\u007f]/gu, '')
    .slice(0, maxLength);
}

/** Safe HTML text; the only function UI/export renderers should use for evidence text. */
export function escapeHtml(value) {
  return sanitize(value)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

/** CSV cell escaping including formula-injection neutralization. */
export function csvCell(value) {
  let text = sanitize(value);
  if (/^[=+\-@\t\r]/.test(text)) text = `'${text}`;
  return `"${text.replaceAll('"', '""')}"`;
}

/**
 * HTTP Host and HTTP/2 :authority values may carry a numeric port. Domain
 * identity must exclude it; the raw hostValue remains available for display.
 * IPv6 literals are not domains and return a structured error.
 */
export function normalizeHttpHost(input) {
  let value = String(input ?? '').trim();
  if (!value) return { error: normalizationError(value, 'empty domain') };
  if (value.startsWith('[')) {
    const end = value.indexOf(']');
    if (end > 0) value = value.slice(1, end);
  } else {
    const match = /^(.*):(\d{1,5})$/u.exec(value);
    if (match) value = match[1];
  }
  return normalizeDomain(value);
}

export function normalizeHttpHostOrNull(input) {
  const result = normalizeHttpHost(input);
  return result.error ? null : result.value;
}

export function normalizeOrNull(input) {
  const result = normalizeDomain(input);
  return result.error ? null : result.value;
}

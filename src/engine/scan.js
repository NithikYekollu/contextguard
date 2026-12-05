// Core scanner: runs detectors over text, resolves overlaps, masks values,
// fingerprints findings, and produces redacted text. No Forge imports.
import { createHash, createHmac } from 'crypto';
import { DETECTORS, SEVERITY_ORDER, CATEGORY } from './detectors.js';

const GENERIC = new Set(['password-assignment', 'jwt', 'dob-with-identity']);
const NON_EXCLUSIVE = new Set(['bulk-email-export']);
export const SEVERITY_WEIGHT = { critical: 40, high: 20, medium: 8, low: 2 };

export const ALL_CATEGORIES = Object.values(CATEGORY);

// Keyed fingerprint: with a per-installation secret key, a stored fingerprint of a low-entropy
// value (e.g. an SSN) cannot be brute-forced back to the value from storage alone.
function fingerprint(detectorId, value, key) {
  const h = key ? createHmac('sha256', key) : createHash('sha256');
  return h.update(`${detectorId}\u0000${value}`).digest('hex').slice(0, 16);
}

export function maskValue(detector, value) {
  if (detector.category === CATEGORY.INJECTION) {
    const visible = value.replace(/[\u{E0000}-\u{E007F}\u200B-\u200F\u2060-\u2064\uFEFF]/gu, '');
    const shown = visible.trim() || '(invisible characters)';
    return shown.length > 140 ? `${shown.slice(0, 137)}...` : shown;
  }
  if (detector.id === 'payment-card') {
    const digits = value.replace(/\D/g, '');
    return `•••• •••• •••• ${digits.slice(-4)}`;
  }
  if (detector.id === 'us-ssn') return '•••-••-••••';
  if (detector.id === 'iban') {
    const v = value.replace(/\s/g, '');
    return `${v.slice(0, 4)} •••• •••• ${v.slice(-2)}`;
  }
  if (detector.id === 'bulk-email-export') return '(list of email addresses)';
  if (detector.id === 'private-key') return value.split('\n')[0].slice(0, 60) + ' •••';
  if (detector.id === 'connection-string') {
    return value.replace(/:\/\/([^:/@]+):([^@]+)@/, (_, u) => `://${u}:••••••@`).slice(0, 80);
  }
  if (value.length >= 16) return `${value.slice(0, 4)}${'•'.repeat(8)}${value.slice(-2)}`;
  if (value.length >= 10) return `${value.slice(0, 2)}${'•'.repeat(6)}`;
  return '••••••';
}

export function redactionLabel(detector) {
  if (detector.category === CATEGORY.INJECTION) return '[REMOVED: suspected prompt injection - ContextGuard]';
  if (detector.id === 'payment-card') return '[REDACTED card number - ContextGuard]';
  return `[REDACTED ${detector.name} - ContextGuard]`;
}

/**
 * Scan plain text.
 * @param {string} text
 * @param {object} [opts]
 * @param {string[]} [opts.categories] categories to run (default all)
 * @param {string[]} [opts.disabledDetectors]
 * @param {Array<{start:number,end:number,hidden?:boolean}>} [opts.hiddenRanges] ranges rendered invisibly (ADF white text)
 * @returns {Array} findings (with internal _start/_end/_value for redaction; strip with publicFinding())
 */
export function scanText(text, opts = {}) {
  if (!text || typeof text !== 'string') return [];
  const categories = new Set(opts.categories || ALL_CATEGORIES);
  const disabled = new Set(opts.disabledDetectors || []);
  const raw = [];
  for (const det of DETECTORS) {
    if (!categories.has(det.category) || disabled.has(det.id)) continue;
    for (const hit of det.find(text)) raw.push({ det, ...hit });
  }

  // Overlap resolution: keep specific, severe, confident findings first.
  raw.sort((a, b) =>
    (SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity]) ||
    (Number(GENERIC.has(a.det.id)) - Number(GENERIC.has(b.det.id))) ||
    (b.confidence - a.confidence) ||
    ((a.end - a.start) - (b.end - b.start)));
  const kept = [];
  for (const f of raw) {
    if (!NON_EXCLUSIVE.has(f.det.id)) {
      // Only same-category overlaps compete; a key inside an injected instruction is both.
      const clash = kept.some((k) => !NON_EXCLUSIVE.has(k.det.id) && k.det.category === f.det.category && f.start < k.end && k.start < f.end);
      if (clash) continue;
    }
    kept.push(f);
  }

  const hidden = opts.hiddenRanges || [];
  return kept
    .sort((a, b) => a.start - b.start)
    .map((f) => {
      const value = text.slice(f.start, f.end);
      const inHidden = hidden.some((r) => f.start < r.end && r.start < f.end);
      let severity = f.severity;
      let note = f.note;
      if (inHidden) {
        severity = f.det.category === CATEGORY.INJECTION ? 'critical' : severity;
        note = [note, 'Text is formatted to be invisible to human readers'].filter(Boolean).join('. ');
      }
      return {
        detectorId: f.det.id,
        detector: f.det.name,
        category: f.det.category,
        severity,
        confidence: Math.round(f.confidence * 100) / 100,
        preview: maskValue(f.det, value),
        note,
        isTestValue: f.isTestValue,
        compliance: f.det.compliance || [],
        remediation: f.det.remediation,
        fingerprint: fingerprint(f.det.id, value, opts.fingerprintKey),
        _start: f.start,
        _end: f.end,
        _spans: f.spans || null
      };
    });
}

export function publicFinding(f, extra = {}) {
  const { _start, _end, _spans, ...rest } = f;
  return { ...rest, ...extra };
}

/** Replace selected findings in text with redaction labels. Returns {text, count}. */
export function redactText(text, findings) {
  const spans = redactionSpans(findings);
  let out = text;
  for (let i = spans.length - 1; i >= 0; i--) {
    const sp = spans[i];
    out = out.slice(0, sp.start) + sp.label + out.slice(sp.end);
  }
  return { text: out, count: spans.length };
}

/** Spans (start,end,label) for structured redaction (ADF). */
export function redactionSpans(findings) {
  const spans = [];
  for (const f of findings) {
    const det = { name: f.detector, category: f.category, id: f.detectorId };
    if (f._spans) for (const [s, e] of f._spans) spans.push({ start: s, end: e, label: '[REDACTED email - ContextGuard]' });
    else spans.push({ start: f._start, end: f._end, label: redactionLabel(det) });
  }
  spans.sort((a, b) => a.start - b.start || b.end - a.end);
  // Merge overlapping spans (e.g. a key inside an injected instruction) into one redaction.
  const merged = [];
  for (const sp of spans) {
    const last = merged[merged.length - 1];
    if (last && sp.start < last.end) {
      if (sp.end > last.end) last.end = sp.end;
      if (sp.label !== last.label) last.label = '[REDACTED sensitive content - ContextGuard]';
    } else merged.push({ ...sp });
  }
  return merged;
}

/** 0-100 risk score for an item (100 = worst). Test values count a little. */
export function riskScore(findings) {
  let total = 0;
  for (const f of findings) {
    if (f.status && f.status !== 'open') continue;
    total += (SEVERITY_WEIGHT[f.severity] || 0) * (f.isTestValue ? 0.25 : 1);
  }
  return Math.min(100, Math.round(100 * (1 - Math.exp(-total / 45))));
}

export function summarize(findings) {
  const bySeverity = { critical: 0, high: 0, medium: 0, low: 0 };
  const byCategory = {};
  for (const f of findings) {
    if (f.status && f.status !== 'open') continue;
    bySeverity[f.severity] = (bySeverity[f.severity] || 0) + 1;
    byCategory[f.category] = (byCategory[f.category] || 0) + 1;
  }
  return { bySeverity, byCategory, open: Object.values(bySeverity).reduce((a, b) => a + b, 0) };
}

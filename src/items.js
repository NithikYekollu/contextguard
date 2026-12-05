// Turns Jira issues and Confluence pages into scanned "items", and redacts them.
// API modules are injected so the whole flow can be tested without Forge.
import { scanText, redactText, publicFinding, riskScore, summarize, SEVERITY_WEIGHT } from './engine/scan.js';
import { scanAdf, redactAdf } from './engine/adf.js';
import { SEVERITY_ORDER } from './engine/detectors.js';

const scanOpts = (settings) => ({ categories: settings.categories, disabledDetectors: settings.disabledDetectors, fingerprintKey: settings.fingerprintKey });

// ------------------------------------------------------------------ Jira
export function scanJiraIssue(issue, comments, settings) {
  const opts = scanOpts(settings);
  const parts = [];
  const summary = issue.fields?.summary || '';
  parts.push({ location: { field: 'summary', label: 'Summary' }, kind: 'text', text: summary, findings: scanText(summary, opts) });
  if (issue.fields?.description) {
    const { findings } = scanAdf(issue.fields.description, opts);
    parts.push({ location: { field: 'description', label: 'Description' }, kind: 'adf', adf: issue.fields.description, findings });
  }
  for (const c of comments || []) {
    if (!c.body) continue;
    const { findings } = scanAdf(c.body, opts);
    const who = c.author?.displayName ? ` by ${c.author.displayName}` : '';
    parts.push({ location: { field: 'comment', commentId: c.id, label: `Comment${who}` }, kind: 'adf', adf: c.body, comment: c, findings });
  }
  return parts;
}

// ------------------------------------------------------------------ Confluence
export function scanConfluencePage(page, adf, footerComments, settings) {
  const opts = scanOpts(settings);
  const parts = [];
  parts.push({ location: { field: 'title', label: 'Title' }, kind: 'text', text: page.title || '', findings: scanText(page.title || '', opts) });
  const body = scanAdf(adf, opts);
  parts.push({ location: { field: 'body', label: 'Page body' }, kind: 'adf', adf, findings: body.findings });
  for (const c of footerComments || []) {
    const { findings } = scanAdf(c.adf, opts);
    parts.push({ location: { field: 'comment', commentId: c.id, label: 'Page comment' }, kind: 'adf', adf: c.adf, comment: c, findings });
  }
  return parts;
}

// ------------------------------------------------------------------ records
export function buildRecord({ type, id, title, url, container, parts, previous }) {
  const prevByFp = new Map((previous?.findings || []).map((f) => [f.fingerprint, f]));
  const ignored = new Set(previous?.ignored || []);
  const now = new Date().toISOString();
  const findings = [];
  for (const part of parts) {
    for (const f of part.findings) {
      const prev = prevByFp.get(f.fingerprint);
      findings.push(publicFinding(f, {
        location: part.location,
        status: ignored.has(f.fingerprint) ? 'ignored' : 'open',
        firstSeen: prev?.firstSeen || now
      }));
    }
  }
  findings.sort((a, b) => (SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity]) || (b.confidence - a.confidence));
  return {
    type, id, title, url, container,
    scannedAt: now,
    findings,
    ignored: [...ignored],
    score: riskScore(findings),
    summary: summarize(findings)
  };
}

export function newFindings(record, previous) {
  const before = new Set((previous?.findings || []).map((f) => f.fingerprint));
  return record.findings.filter((f) => f.status === 'open' && !before.has(f.fingerprint));
}

/** Findings that auto-redaction should remove right away (never test values or ignored ones). */
export function autoRedactTargets(findings, settings) {
  if (!settings.autoRedact) return [];
  const allowed = new Set(settings.autoRedactDetectors || []);
  return findings.filter((f) => f.status === 'open' && !f.isTestValue && allowed.has(f.detectorId));
}

export function meetsSeverity(finding, min) {
  return SEVERITY_ORDER[finding.severity] >= SEVERITY_ORDER[min];
}

function select(findings, fingerprints, includeTestValues) {
  return findings.filter((f) => {
    if (fingerprints === 'all') return includeTestValues || !f.isTestValue;
    return fingerprints.includes(f.fingerprint);
  });
}

// ------------------------------------------------------------------ redaction
/**
 * Redact selected findings in a Jira issue. Re-fetches and re-scans so we redact the
 * current content (stored records never hold raw values).
 */
export async function redactJiraIssue(key, fingerprints, { jira, settings, asUser = true, includeTestValues = false }) {
  const { issue, comments } = await jira.getIssue(key, { asUser });
  const parts = scanJiraIssue(issue, comments, settings);
  const done = [];
  const fieldUpdates = {};
  for (const part of parts) {
    const chosen = select(part.findings, fingerprints, includeTestValues);
    if (!chosen.length) continue;
    if (part.location.field === 'summary') {
      const r = redactText(part.text, chosen);
      fieldUpdates.summary = r.text.slice(0, 254);
      done.push({ location: part.location, count: r.count, detectors: chosen.map((f) => f.detectorId) });
    } else if (part.location.field === 'description') {
      const r = redactAdf(part.adf, chosen);
      fieldUpdates.description = r.doc;
      done.push({ location: part.location, count: r.count, detectors: chosen.map((f) => f.detectorId) });
    } else if (part.location.field === 'comment') {
      const r = redactAdf(part.adf, chosen);
      await jira.updateComment(key, part.location.commentId, r.doc, { asUser });
      done.push({ location: part.location, count: r.count, detectors: chosen.map((f) => f.detectorId) });
    }
  }
  if (Object.keys(fieldUpdates).length) await jira.updateIssueFields(key, fieldUpdates, { asUser });
  return { redacted: done.reduce((a, d) => a + d.count, 0), locations: done };
}

export async function redactConfluencePage(id, fingerprints, { confluence, settings, asUser = true, includeTestValues = false, purgeHistory = false }) {
  const { page, adf } = await confluence.getPage(id, { asUser });
  const comments = await confluence.getFooterComments(id, { asUser }).catch(() => []);
  const parts = scanConfluencePage(page, adf, comments, settings);
  const done = [];
  let newTitle = page.title;
  let newBody = null;
  for (const part of parts) {
    const chosen = select(part.findings, fingerprints, includeTestValues);
    if (!chosen.length) continue;
    if (part.location.field === 'title') {
      const r = redactText(part.text, chosen);
      newTitle = r.text.slice(0, 255);
      done.push({ location: part.location, count: r.count, detectors: chosen.map((f) => f.detectorId) });
    } else if (part.location.field === 'body') {
      const r = redactAdf(part.adf, chosen);
      newBody = r.doc;
      done.push({ location: part.location, count: r.count, detectors: chosen.map((f) => f.detectorId) });
    } else if (part.location.field === 'comment') {
      const r = redactAdf(part.adf, chosen);
      await confluence.updateFooterComment(part.comment, r.doc, { asUser });
      done.push({ location: part.location, count: r.count, detectors: chosen.map((f) => f.detectorId) });
    }
  }
  let purge = null;
  if (newBody || newTitle !== page.title) {
    await confluence.updatePage({ ...page, title: newTitle }, newBody || adf, 'ContextGuard: redacted sensitive data', { asUser });
    if (purgeHistory) purge = await confluence.purgeOldVersions(id, page.version.number + 1, { asUser });
  }
  return { redacted: done.reduce((a, d) => a + d.count, 0), locations: done, purge };
}

// ------------------------------------------------------------------ posture
export function posture(items) {
  const bySeverity = { critical: 0, high: 0, medium: 0, low: 0 };
  const byCategory = { secret: 0, 'regulated-data': 0, 'prompt-injection': 0 };
  const byDetector = {};
  const byContainer = {};
  let exposure = 0;
  for (const item of items) {
    for (const f of item.findings) {
      if (f.status !== 'open') continue;
      bySeverity[f.severity]++;
      byCategory[f.category] = (byCategory[f.category] || 0) + 1;
      byDetector[f.detector] = (byDetector[f.detector] || 0) + 1;
      exposure += (SEVERITY_WEIGHT[f.severity] || 0) * (f.isTestValue ? 0.25 : 1);
    }
    if (item.summary.open) {
      const c = item.container || 'Unknown';
      byContainer[c] = (byContainer[c] || 0) + item.summary.open;
    }
  }
  // Posture grade: 100 = clean.
  const score = Math.max(0, Math.round(100 * Math.exp(-exposure / 400)));
  const grade = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F';
  const top = [...items].filter((i) => i.summary.open).sort((a, b) => b.score - a.score).slice(0, 25);
  return {
    score, grade, bySeverity, byCategory,
    byDetector: Object.entries(byDetector).sort((a, b) => b[1] - a[1]).slice(0, 10),
    byContainer: Object.entries(byContainer).sort((a, b) => b[1] - a[1]).slice(0, 10),
    flaggedItems: items.filter((i) => i.summary.open).length,
    openFindings: Object.values(bySeverity).reduce((a, b) => a + b, 0),
    top
  };
}

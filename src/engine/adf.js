// Atlassian Document Format (ADF) support: flatten a document to text while keeping
// a map back to the text nodes, so findings can be redacted in place without
// destroying formatting. Used for Jira descriptions/comments and Confluence pages.
import { scanText, redactionSpans } from './scan.js';

const BLOCK_TYPES = new Set([
  'paragraph', 'heading', 'codeBlock', 'blockquote', 'listItem', 'tableCell', 'tableHeader',
  'panel', 'expand', 'nestedExpand', 'taskItem', 'decisionItem', 'mediaSingle', 'rule', 'bulletList',
  'orderedList', 'table', 'tableRow', 'layoutSection', 'layoutColumn', 'taskList', 'decisionList'
]);

function isHiddenColor(color) {
  if (!color) return false;
  const c = String(color).trim().toLowerCase();
  return c === '#ffffff' || c === '#fff' || c === 'white' || c === '#fffffe' || c === '#fefefe' || c === 'transparent';
}

/**
 * Flatten ADF to text.
 * @returns {{text:string, segments:Array<{node:object,kind:'text'|'href'|'url', start:number,end:number}>, hiddenRanges:Array}}
 */
export function flattenAdf(doc) {
  const segments = [];
  const hiddenRanges = [];
  let text = '';

  const push = (str, seg) => {
    const start = text.length;
    text += str;
    if (seg) segments.push({ ...seg, start, end: text.length });
    return start;
  };

  const walk = (node) => {
    if (!node || typeof node !== 'object') return;
    if (node.type === 'text' && typeof node.text === 'string') {
      const start = push(node.text, { node, kind: 'text' });
      const marks = node.marks || [];
      if (marks.some((m) => m.type === 'textColor' && isHiddenColor(m.attrs?.color))) {
        hiddenRanges.push({ start, end: text.length });
      }
      const link = marks.find((m) => m.type === 'link' && m.attrs?.href);
      if (link) {
        push(' ');
        push(link.attrs.href, { node: link, kind: 'href' });
        push(' ');
      }
      return;
    }
    if (node.type === 'hardBreak') { push('\n'); return; }
    if ((node.type === 'inlineCard' || node.type === 'blockCard' || node.type === 'embedCard') && node.attrs?.url) {
      push(' ');
      push(node.attrs.url, { node, kind: 'url' });
      push(' ');
      return;
    }
    if (node.type === 'mention' && node.attrs?.text) { push(node.attrs.text); return; }
    if (node.type === 'emoji' && node.attrs?.text) { push(node.attrs.text); return; }
    if (node.type === 'status' && node.attrs?.text) { push(node.attrs.text); return; }
    if (node.type === 'date') return;
    const isBlock = BLOCK_TYPES.has(node.type);
    if (isBlock && text.length && !text.endsWith('\n')) push('\n');
    if (Array.isArray(node.content)) node.content.forEach(walk);
    if (isBlock && !text.endsWith('\n')) push('\n');
  };

  walk(doc);
  return { text, segments, hiddenRanges };
}

export function scanAdf(doc, opts = {}) {
  const { text, hiddenRanges } = flattenAdf(doc);
  const findings = scanText(text, { ...opts, hiddenRanges });
  // White-on-white text that reads like prose is suspicious even without a known pattern.
  for (const r of hiddenRanges) {
    const hiddenText = text.slice(r.start, r.end).trim();
    const covered = findings.some((f) => f._start < r.end && r.start < f._end);
    if (!covered && hiddenText.split(/\s+/).length >= 6) {
      findings.push({
        detectorId: 'hidden-formatting', detector: 'Text hidden with formatting', category: 'prompt-injection',
        severity: 'high', confidence: 0.8,
        preview: hiddenText.length > 140 ? `${hiddenText.slice(0, 137)}...` : hiddenText,
        note: 'Text is coloured to be invisible against the page background. People cannot see it; AI agents can.',
        isTestValue: false, compliance: ['OWASP LLM01:2025 Prompt Injection'],
        remediation: 'Delete the hidden text and check page/issue history for who added it.',
        fingerprint: `hidden-${r.start}-${hiddenText.length}`,
        _start: r.start, _end: r.end, _spans: null
      });
    }
  }
  return { text, findings };
}

/**
 * Redact the given findings (which must come from scanAdf on the same doc) in a deep copy.
 * @returns {{doc:object, count:number}}
 */
export function redactAdf(doc, findings) {
  const copy = JSON.parse(JSON.stringify(doc));
  const { segments } = flattenAdf(copy);
  const spans = redactionSpans(findings);
  let count = 0;
  // Group edits per segment, apply right-to-left so offsets stay valid.
  const edits = new Map();
  for (const sp of spans) {
    let labelled = false;
    for (const seg of segments) {
      if (seg.end <= sp.start || seg.start >= sp.end) continue;
      const from = Math.max(sp.start, seg.start) - seg.start;
      const to = Math.min(sp.end, seg.end) - seg.start;
      if (!edits.has(seg)) edits.set(seg, []);
      edits.get(seg).push({ from, to, label: labelled ? '' : sp.label });
      labelled = true;
    }
    if (labelled) count++;
  }
  for (const [seg, list] of edits) {
    list.sort((a, b) => b.from - a.from);
    if (seg.kind === 'text') {
      let t = seg.node.text;
      for (const e of list) t = t.slice(0, e.from) + e.label + t.slice(e.to);
      seg.node.text = t.length ? t : ' ';
      // Make redacted text visible again if it was hidden with colour.
      if (seg.node.marks) seg.node.marks = seg.node.marks.filter((m) => !(m.type === 'textColor' && isHiddenColor(m.attrs?.color)));
    } else if (seg.kind === 'href') {
      seg.node.attrs.href = 'https://redacted.invalid/contextguard';
    } else if (seg.kind === 'url') {
      seg.node.attrs.url = 'https://redacted.invalid/contextguard';
    }
  }
  return { doc: copy, count };
}

/** Minimal ADF builder for comments the app writes. */
export function adfParagraphs(lines) {
  return {
    type: 'doc', version: 1,
    content: lines.map((line) => ({ type: 'paragraph', content: line ? [{ type: 'text', text: line }] : [] }))
  };
}

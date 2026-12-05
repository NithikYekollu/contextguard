// Runs the REAL ContextGuard engine over the demo content and writes JSON fixtures that the
// mock bridge serves in the local UI preview. Nothing here is hand-written output.
import { writeFileSync } from 'node:fs';
import { demoContent } from './demo-content.js';
import { scanJiraIssue, scanConfluencePage, buildRecord, redactJiraIssue, posture } from '../src/items.js';
import { DEFAULT_SETTINGS } from '../src/store.defaults.js';
import { catalogue } from '../src/engine/detectors.js';

const { issues, pages } = demoContent();
const records = {};
const toJira = (i) => ({
  issue: { key: i.key, fields: { summary: i.summary, description: i.description, project: { name: i.project } } },
  comments: i.comments.map((c, n) => ({ id: String(10000 + n), author: { displayName: c.author }, body: c.body }))
});

for (const i of issues) {
  const { issue, comments } = toJira(i);
  records[`jira:${i.key}`] = buildRecord({
    type: 'jira', id: i.key, title: i.summary, url: `/browse/${i.key}`, container: i.project,
    parts: scanJiraIssue(issue, comments, DEFAULT_SETTINGS)
  });
}
for (const pg of pages) {
  records[`confluence:${pg.id}`] = buildRecord({
    type: 'confluence', id: pg.id, title: pg.title, url: `/wiki/spaces/${pg.space}/pages/${pg.id}`, container: `${pg.space} space`,
    parts: scanConfluencePage({ id: pg.id, title: pg.title }, pg.body, [], DEFAULT_SETTINGS)
  });
}

// Simulate "Redact selected" on SUP-12 to capture the post-redaction state.
const sup = issues.find((i) => i.key === 'SUP-12');
const state = toJira(sup);
const fakeJira = {
  async getIssue() { return structuredClone(state); },
  async updateIssueFields(k, fields) { Object.assign(state.issue.fields, fields); },
  async updateComment(k, id, adf) { state.comments.find((c) => c.id === id).body = adf; }
};
const redactResult = await redactJiraIssue('SUP-12', 'all', { jira: fakeJira, settings: DEFAULT_SETTINGS });
const after = buildRecord({
  type: 'jira', id: 'SUP-12', title: sup.summary, url: '/browse/SUP-12', container: sup.project,
  parts: scanJiraIssue(state.issue, state.comments, DEFAULT_SETTINGS), previous: records['jira:SUP-12']
});

const jiraItems = Object.values(records).filter((r) => r.type === 'jira');
const now = Date.now();
const fixtures = {
  records,
  redact: { 'jira:SUP-12': { result: redactResult, record: after } },
  posture: {
    product: 'jira',
    posture: posture(jiraItems),
    sweep: { state: 'done', scanned: 1284, flagged: jiraItems.filter((r) => r.summary.open).length, finishedAt: new Date(now - 3600e3).toISOString() },
    audit: [
      { action: 'auto-redact', type: 'jira', id: 'HELP-31', count: 1, detectors: ['payment-card'], at: new Date(now - 240e3).toISOString() },
      { action: 'redact', type: 'jira', id: 'OPS-3', count: 2, detectors: ['aws-access-key-id', 'aws-secret-access-key'], at: new Date(now - 600e3).toISOString() },
      { action: 'auto-detect', type: 'jira', id: 'VEND-4', count: 2, detectors: ['hidden-formatting', 'invisible-text'], at: new Date(now - 1500e3).toISOString() },
      { action: 'redact', via: 'rovo', type: 'jira', id: 'HR-1', count: 1, detectors: ['us-ssn'], at: new Date(now - 3000e3).toISOString() },
      { action: 'ignore', type: 'jira', id: 'DEV-40', fingerprint: 'x', reason: 'Sandbox key, documented', at: new Date(now - 5000e3).toISOString() },
      { action: 'sweep-start', type: 'jira', at: new Date(now - 7200e3).toISOString() }
    ]
  },
  settings: { settings: { ...DEFAULT_SETTINGS, autoRedact: true }, catalogue: catalogue() }
};
const out = new URL('../static/ui/src/preview-fixtures.json', import.meta.url);
writeFileSync(out, JSON.stringify(fixtures, null, 1));
console.log('fixtures written', Object.keys(records).length, 'records; SUP-12 redacted', redactResult.redacted);

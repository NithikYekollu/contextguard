// Local-preview stand-in for @forge/bridge. Serves fixtures produced by the real engine
// (scripts/make-preview-fixtures.mjs). Only bundled with `npm run preview`, never deployed.
import fixtures from './preview-fixtures.json';

const params = new URLSearchParams(window.location.search);
const viewName = params.get('view') || 'issue';
const item = params.get('item') || 'jira:SUP-12';
const TYPES = { issue: 'jira:issuePanel', page: 'confluence:contentBylineItem', admin: 'jira:adminPage' };
let redacted = false;
const delay = (v, ms = 250) => new Promise((r) => setTimeout(() => r(structuredClone(v)), ms));

export const view = {
  getContext: () => delay({ siteUrl: 'https://contextguard-demo.atlassian.net', extension: { type: TYPES[viewName] } }, 50),
  theme: { enable: () => Promise.resolve() }
};
export const router = { open: (u) => console.log('router.open', u), navigate: (u) => console.log('router.navigate', u) };
export async function invoke(name) {
  switch (name) {
    case 'getItem': return delay(redacted && fixtures.redact[item] ? fixtures.redact[item].record : fixtures.records[item]);
    case 'redact': redacted = true; return delay(fixtures.redact[item] || { result: { redacted: 0, locations: [] }, record: fixtures.records[item] }, 900);
    case 'setIgnored': return delay(fixtures.records[item]);
    case 'getPosture': return delay(fixtures.posture);
    case 'getSettings': return delay(fixtures.settings);
    case 'saveSettings': return delay(fixtures.settings.settings);
    case 'startSweep': return delay({ state: 'running', scanned: 0, flagged: 0 });
    default: throw new Error(`mock: unknown resolver ${name}`);
  }
}

// Seeds a Jira + Confluence developer site with the FAKE demo content used in the video.
// Usage:
//   ATLASSIAN_SITE=your-site.atlassian.net ATLASSIAN_EMAIL=you@example.com ATLASSIAN_API_TOKEN=... \
//   JIRA_PROJECT=KAN CONFLUENCE_SPACE=SD node scripts/seed-demo.mjs
// Creates issues (with comments) in JIRA_PROJECT and pages in CONFLUENCE_SPACE. Every value is fake.
import { demoContent } from './demo-content.js';

const { ATLASSIAN_SITE, ATLASSIAN_EMAIL, ATLASSIAN_API_TOKEN, JIRA_PROJECT, CONFLUENCE_SPACE } = process.env;
if (!ATLASSIAN_SITE || !ATLASSIAN_EMAIL || !ATLASSIAN_API_TOKEN) {
  console.error('Set ATLASSIAN_SITE, ATLASSIAN_EMAIL and ATLASSIAN_API_TOKEN (plus JIRA_PROJECT and/or CONFLUENCE_SPACE).');
  process.exit(1);
}
const base = `https://${ATLASSIAN_SITE.replace(/^https?:\/\//, '').replace(/\/$/, '')}`;
const auth = 'Basic ' + Buffer.from(`${ATLASSIAN_EMAIL}:${ATLASSIAN_API_TOKEN}`).toString('base64');

async function call(method, path, body) {
  const res = await fetch(base + path, {
    method,
    headers: { Authorization: auth, Accept: 'application/json', 'Content-Type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined
  });
  const text = await res.text();
  if (!res.ok) throw new Error(`${method} ${path} -> ${res.status} ${text.slice(0, 300)}`);
  return text ? JSON.parse(text) : {};
}

const { issues, pages } = demoContent();

if (JIRA_PROJECT) {
  const meta = await call('GET', `/rest/api/3/project/${JIRA_PROJECT}`);
  const type = (meta.issueTypes || []).find((t) => !t.subtask && /task|story|bug/i.test(t.name)) || meta.issueTypes?.[0];
  for (const i of issues) {
    const created = await call('POST', '/rest/api/3/issue', {
      fields: { project: { key: JIRA_PROJECT }, issuetype: { id: type.id }, summary: `[${i.project}] ${i.summary}`, description: i.description }
    });
    for (const c of i.comments) {
      const body = { ...c.body, content: [{ type: 'paragraph', content: [{ type: 'text', text: `${c.author}:`, marks: [{ type: 'strong' }] }] }, ...c.body.content] };
      await call('POST', `/rest/api/3/issue/${created.key}/comment`, { body });
    }
    console.log(`Jira: ${created.key}  (demo ${i.key})`);
  }
}

if (CONFLUENCE_SPACE) {
  const spaces = await call('GET', `/wiki/api/v2/spaces?keys=${encodeURIComponent(CONFLUENCE_SPACE)}`);
  const space = spaces.results?.[0];
  if (!space) throw new Error(`Space ${CONFLUENCE_SPACE} not found`);
  for (const pg of pages) {
    const created = await call('POST', '/wiki/api/v2/pages', {
      spaceId: space.id, status: 'current', title: `${pg.title} (${Date.now() % 10000})`,
      body: { representation: 'atlas_doc_format', value: JSON.stringify(pg.body) }
    });
    console.log(`Confluence: ${created.id}  ${created.title}`);
  }
}
console.log('Done. Open an issue to see the ContextGuard panel, or ask the ContextGuard agent in Rovo.');

import apiPkg, { route } from '@forge/api';

const api = apiPkg.asUser ? apiPkg : apiPkg.default;

const actor = (asUser) => (asUser ? api.asUser() : api.asApp());

async function json(res, what) {
  if (res.status === 204) return {};
  const body = await res.text();
  if (!res.ok) {
    const err = new Error(`${what} failed: HTTP ${res.status} ${body.slice(0, 300)}`);
    err.status = res.status;
    throw err;
  }
  return body ? JSON.parse(body) : {};
}

export async function getIssue(key, { asUser = true } = {}) {
  const res = await actor(asUser).requestJira(
    route`/rest/api/3/issue/${key}?fields=summary,description,comment,project,labels,status`
  );
  const issue = await json(res, `Get issue ${key}`);
  const commentField = issue.fields?.comment || { comments: [], total: 0 };
  let comments = commentField.comments || [];
  if ((commentField.total || 0) > comments.length) comments = await listComments(key, { asUser });
  return { issue, comments };
}

export async function listComments(key, { asUser = true } = {}) {
  const out = [];
  let startAt = 0;
  for (let page = 0; page < 20; page++) {
    const res = await actor(asUser).requestJira(
      route`/rest/api/3/issue/${key}/comment?startAt=${String(startAt)}&maxResults=100`
    );
    const data = await json(res, `List comments ${key}`);
    out.push(...(data.comments || []));
    startAt += (data.comments || []).length;
    if (!data.comments?.length || startAt >= data.total) break;
  }
  return out;
}

export async function updateIssueFields(key, fields, { asUser = true } = {}) {
  const res = await actor(asUser).requestJira(route`/rest/api/3/issue/${key}?notifyUsers=false`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({ fields })
  });
  return json(res, `Update issue ${key}`);
}

export async function updateComment(key, commentId, adf, { asUser = true } = {}) {
  const res = await actor(asUser).requestJira(route`/rest/api/3/issue/${key}/comment/${commentId}?notifyUsers=false`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({ body: adf })
  });
  return json(res, `Update comment ${commentId}`);
}

export async function addLabel(key, label) {
  const res = await api.asApp().requestJira(route`/rest/api/3/issue/${key}?notifyUsers=false`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({ update: { labels: [{ add: label }] } })
  });
  return json(res, `Label issue ${key}`);
}

export async function addComment(key, adf) {
  const res = await api.asApp().requestJira(route`/rest/api/3/issue/${key}/comment`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({ body: adf })
  });
  return json(res, `Comment on ${key}`);
}

export async function searchIssues(jql, nextPageToken) {
  const res = await api.asApp().requestJira(route`/rest/api/3/search/jql`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({
      jql,
      maxResults: 25,
      fields: ['summary', 'description', 'comment', 'project'],
      ...(nextPageToken ? { nextPageToken } : {})
    })
  });
  return json(res, 'Search issues');
}

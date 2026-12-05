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

function parseAdf(bodyObj) {
  const v = bodyObj?.atlas_doc_format?.value;
  if (!v) return { type: 'doc', version: 1, content: [] };
  return typeof v === 'string' ? JSON.parse(v) : v;
}

export async function getPage(id, { asUser = true } = {}) {
  const res = await actor(asUser).requestConfluence(route`/wiki/api/v2/pages/${id}?body-format=atlas_doc_format`);
  const page = await json(res, `Get page ${id}`);
  return { page, adf: parseAdf(page.body) };
}

export async function getFooterComments(id, { asUser = true } = {}) {
  const res = await actor(asUser).requestConfluence(
    route`/wiki/api/v2/pages/${id}/footer-comments?body-format=atlas_doc_format&limit=100`
  );
  const data = await json(res, `Footer comments ${id}`);
  return (data.results || []).map((c) => ({ ...c, adf: parseAdf(c.body) }));
}

export async function updatePage(page, adf, message, { asUser = true } = {}) {
  const res = await actor(asUser).requestConfluence(route`/wiki/api/v2/pages/${page.id}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({
      id: page.id,
      status: 'current',
      title: page.title,
      body: { representation: 'atlas_doc_format', value: JSON.stringify(adf) },
      version: { number: page.version.number + 1, message }
    })
  });
  return json(res, `Update page ${page.id}`);
}

export async function updateFooterComment(comment, adf, { asUser = true } = {}) {
  const res = await actor(asUser).requestConfluence(route`/wiki/api/v2/footer-comments/${comment.id}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({
      version: { number: comment.version.number + 1, message: 'ContextGuard redaction' },
      body: { representation: 'atlas_doc_format', value: JSON.stringify(adf) }
    })
  });
  return json(res, `Update comment ${comment.id}`);
}

/** Delete historical versions (they still contain the secret after redaction). */
export async function purgeOldVersions(pageId, currentVersion, { asUser = true } = {}) {
  let deleted = 0;
  const errors = [];
  // Delete from newest historical version down to 1: later versions may be renumbered
  // after a delete, but lower numbers never are, so descending order is always safe.
  for (let v = currentVersion - 1; v >= 1; v--) {
    const res = await actor(asUser).requestConfluence(route`/wiki/rest/api/content/${pageId}/version/${String(v)}`, {
      method: 'DELETE'
    });
    if (res.status === 204 || res.ok) deleted++;
    else {
      errors.push(`HTTP ${res.status}`);
      break;
    }
  }
  return { deleted, errors };
}

export async function listPages(cursor) {
  const res = await api.asApp().requestConfluence(
    cursor
      ? route`/wiki/api/v2/pages?body-format=atlas_doc_format&limit=25&status=current&cursor=${cursor}`
      : route`/wiki/api/v2/pages?body-format=atlas_doc_format&limit=25&status=current`
  );
  const data = await json(res, 'List pages');
  const next = data._links?.next ? new URL(data._links.next, 'https://x.invalid').searchParams.get('cursor') : null;
  return { pages: (data.results || []).map((p) => ({ page: p, adf: parseAdf(p.body) })), next };
}

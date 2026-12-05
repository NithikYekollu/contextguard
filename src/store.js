// Persistence in Forge KVS. Only masked previews and fingerprints are stored:
// ContextGuard never writes a raw secret or regulated value to its own storage.
import { kvs, WhereConditions } from '@forge/kvs';
import { randomBytes } from 'crypto';
import { ALL_CATEGORIES } from './engine/scan.js';
import { DEFAULT_SETTINGS } from './store.defaults.js';

export { DEFAULT_SETTINGS };

export async function getSettings() {
  const saved = (await kvs.get('settings')) || {};
  return { ...DEFAULT_SETTINGS, ...saved, fingerprintKey: await getFingerprintKey() };
}

// Per-installation HMAC key for fingerprints, kept in Forge's encrypted secret store.
async function getFingerprintKey() {
  let key = await kvs.getSecret('fingerprint-key');
  if (!key) {
    key = randomBytes(32).toString('hex');
    await kvs.setSecret('fingerprint-key', key);
  }
  return key;
}

export async function saveSettings(patch) {
  const { fingerprintKey, ...current } = await getSettings();
  const next = { ...current };
  if (Array.isArray(patch.categories)) next.categories = patch.categories.filter((c) => ALL_CATEGORIES.includes(c));
  if (Array.isArray(patch.disabledDetectors)) next.disabledDetectors = patch.disabledDetectors.map(String).slice(0, 100);
  for (const k of ['autoLabel', 'alertComment']) if (typeof patch[k] === 'boolean') next[k] = patch[k];
  if (['critical', 'high', 'medium', 'low'].includes(patch.alertMinSeverity)) next.alertMinSeverity = patch.alertMinSeverity;
  if (typeof patch.label === 'string' && /^[A-Za-z0-9_.-]{1,40}$/.test(patch.label)) next.label = patch.label;
  if (typeof patch.jiraSweepJql === 'string' && patch.jiraSweepJql.length < 500) next.jiraSweepJql = patch.jiraSweepJql;
  if (Number.isInteger(patch.maxSweepItems)) next.maxSweepItems = Math.max(25, Math.min(10000, patch.maxSweepItems));
  for (const k of ['autoRedact', 'autoRedactNotify']) if (typeof patch[k] === 'boolean') next[k] = patch[k];
  if (Array.isArray(patch.autoRedactDetectors)) next.autoRedactDetectors = patch.autoRedactDetectors.map(String).slice(0, 50);
  await kvs.set('settings', next);
  return next;
}

const itemKey = (type, id) => `item:${type}:${id}`;

export async function getItem(type, id) {
  return (await kvs.get(itemKey(type, id))) || null;
}

/** Store items with findings; drop clean items so the index stays small. */
export async function saveItem(record) {
  const key = itemKey(record.type, record.id);
  if (!record.findings.length) {
    await kvs.delete(key);
    return;
  }
  await kvs.set(key, record);
}

export async function listItems(limit = 2000) {
  const out = [];
  let cursor;
  do {
    let q = kvs.query().where('key', WhereConditions.beginsWith('item:')).limit(100);
    if (cursor) q = q.cursor(cursor);
    const page = await q.getMany();
    for (const r of page.results) out.push(r.value);
    cursor = page.nextCursor;
  } while (cursor && out.length < limit);
  return out;
}

export async function appendAudit(entry) {
  // Reverse timestamp so lexicographic order = newest first.
  const rev = String(9999999999999 - Date.now()).padStart(13, '0');
  const key = `audit:${rev}:${Math.random().toString(36).slice(2, 8)}`;
  await kvs.set(key, { ...entry, at: new Date().toISOString() });
}

export async function listAudit(limit = 50) {
  const page = await kvs.query().where('key', WhereConditions.beginsWith('audit:')).limit(limit).getMany();
  return page.results.map((r) => r.value);
}

export async function getSweep() {
  return (await kvs.get('sweep')) || { state: 'idle' };
}

export async function setSweep(status) {
  await kvs.set('sweep', status);
  return status;
}

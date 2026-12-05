import React, { useEffect, useMemo, useState, useCallback } from 'react';
import { createRoot } from 'react-dom/client';
import { invoke, view, router } from '@forge/bridge';
import './styles.css';

const SEV = ['critical', 'high', 'medium', 'low'];
const CAT_LABEL = { secret: 'Secrets', 'regulated-data': 'Regulated data', 'prompt-injection': 'Prompt injection' };

// ------------------------------------------------------------------ small pieces
function Shield({ size = 28 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" aria-hidden="true">
      <path d="M16 2 4 6.5v8.8c0 7.3 5.1 13.4 12 15.2 6.9-1.8 12-7.9 12-15.2V6.5L16 2z" fill="#0c66e4" />
      <path d="M16 5.2 7 8.6v6.7c0 5.6 3.8 10.4 9 11.9V5.2z" fill="#388bff" />
      <path d="m11.5 16.2 3.2 3.2 6.3-6.6" fill="none" stroke="#fff" strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

function WarnIcon() {
  return (
    <svg width="18" height="18" viewBox="0 0 24 24" aria-hidden="true">
      <path d="M12 2 1 21h22L12 2z" fill="currentColor" opacity=".18" />
      <path d="M12 9v5m0 3.5v.5" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" />
    </svg>
  );
}

function CheckIcon() {
  return (
    <svg width="18" height="18" viewBox="0 0 24 24" aria-hidden="true">
      <circle cx="12" cy="12" r="10" fill="currentColor" opacity=".18" />
      <path d="m7.5 12.5 3 3 6-6.5" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

function Ring({ score }) {
  const r = 24;
  const c = 2 * Math.PI * r;
  const color = score >= 70 ? '#c9372c' : score >= 40 ? '#e2483d' : score >= 15 ? '#e2b203' : '#22a06b';
  return (
    <svg className="ring" viewBox="0 0 56 56" role="img" aria-label={`Risk score ${score} of 100`}>
      <circle cx="28" cy="28" r={r} fill="none" stroke="var(--cg-sunken)" strokeWidth="6" />
      <circle cx="28" cy="28" r={r} fill="none" stroke={color} strokeWidth="6" strokeLinecap="round"
        strokeDasharray={`${(c * score) / 100} ${c}`} transform="rotate(-90 28 28)" />
      <text x="28" y="33" textAnchor="middle">{score}</text>
    </svg>
  );
}

const Lozenge = ({ kind, children }) => <span className={`lozenge ${kind}`}>{children}</span>;

function Counts({ bySeverity }) {
  return (
    <div className="counts">
      {SEV.map((s) => (bySeverity?.[s] ? <Lozenge key={s} kind={s}>{bySeverity[s]} {s}</Lozenge> : null))}
    </div>
  );
}

function Spinner({ label }) {
  return <div className="row" style={{ padding: 16 }}><span className="spinner" /> <span className="muted">{label}</span></div>;
}

function ErrorBox({ error }) {
  return <div className="banner warn"><WarnIcon /><div><b>Something went wrong</b>{String(error?.message || error)}</div></div>;
}

// ------------------------------------------------------------------ item view (Jira issue panel / Confluence byline)
function FindingCard({ f, checked, onCheck, onIgnore }) {
  const ignored = f.status === 'ignored';
  return (
    <div className={`finding ${ignored ? 'ignored' : ''}`}>
      <div className="head">
        {!ignored && <input type="checkbox" checked={checked} onChange={(e) => onCheck(e.target.checked)} aria-label={`Select ${f.detector}`} />}
        <Lozenge kind={f.severity}>{f.severity}</Lozenge>
        <span className="name">{f.detector}</span>
        {f.isTestValue && <Lozenge kind="info">test value</Lozenge>}
        {ignored && <Lozenge kind="low">ignored</Lozenge>}
        <span className="spacer" />
        <button className="btn subtle small" onClick={() => onIgnore(!ignored)}>{ignored ? 'Restore' : 'Ignore'}</button>
      </div>
      <div className="where">{f.location?.label} · {Math.round(f.confidence * 100)}% confidence</div>
      <div className="value">{f.preview}</div>
      {f.note && <div className="note">{f.note}</div>}
      {!ignored && !f.isTestValue && <div className="fix"><b>Fix:</b> {f.remediation}</div>}
      {!ignored && f.isTestValue && <div className="fix"><b>Low risk:</b> published test/example value. Not selected for redaction by default.</div>}
      {!ignored && !f.isTestValue && f.compliance?.length > 0 && (
        <div className="tags">{f.compliance.map((c) => <span className="tag" key={c}>{c}</span>)}</div>
      )}
    </div>
  );
}

function ItemView({ isConfluence }) {
  const [record, setRecord] = useState(null);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const [selected, setSelected] = useState(new Set());
  const [tab, setTab] = useState('all');
  const [result, setResult] = useState(null);
  const [purge, setPurge] = useState(false);

  const load = useCallback(async () => {
    setError(null);
    try {
      const r = await invoke('getItem');
      setRecord(r);
      setSelected(new Set(r.findings.filter((f) => f.status === 'open' && !f.isTestValue).map((f) => f.fingerprint)));
    } catch (e) { setError(e); }
  }, []);
  useEffect(() => { load(); }, [load]);

  if (error) return <div className="cg"><ErrorBox error={error} /></div>;
  if (!record) return <div className="cg"><Spinner label="Scanning summary, description and comments..." /></div>;

  const open = record.findings.filter((f) => f.status === 'open');
  const injection = open.filter((f) => f.category === 'prompt-injection');
  const visible = record.findings.filter((f) => tab === 'all' || f.category === tab);
  const catCounts = record.findings.reduce((a, f) => ({ ...a, [f.category]: (a[f.category] || 0) + 1 }), {});

  const redact = async () => {
    setBusy(true); setResult(null);
    try {
      const r = await invoke('redact', { fingerprints: [...selected], purgeHistory: purge });
      setRecord(r.record); setResult(r.result); setSelected(new Set());
    } catch (e) { setError(e); }
    setBusy(false);
  };
  const ignore = async (f, ignored) => {
    const r = await invoke('setIgnored', { fingerprint: f.fingerprint, ignored });
    if (r) setRecord(r);
    setSelected((s) => { const n = new Set(s); n.delete(f.fingerprint); return n; });
  };

  const real = open.filter((f) => !f.isTestValue);
  const tests = open.length - real.length;
  const verdict = real.length === 0
    ? (tests ? `No real risks (${tests} test value${tests === 1 ? '' : 's'})` : 'No sensitive data found')
    : `${real.length} risk${real.length === 1 ? '' : 's'} found in this ${isConfluence ? 'page' : 'issue'}${tests ? ` + ${tests} test value${tests === 1 ? '' : 's'}` : ''}`;

  return (
    <div className="cg">
      <div className="verdict">
        <Ring score={record.score} />
        <div>
          <div className="title">{verdict}</div>
          <Counts bySeverity={record.summary.bySeverity} />
          <div className="muted">Scanned {new Date(record.scannedAt).toLocaleTimeString()} · values are masked and never stored</div>
        </div>
      </div>

      {result && (
        <div className="banner ok"><CheckIcon /><div>
          <b>Redacted {result.redacted} value{result.redacted === 1 ? '' : 's'}</b>
          {result.purge ? `Deleted ${result.purge.deleted} old page version(s). ` : ''}
          Now rotate any exposed credentials: old values can survive in {isConfluence ? 'page history if not purged' : 'issue history'}, notifications and exports.
        </div></div>
      )}

      {injection.length > 0 && (
        <div className="banner warn"><WarnIcon /><div>
          <b>Unsafe for AI agents</b>
          This {isConfluence ? 'page' : 'issue'} contains {injection.length} instruction{injection.length === 1 ? '' : 's'} aimed at AI agents such as Rovo. Agents that read it may follow them.
        </div></div>
      )}

      {real.length === 0 && !result && (
        <div className="banner ok"><CheckIcon /><div><b>Safe to share and safe for agents</b>No secrets, regulated data or injected instructions detected.</div></div>
      )}

      {record.findings.length > 0 && (
        <>
          <div className="tabs" role="tablist">
            <button className={`tab ${tab === 'all' ? 'active' : ''}`} onClick={() => setTab('all')}>All ({record.findings.length})</button>
            {Object.keys(CAT_LABEL).filter((c) => catCounts[c]).map((c) => (
              <button key={c} className={`tab ${tab === c ? 'active' : ''}`} onClick={() => setTab(c)}>{CAT_LABEL[c]} ({catCounts[c]})</button>
            ))}
          </div>
          {visible.map((f) => (
            <FindingCard key={f.fingerprint} f={f} checked={selected.has(f.fingerprint)}
              onCheck={(v) => setSelected((s) => { const n = new Set(s); v ? n.add(f.fingerprint) : n.delete(f.fingerprint); return n; })}
              onIgnore={(v) => ignore(f, v)} />
          ))}
          <div className="actions row wrap">
            <button className="btn primary" disabled={busy || selected.size === 0} onClick={redact}>
              {busy ? 'Redacting...' : `Redact selected (${selected.size})`}
            </button>
            <button className="btn" disabled={busy} onClick={load}>Rescan</button>
            {isConfluence && (
              <label className="check small"><input type="checkbox" checked={purge} onChange={(e) => setPurge(e.target.checked)} /> Also delete old page versions</label>
            )}
          </div>
        </>
      )}
      {record.findings.length === 0 && <div className="row"><button className="btn" onClick={load}>Rescan</button></div>}
    </div>
  );
}

// ------------------------------------------------------------------ admin dashboard
function Bars({ rows, kindOf }) {
  const max = Math.max(1, ...rows.map((r) => r[1]));
  return rows.map(([label, n]) => (
    <div className="bar" key={label}>
      <span className="label" title={label}>{label}</span>
      <span className="track"><span className={`fill ${kindOf ? kindOf(label) : ''}`} style={{ width: `${(100 * n) / max}%`, display: 'block' }} /></span>
      <span className="num">{n}</span>
    </div>
  ));
}

function Overview({ data, siteUrl, onSweep, sweeping }) {
  const p = data.posture;
  const sweep = data.sweep;
  const open = (url) => router.open(`${siteUrl || ''}${url}`);
  return (
    <div className="grid">
      <div className="card span3">
        <h3>Posture grade</h3>
        <div className={`grade ${p.grade}`}>{p.grade}</div>
        <div className="muted">{p.score}/100 · lower exposure is better</div>
      </div>
      <div className="card span3">
        <h3>Open findings</h3>
        <div className="stat">{p.openFindings}</div>
        <Counts bySeverity={p.bySeverity} />
      </div>
      <div className="card span3">
        <h3>Flagged {data.product === 'jira' ? 'issues' : 'pages'}</h3>
        <div className="stat">{p.flaggedItems}</div>
        <div className="muted">{sweep?.scanned ? `of ${sweep.scanned} scanned in last sweep` : 'run a sweep to scan history'}</div>
      </div>
      <div className="card span3">
        <h3>Workspace sweep</h3>
        {sweep?.state === 'running' ? (
          <>
            <div className="muted">Scanning... {sweep.scanned} done, {sweep.flagged} flagged</div>
            <div className="progress"><div style={{ width: `${Math.min(95, 5 + sweep.scanned / 5)}%` }} /></div>
          </>
        ) : (
          <div className="muted" style={{ marginBottom: 8 }}>
            {sweep?.state === 'done' ? `Last sweep ${new Date(sweep.finishedAt).toLocaleString()}: ${sweep.scanned} scanned, ${sweep.flagged} flagged` :
              sweep?.state === 'error' ? `Last sweep failed: ${sweep.error}` : 'New and edited content is scanned automatically.'}
          </div>
        )}
        <button className="btn primary" onClick={onSweep} disabled={sweeping || sweep?.state === 'running'}>Scan existing content</button>
      </div>

      <div className="card span4">
        <h2>By severity</h2>
        <Bars rows={SEV.map((s) => [s, p.bySeverity[s] || 0])} kindOf={(l) => l} />
        <h2 style={{ marginTop: 18 }}>By risk type</h2>
        <Bars rows={Object.entries(CAT_LABEL).map(([k, v]) => [v, p.byCategory[k] || 0])} />
      </div>
      <div className="card span4">
        <h2>Top detectors</h2>
        {p.byDetector.length ? <Bars rows={p.byDetector} /> : <div className="empty">Nothing found yet</div>}
      </div>
      <div className="card span4">
        <h2>Where it lives</h2>
        {p.byContainer.length ? <Bars rows={p.byContainer} /> : <div className="empty">Nothing found yet</div>}
      </div>

      <div className="card span12">
        <h2>Riskiest {data.product === 'jira' ? 'issues' : 'pages'}</h2>
        {p.top.length === 0 ? <div className="empty">No open findings. Nice.</div> : (
          <table>
            <thead><tr><th>Item</th><th>Risk</th><th>Findings</th><th>Types</th><th>Last scanned</th></tr></thead>
            <tbody>
              {p.top.map((i) => (
                <tr key={`${i.type}:${i.id}`}>
                  <td><button className="link" onClick={() => open(i.url)}>{i.type === 'jira' ? `${i.id} · ` : ''}{i.title}</button><div className="muted">{i.container}</div></td>
                  <td><Lozenge kind={i.score >= 70 ? 'critical' : i.score >= 40 ? 'high' : i.score >= 15 ? 'medium' : 'low'}>{i.score}</Lozenge></td>
                  <td><Counts bySeverity={i.summary.bySeverity} /></td>
                  <td className="small">{[...new Set(i.findings.filter((f) => f.status === 'open').map((f) => f.detector))].slice(0, 3).join(', ')}</td>
                  <td className="muted">{new Date(i.scannedAt).toLocaleString()}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}

function Settings() {
  const [state, setState] = useState(null);
  const [saved, setSaved] = useState(false);
  useEffect(() => { invoke('getSettings').then(setState); }, []);
  if (!state) return <Spinner label="Loading settings..." />;
  const s = state.settings;
  const set = (patch) => { setSaved(false); setState({ ...state, settings: { ...s, ...patch } }); };
  const toggleCat = (c) => set({ categories: s.categories.includes(c) ? s.categories.filter((x) => x !== c) : [...s.categories, c] });
  const toggleDet = (id) => set({ disabledDetectors: s.disabledDetectors.includes(id) ? s.disabledDetectors.filter((x) => x !== id) : [...s.disabledDetectors, id] });
  const save = async () => { const next = await invoke('saveSettings', s); setState({ ...state, settings: next }); setSaved(true); };
  return (
    <div className="grid">
      <div className="card span6">
        <h2>What to look for</h2>
        {Object.entries(CAT_LABEL).map(([c, label]) => (
          <label className="check" key={c}><input type="checkbox" checked={s.categories.includes(c)} onChange={() => toggleCat(c)} /> {label}</label>
        ))}
        <h2 style={{ marginTop: 16 }}>Automatic response</h2>
        <label className="check"><input type="checkbox" checked={s.autoLabel} onChange={(e) => set({ autoLabel: e.target.checked })} /> Add the label <code>{s.label}</code> to issues with new findings</label>
        <label className="check"><input type="checkbox" checked={s.alertComment} onChange={(e) => set({ alertComment: e.target.checked })} /> Post a comment (without the value) when new findings appear</label>
        <h2 style={{ marginTop: 16 }}>Regulated-data auto-redaction</h2>
        <div className="muted" style={{ marginBottom: 6 }}>For service desks in healthcare, finance and insurance: remove card numbers, SSNs and PHI the moment a customer or agent posts them, so they never sit in Jira (PCI DSS / HIPAA scope reduction).</div>
        <label className="check"><input type="checkbox" checked={s.autoRedact} onChange={(e) => set({ autoRedact: e.target.checked })} /> Auto-redact on create, edit and comment</label>
        <label className="check"><input type="checkbox" checked={s.autoRedactNotify} disabled={!s.autoRedact} onChange={(e) => set({ autoRedactNotify: e.target.checked })} /> Tell the requester why (comment without the value)</label>
        <div className="tags" style={{ marginBottom: 6 }}>{(s.autoRedactDetectors || []).map((d) => <span className="tag" key={d}>{state.catalogue.find((c) => c.id === d)?.name || d}</span>)}</div>
        <div className="field" style={{ marginTop: 10 }}>
          <label>Alert on severity at or above</label>
          <select value={s.alertMinSeverity} onChange={(e) => set({ alertMinSeverity: e.target.value })}>
            {SEV.map((x) => <option key={x} value={x}>{x}</option>)}
          </select>
        </div>
        <div className="field">
          <label>Jira sweep scope (JQL)</label>
          <input type="text" value={s.jiraSweepJql} onChange={(e) => set({ jiraSweepJql: e.target.value })} />
        </div>
        <div className="row"><button className="btn primary" onClick={save}>Save settings</button>{saved && <span className="muted">Saved</span>}</div>
      </div>
      <div className="card span6">
        <h2>Detectors ({state.catalogue.length})</h2>
        <div style={{ maxHeight: 460, overflow: 'auto' }}>
          {state.catalogue.map((d) => (
            <label className="check small" key={d.id}>
              <input type="checkbox" checked={!s.disabledDetectors.includes(d.id)} onChange={() => toggleDet(d.id)} />
              <Lozenge kind={d.severity}>{d.severity}</Lozenge> {d.name} <span className="muted">· {CAT_LABEL[d.category]}</span>
            </label>
          ))}
        </div>
      </div>
    </div>
  );
}

function toCsv(rows) {
  const esc = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
  return rows.map((r) => r.map(esc).join(',')).join('\n');
}

function Audit({ entries, posture: p }) {
  const [csv, setCsv] = useState(null);
  if (!entries?.length) return <div className="card"><div className="empty">No activity yet.</div></div>;
  const label = { redact: 'Redacted', 'auto-redact': 'Auto-redacted', ignore: 'Ignored finding', unignore: 'Restored finding', 'auto-detect': 'Detected on save', 'sweep-start': 'Started sweep', settings: 'Changed settings' };
  const exportEvidence = () => {
    const rows = [['record', 'when', 'action', 'item', 'count', 'detectors', 'via', 'reason']];
    for (const e of entries) rows.push(['audit', e.at, e.action, e.id || '', e.count ?? '', [...new Set(e.detectors || [])].join(' '), e.via || 'ui', e.reason || '']);
    for (const i of p?.top || []) {
      for (const f of i.findings) rows.push(['finding', i.scannedAt, f.status, i.id, 1, f.detectorId, f.location?.label || '', (f.compliance || []).join('; ')]);
    }
    const text = toCsv(rows);
    setCsv(text);
    try {
      const a = document.createElement('a');
      a.href = URL.createObjectURL(new Blob([text], { type: 'text/csv' }));
      a.download = `contextguard-evidence-${new Date().toISOString().slice(0, 10)}.csv`;
      a.click();
    } catch { /* sandboxed iframe: CSV stays visible below */ }
  };
  return (
    <div className="card">
      <div className="row" style={{ marginBottom: 8 }}>
        <span className="muted">Every detection, redaction and exception is logged without the sensitive value. Export it as evidence for PCI DSS, HIPAA or SOC 2 reviews.</span>
        <span className="spacer" />
        <button className="btn" onClick={exportEvidence}>Export evidence (CSV)</button>
      </div>
      {csv && <textarea readOnly value={csv} style={{ width: '100%', height: 120, fontFamily: 'monospace', fontSize: 11, marginBottom: 8 }} />}
      <table>
        <thead><tr><th>When</th><th>Action</th><th>Item</th><th>Details</th></tr></thead>
        <tbody>
          {entries.map((e, i) => (
            <tr key={i}>
              <td className="muted">{new Date(e.at).toLocaleString()}</td>
              <td>{label[e.action] || e.action}{e.via === 'rovo' ? ' (via Rovo)' : ''}</td>
              <td>{e.id || '-'}</td>
              <td className="small">{e.count != null ? `${e.count} value(s)` : ''} {e.detectors?.length ? `· ${[...new Set(e.detectors)].join(', ')}` : ''}{e.reason ? ` · ${e.reason}` : ''}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Dashboard({ siteUrl }) {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [tab, setTab] = useState('overview');
  const [sweeping, setSweeping] = useState(false);
  const load = useCallback(() => invoke('getPosture').then(setData).catch(setError), []);
  useEffect(() => { load(); }, [load]);
  useEffect(() => {
    if (data?.sweep?.state !== 'running') return undefined;
    const t = setTimeout(load, 3000);
    return () => clearTimeout(t);
  }, [data, load]);
  const sweep = async () => { setSweeping(true); await invoke('startSweep').catch(setError); await load(); setSweeping(false); };
  return (
    <div className="cg page">
      <div className="logo"><Shield /><h1>ContextGuard</h1></div>
      <div className="muted" style={{ marginBottom: 12 }}>Keeps your {data?.product === 'confluence' ? 'Confluence' : 'Jira'} context safe for people and AI agents: leaked secrets, regulated data and prompt injection.</div>
      <div className="tabs">
        {['overview', 'settings', 'audit'].map((t) => (
          <button key={t} className={`tab ${tab === t ? 'active' : ''}`} onClick={() => setTab(t)}>{t === 'audit' ? 'Audit log' : t[0].toUpperCase() + t.slice(1)}</button>
        ))}
      </div>
      {error && <ErrorBox error={error} />}
      {!data && !error && <Spinner label="Loading posture..." />}
      {data && tab === 'overview' && <Overview data={data} siteUrl={siteUrl} onSweep={sweep} sweeping={sweeping} />}
      {tab === 'settings' && <Settings />}
      {data && tab === 'audit' && <Audit entries={data.audit} posture={data.posture} />}
    </div>
  );
}

// ------------------------------------------------------------------ root
function App() {
  const [ctx, setCtx] = useState(null);
  useEffect(() => { view.getContext().then(setCtx); view.theme?.enable?.(); }, []);
  if (!ctx) return <Spinner label="Loading..." />;
  const type = ctx.extension?.type || '';
  if (type === 'jira:adminPage' || type === 'confluence:globalSettings') return <Dashboard siteUrl={ctx.siteUrl} />;
  return <ItemView isConfluence={type.startsWith('confluence')} />;
}

createRoot(document.getElementById('root')).render(<App />);

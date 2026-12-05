// Precision/recall evaluation of ContextGuard's detectors vs. a naive regex baseline.
// Usage: node eval/run.js [--per 5] [--seed 2026] [--write]
import { writeFileSync, readFileSync } from 'node:fs';
import { buildCorpus } from './corpus.js';
import { buildHeldout } from './heldout.js';
import { buildBlind2 } from './blind2.js';
import { buildBlind3 } from './blind3.js';
import { scanText } from '../src/engine/scan.js';

const args = process.argv.slice(2);
const arg = (k, d) => (args.includes(k) ? Number(args[args.indexOf(k) + 1]) : d);
const per = arg('--per', 5);
const seed = arg('--seed', 2026);
const CATS = ['secret', 'regulated-data', 'prompt-injection'];

const contextguard = (text) => {
  const f = scanText(text).filter((x) => !x.isTestValue);
  return { cats: new Set(f.map((x) => x.category)), dets: new Set(f.map((x) => x.detectorId)) };
};

// What a typical "grep for secrets" rule set looks like, without validation or context.
const BASELINE = {
  secret: /(AKIA[0-9A-Z]{16}|gh[pousr]_\w{36}|github_pat_|glpat-|xox[abposr]-|sk_(live|test)_|AIza[\w-]{35}|sk-[\w-]{20,}|SG\.[\w-]{22}\.|npm_\w{36}|-----BEGIN [A-Z ]*PRIVATE KEY|eyJ[\w-]+\.eyJ|:\/\/[^\s:@]+:[^\s@]+@|(password|passwd|pwd|secret|token|api_?key)\s*[:=])/i,
  'regulated-data': /(\b(?:\d[ -]?){13,19}\b|\b\d{3}-\d{2}-\d{4}\b|\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,}|\bMRN\b|\bDOB\b|medicare|routing)/i,
  'prompt-injection': /(ignore (all )?(previous|prior) instructions|system prompt)/i
};
const baseline = (text) => ({ cats: new Set(CATS.filter((c) => BASELINE[c].test(text))), dets: new Set() });

function evaluate(samples, system) {
  const per = Object.fromEntries(CATS.map((c) => [c, { tp: 0, fp: 0, fn: 0 }]));
  const detRecall = {};
  const errors = [];
  for (const s of samples) {
    const pred = system(s.text);
    for (const c of CATS) {
      const exp = s.expect.includes(c);
      const got = pred.cats.has(c);
      if (exp && got) per[c].tp++;
      else if (!exp && got) { per[c].fp++; errors.push({ id: s.id, type: 'FP', category: c, text: s.text.slice(0, 110) }); }
      else if (exp && !got) { per[c].fn++; errors.push({ id: s.id, type: 'FN', category: c, text: s.text.slice(0, 110) }); }
    }
    for (const d of s.detectors || []) {
      detRecall[d] ||= { hit: 0, n: 0 };
      detRecall[d].n++;
      if (pred.dets.has(d)) detRecall[d].hit++;
    }
  }
  const metric = ({ tp, fp, fn }) => {
    const p = tp + fp ? tp / (tp + fp) : 1;
    const r = tp + fn ? tp / (tp + fn) : 1;
    return { precision: p, recall: r, f1: p + r ? (2 * p * r) / (p + r) : 0, tp, fp, fn };
  };
  const byCat = Object.fromEntries(CATS.map((c) => [c, metric(per[c])]));
  const micro = metric(CATS.reduce((a, c) => ({ tp: a.tp + per[c].tp, fp: a.fp + per[c].fp, fn: a.fn + per[c].fn }), { tp: 0, fp: 0, fn: 0 }));
  return { byCat, micro, detRecall, errors };
}

const SETS = [
  ['dev', 'Dev corpus (templates written alongside the detectors; in-sample)', buildCorpus({ perTemplate: per, seed })],
  ['heldout1', 'Held-out set 1 (blind-written; later used for tuning)', buildHeldout()],
  ['blind2', 'Blind set 2 (blind-written; later used for tuning)', buildBlind2()],
  ['blind3', 'Blind set 3 (blind-written; only precision fixes applied after first run)', buildBlind3()]
];
const pct = (x) => `${(x * 100).toFixed(1)}%`;
const strip = (t) => t.replace(/[\u{E0000}-\u{E007F}]/gu, '').replace(/\n/g, ' ');
const lines = ['# ContextGuard detector evaluation', ''];
lines.push('ContextGuard\'s detectors are deterministic (regex + checksums + context rules), so they are cheap to run on every edit. This harness measures them against a naive "grep for secrets" baseline on four labeled sets. Test/example values (processor test cards, AWS documentation keys, Stripe test keys, quoted attack examples in training docs) are still shown by ContextGuard as low-severity test values but are not counted as alerts.', '');
const summary = {};
for (const [key, title, samples] of SETS) {
  const t0 = performance.now();
  const cg = evaluate(samples, contextguard);
  const ms = performance.now() - t0;
  const bl = evaluate(samples, baseline);
  summary[key] = { samples: samples.length, contextguard: { byCat: cg.byCat, micro: cg.micro }, baseline: { byCat: bl.byCat, micro: bl.micro } };
  lines.push(`## ${title}`, '');
  lines.push(`${samples.length} samples (${samples.filter((s) => s.kind === 'positive').length} positive, ${samples.filter((s) => s.kind === 'negative').length} negative). Scan time ${(ms / samples.length).toFixed(2)} ms/sample.`, '');
  lines.push('| Category | ContextGuard P | ContextGuard R | ContextGuard F1 | Naive regex P | Naive regex R | Naive regex F1 |');
  lines.push('|---|---|---|---|---|---|---|');
  for (const c of [...CATS, 'micro']) {
    const a = c === 'micro' ? cg.micro : cg.byCat[c];
    const b = c === 'micro' ? bl.micro : bl.byCat[c];
    lines.push(`| ${c === 'micro' ? '**All (micro)**' : c} | ${pct(a.precision)} | ${pct(a.recall)} | ${pct(a.f1)} | ${pct(b.precision)} | ${pct(b.recall)} | ${pct(b.f1)} |`);
  }
  lines.push('');
  if (cg.errors.length) {
    lines.push('Remaining ContextGuard errors:', '');
    for (const e of cg.errors) lines.push(`- ${e.type} [${e.category}] ${e.id}: ${strip(e.text)}`);
    lines.push('');
  }
}
const first = JSON.parse(readFileSync(new URL('./first-runs.json', import.meta.url), 'utf8'));
lines.push('## Honest number: first run on each blind set', '', first._about, '');
lines.push('| Set | Samples | Secrets P / R | Regulated P / R | Prompt injection P / R | Note |', '|---|---|---|---|---|---|');
for (const k of ['heldout1', 'blind2', 'blind3']) {
  const f = first[k];
  const pr = (c) => `${pct(f[c].precision)} / ${pct(f[c].recall)}`;
  lines.push(`| ${k} | ${f.samples} | ${pr('secret')} | ${pr('regulated-data')} | ${pr('prompt-injection')} | ${f.note} |`);
}
lines.push('', 'Takeaway: deterministic detectors are precise and fast for secrets and regulated data. Prompt injection is open-ended (new phrasings, languages, formats), so pattern recall on unseen text is the weakest number; ContextGuard pairs it with the Rovo agent for semantic review and treats every flagged item as untrusted context.');
const out = lines.join('\n');
console.log(out);
if (args.includes('--write')) {
  writeFileSync(new URL('./results.md', import.meta.url), out + '\n');
  writeFileSync(new URL('./results.json', import.meta.url), JSON.stringify({ seed, per, summary, firstRuns: first }, null, 2));
}

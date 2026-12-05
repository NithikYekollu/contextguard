# ContextGuard

**Keeps your Jira and Confluence context safe for people and for AI agents.**

ContextGuard is an Atlassian Forge app with a Rovo agent. It finds three kinds of risk hiding in issues, comments and pages, explains them, and removes them in place with an audit trail:

| Risk | Examples | Why it matters now |
|---|---|---|
| **Leaked secrets** | AWS keys, GitHub/GitLab/npm/Slack/Stripe/OpenAI/Anthropic tokens, **Atlassian API tokens**, private keys, DB URLs with passwords, passwords in prose, tables and CLI commands | Rovo search and agents make every pasted secret one question away from anyone with access |
| **Regulated data** | Card numbers (Luhn + IIN checked), US SSNs, IBAN (mod-97), ABA routing + account, Medicare MBI, MRNs, DOB, bulk customer email exports | PCI DSS, HIPAA, GLBA, GDPR exposure in support and HR tickets |
| **Prompt injection** | "Ignore previous instructions" (8 languages), directives addressed to the AI, white-on-white text, **invisible Unicode-tag text** (decoded and shown), hidden HTML, base64-encoded instructions, exfiltration image links | Teamwork context is now *input to agents*. A poisoned page can steer Rovo |

ContextGuard never stores or returns a raw value: findings keep only a masked preview (`sk_l••••••••F0`, `•••• •••• •••• 9811`) and a keyed (HMAC) fingerprint, so even the fingerprint of a low-entropy value like an SSN can't be reversed from storage.

## What's in the app

- **Jira issue panel**: risk score, findings by type with masked values, compliance references (PCI DSS 4.0, HIPAA 164.514, OWASP LLM01:2025...), concrete fixes, one-click **Redact selected** (ADF-aware: formatting is kept, only the value is replaced), **Ignore** for accepted risks, and an "Unsafe for AI agents" warning.
- **Confluence byline item**: the same panel on every page (title reads `ContextGuard: 3 risks`), plus an option to **delete old page versions** that still hold the secret.
- **Service-desk auto-redaction (regulated mode)**: for healthcare, fintech and insurance service desks, card numbers, SSNs, Medicare IDs, MRNs and bank details are removed **the moment they're posted** (create, edit, comment), and the requester gets a comment explaining why. Test values and secrets are never auto-touched. Off by default, enabled per site in settings. This reduces PCI DSS / HIPAA scope instead of just reporting it.
- **Evidence export**: the audit log (detections, redactions, auto-redactions, exceptions with reasons, never values) exports to CSV for PCI DSS, HIPAA or SOC 2 reviews.
- **Real-time detection**: product triggers scan issues and pages on create/update/comment; new high-severity findings get a `contextguard-risk` label (optional alert comment without the value).
- **Admin posture dashboard** (Jira admin page and Confluence settings): grade, open findings by severity/type/detector/project, riskiest items, **workspace sweep** of existing content via Forge async events, settings (categories, detectors, JQL scope, alerting) and an audit log.
- **Rovo agent "ContextGuard Security Agent"** with four actions other agents can reuse as tools:
  - `cg-scan-item` (GET): scan an issue/page, returns masked findings and `safeForAgents`.
  - `cg-scan-text` (GET): guardrail for any text before it is posted ("is this safe to paste?").
  - `cg-posture` (GET): workspace posture, filtered to items the asking user can see.
  - `cg-redact` (UPDATE): redact in place **as the user** (their edit permissions apply), after confirmation.

## Security design

- Reads and redactions from the UI and Rovo run **as the user** (`asUser()`), so nobody can scan or edit what they can't already open. Item context comes from the platform (`context.extension`), not from client input. Admin operations check the module type.
- The Rovo posture action re-checks access to each item before revealing its title.
- Stored data: masked previews, fingerprints, statuses and an audit log in Forge KVS. No egress, no external services, no paid LLM: everything runs on Forge.
- Redaction is honest about its limits: the UI and agent always remind users to **rotate** credentials because old values can survive in issue history, notifications and exports.

## Detector quality (evals)

`npm run eval` scores the detectors against a naive "grep for secrets" baseline on four labeled sets. Three of them were written by separate agents that never saw the detector code. On **blind set 3**, scored once after all tuning: secrets P 100% / R 92%, regulated data P 95.5% / R 87.5%, prompt injection P 90% / R 72%. The naive baseline gets 74% precision / 50% recall micro-averaged on the same set. Full tables, per-set error lists and the first-run history are in [`eval/results.md`](eval/results.md). Prompt injection is the hardest category for patterns. That's why the Rovo agent adds semantic review, and why flagged items are treated as untrusted context.

## Install (judges)

1. Open the installation link from the Devpost submission and pick your site. Install on **Jira** and on **Confluence** (the link covers both). You need to be a site admin.
2. Open any Jira issue. The **ContextGuard** panel is in the issue view (use the app icon or "Apps" button if it's collapsed).
3. Open any Confluence page. Click **ContextGuard** in the page byline.
4. Rovo: open Rovo Chat > Agents > **ContextGuard Security Agent**, or mention it in Rovo chat while viewing an issue/page.
5. Admin dashboard: Jira Settings > Apps > **ContextGuard**, or Confluence Settings > **ContextGuard**. Click **Scan existing content** to sweep history.

Want sample data? Run `scripts/seed-demo.mjs` (below) or paste any test snippet from `test/engine.test.js` into an issue. All demo values are generated fakes.

## Develop

```bash
npm install && (cd static/ui && npm install)
npm test                 # unit + flow tests (node:test)
npm run eval             # detector precision/recall vs baseline on 4 sets
npm run build:ui         # bundle Custom UI to static/ui/build
npm run preview          # local UI preview with real-engine fixtures at http://127.0.0.1:8765/?view=issue|page|admin

npm install -g @forge/cli
forge login              # Atlassian email + API token
forge register           # creates your app id in manifest.yml
forge site provision     # free Codegeist dev site (Jira, Confluence, Rovo)
npm run build:ui && forge deploy
forge install --demo-site -p Jira && forge install --demo-site -p Confluence
```

Seed demo content (fake values only):

```bash
ATLASSIAN_SITE=<site>.atlassian.net ATLASSIAN_EMAIL=<email> ATLASSIAN_API_TOKEN=<token> \
JIRA_PROJECT=<KEY> CONFLUENCE_SPACE=<KEY> node scripts/seed-demo.mjs
```

Note: the repository contains **no secret literals**. Test, eval and demo values are generated at runtime by `scripts/fakes.js`, so the repo itself passes GitHub push protection.

## Layout

```
manifest.yml               Forge modules: rovo:agent, 4 actions, issue panel, byline, admin pages, triggers, queue consumer
src/engine/                detectors.js (catalogue), validators.js (Luhn, mod-97, ABA, ...), scan.js, adf.js (ADF flatten + in-place redaction)
src/items.js               issue/page scanning, records, redaction, posture (API injected, fully unit-tested)
src/index.js               resolvers, Rovo actions, triggers, sweep consumer
src/atlassian/             Jira + Confluence REST wrappers (asUser/asApp)
static/ui/                 Custom UI (React, esbuild), mock bridge for local preview
eval/                      corpora, blind sets, harness, results
test/                      node:test suites
docs/screenshots/          UI screenshots (local preview: real UI bundle + real engine output on fake demo data; audit-log rows are sample entries)
```

## License

MIT, see [LICENSE](LICENSE).

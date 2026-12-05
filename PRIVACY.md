# ContextGuard privacy policy

Last updated: December 5, 2026

ContextGuard is an Atlassian Forge app that runs entirely on Atlassian's infrastructure ("Runs on Atlassian"). It does not send data to any server outside Atlassian.

## What it stores
All data is kept in the app's Forge storage on the customer's own Atlassian site:
- **Scan results**: for each scanned Jira issue or Confluence page, the finding type, severity, location and a masked preview (for example `•••• 9811`). Raw secret or regulated values are never stored; findings are identified by a keyed hash.
- **Audit log**: who redacted, ignored or changed settings, and when, recorded by Atlassian account ID.
- **Settings** chosen by site admins.

## What it does not do
- No data leaves Atlassian's platform; the app declares no external egress.
- No analytics, tracking, advertising, or sale of data.
- No storage of raw secret values, card numbers, or health identifiers.

## Retention and deletion
Data stays in the site's Forge storage until the app is uninstalled, at which point Atlassian deletes the app's storage. Admins can ask for earlier deletion by contacting support.

## Contact
Nithik Yekollu, nithik@blob.email

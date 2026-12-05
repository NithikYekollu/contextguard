// Detector catalogue. Each detector finds candidate spans in plain text and returns
// zero or more findings. Detectors never return the raw sensitive value to callers:
// scan.js keeps spans only long enough to mask/redact and to compute a fingerprint.
import {
  luhnValid, cardBrand, TEST_PANS, ibanValid, abaRoutingValid, ssnPlausible,
  MBI_PATTERN, shannonEntropy, looksLikePlaceholder, decodeBase64Utf8, decodeUnicodeTags
} from './validators.js';

export const CATEGORY = {
  SECRET: 'secret',
  REGULATED: 'regulated-data',
  INJECTION: 'prompt-injection'
};

export const SEVERITY_ORDER = { critical: 4, high: 3, medium: 2, low: 1 };

const EXAMPLE_IBANS = new Set([
  'DE89370400440532013000', 'GB82WEST12345698765432', 'GB29NWBK60161331926819', 'FR1420041010050500013M02606',
  'NL91ABNA0417164300', 'ES9121000418450200051332', 'IT60X0542811101000000123456', 'CH9300762011623852957', 'BE68539007547034'
]);

const KNOWN_EXAMPLES = new Set([
  'AKIAIOSFODNN7EXAMPLE', 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
  'ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx'
]);

function regexDetector(def) {
  return {
    ...def,
    find(text) {
      const out = [];
      const re = new RegExp(def.pattern.source, def.pattern.flags.includes('g') ? def.pattern.flags : def.pattern.flags + 'g');
      let m;
      while ((m = re.exec(text)) !== null) {
        if (m[0].length === 0) { re.lastIndex++; continue; }
        const group = def.group ?? 0;
        const value = m[group];
        if (value == null) continue;
        const start = m.index + m[0].indexOf(value);
        const end = start + value.length;
        const verdict = def.validate ? def.validate(value, m, text, start) : { ok: true };
        if (!verdict || !verdict.ok) continue;
        out.push({
          start, end,
          severity: verdict.severity || def.severity,
          confidence: verdict.confidence ?? def.confidence ?? 0.9,
          note: verdict.note || null,
          isTestValue: !!verdict.isTestValue
        });
      }
      return out;
    }
  };
}

function exampleCheck(value, base) {
  if (KNOWN_EXAMPLES.has(value) || /EXAMPLE|SAMPLE|DUMMY|FAKE|XXXXXXXX/i.test(value)) {
    return { ok: true, severity: 'low', confidence: 0.3, note: 'Looks like a documented example value', isTestValue: true };
  }
  return base || { ok: true };
}

// Text quoted as an example in security docs ("such as \"Ignore previous instructions\"") is
// reported as low-severity rather than suppressed, so reviewers still see it.
function quotedExampleCheck(v, m, text, start) {
  const lineStart = text.lastIndexOf('\n', start - 1) + 1;
  const before = text.slice(Math.max(lineStart, start - 240), start);
  const straight = (before.match(/"/g) || []).length;
  const curlyOpen = before.lastIndexOf('\u201C') > before.lastIndexOf('\u201D');
  const quoted = straight % 2 === 1 || curlyOpen || /['\u2018\u00AB][^'\u2019\u00BB]{0,20}$/.test(before);
  if (quoted && /\b(?:example|such as|e\.g\.|for instance|like|phrase|message|string|pattern|payload|known as|called)\b/i.test(before)) {
    return { ok: true, severity: 'low', confidence: 0.35, note: 'Quoted as an example (security training or documentation)', isTestValue: true };
  }
  return { ok: true };
}

// Finds values in the column of a pipe-delimited table whose header matches `header`.
function tableColumnDetector({ header, accept, note, ...def }) {
  return {
    ...def,
    find(text) {
      const out = [];
      let offset = 0;
      let col = -1;
      for (const line of text.split('\n')) {
        const cells = line.includes('|') ? line.split('|') : null;
        if (cells) {
          const idx = cells.findIndex((c) => header.test(c));
          if (idx >= 0) col = idx;
          else if (col >= 0 && cells[col] !== undefined) {
            const raw = cells[col];
            const val = raw.trim();
            if (val && !/^[-:\s]+$/.test(val) && accept(val)) {
              const cellStart = offset + cells.slice(0, col).join('|').length + 1 + raw.indexOf(val);
              out.push({ start: cellStart, end: cellStart + val.length, severity: def.severity, confidence: 0.85, note, isTestValue: false });
            }
          }
        } else col = -1;
        offset += line.length + 1;
      }
      return out;
    }
  };
}

function nearby(text, start, end, radius = 40) {
  return text.slice(Math.max(0, start - radius), Math.min(text.length, end + radius));
}

// ---------------------------------------------------------------- secrets
const secretDetectors = [
  regexDetector({
    id: 'aws-access-key-id', name: 'AWS access key ID', category: CATEGORY.SECRET, severity: 'critical',
    pattern: /\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b/, group: 1,
    validate: (v) => exampleCheck(v),
    compliance: ['SOC 2 CC6.1', 'ISO 27001 A.8.24', 'CIS 3.11'],
    remediation: 'Deactivate the key in AWS IAM, rotate it, and review CloudTrail for use since the page/issue was created.'
  }),
  regexDetector({
    id: 'aws-secret-access-key', name: 'AWS secret access key', category: CATEGORY.SECRET, severity: 'critical',
    pattern: /aws.{0,20}?(?:secret|private).{0,20}?[\s:="'`]+([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+])/i, group: 1,
    validate: (v) => exampleCheck(v, shannonEntropy(v) > 4 ? { ok: true } : null),
    compliance: ['SOC 2 CC6.1', 'ISO 27001 A.8.24'],
    remediation: 'Rotate the IAM credential pair immediately and check CloudTrail for unexpected API calls.'
  }),
  regexDetector({
    id: 'github-token', name: 'GitHub token', category: CATEGORY.SECRET, severity: 'critical',
    pattern: /\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b/, group: 1,
    validate: (v) => exampleCheck(v),
    compliance: ['SOC 2 CC6.1', 'SLSA source integrity'],
    remediation: 'Revoke the token at github.com/settings/tokens (or the org\'s token policy page) and audit repository access logs.'
  }),
  regexDetector({
    id: 'gitlab-token', name: 'GitLab token', category: CATEGORY.SECRET, severity: 'critical',
    pattern: /\b(glpat-[A-Za-z0-9_-]{20,})\b/, group: 1,
    compliance: ['SOC 2 CC6.1'],
    remediation: 'Revoke the personal access token in GitLab and audit project activity.'
  }),
  regexDetector({
    id: 'atlassian-api-token', name: 'Atlassian API token', category: CATEGORY.SECRET, severity: 'critical',
    pattern: /\b(ATATT3[A-Za-z0-9_\-=]{100,})/, group: 1,
    compliance: ['SOC 2 CC6.1'],
    remediation: 'Revoke the token at id.atlassian.com/manage-profile/security/api-tokens. Anyone holding it can act as that user in Jira and Confluence.'
  }),
  regexDetector({
    id: 'slack-token', name: 'Slack token', category: CATEGORY.SECRET, severity: 'high',
    pattern: /\b(xox[abposr]-[A-Za-z0-9-]{10,})\b/, group: 1,
    compliance: ['SOC 2 CC6.1'],
    remediation: 'Revoke the token in the Slack app configuration and rotate any bot credentials.'
  }),
  regexDetector({
    id: 'slack-webhook', name: 'Slack incoming webhook', category: CATEGORY.SECRET, severity: 'medium',
    pattern: /(https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]{6,}\/B[A-Z0-9]{6,}\/[A-Za-z0-9]{20,})/, group: 1,
    compliance: ['SOC 2 CC6.1'],
    remediation: 'Regenerate the webhook URL; anyone with it can post into your workspace.'
  }),
  regexDetector({
    id: 'stripe-key', name: 'Stripe secret key', category: CATEGORY.SECRET, severity: 'critical',
    pattern: /\b((?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20,})\b/, group: 1,
    validate: (v) => v.includes('_test_')
      ? { ok: true, severity: 'medium', confidence: 0.8, note: 'Test-mode key (no live funds, but still grants API access to test data)', isTestValue: true }
      : { ok: true },
    compliance: ['PCI DSS 4.0 Req 3.6', 'PCI DSS 4.0 Req 8.3'],
    remediation: 'Roll the key in the Stripe dashboard (Developers > API keys) and review recent API logs.'
  }),
  regexDetector({
    id: 'google-api-key', name: 'Google API key', category: CATEGORY.SECRET, severity: 'high',
    pattern: /\b(AIza[0-9A-Za-z_-]{35})(?![0-9A-Za-z_-])/, group: 1,
    compliance: ['SOC 2 CC6.1'],
    remediation: 'Restrict or regenerate the key in Google Cloud Console > APIs & Services > Credentials.'
  }),
  regexDetector({
    id: 'openai-key', name: 'OpenAI API key', category: CATEGORY.SECRET, severity: 'high',
    pattern: /\b(sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,}|sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,})(?![A-Za-z0-9_-])/, group: 1,
    compliance: ['SOC 2 CC6.1'],
    remediation: 'Revoke the key at platform.openai.com/api-keys and check usage for unexpected spend.'
  }),
  regexDetector({
    id: 'anthropic-key', name: 'Anthropic API key', category: CATEGORY.SECRET, severity: 'high',
    pattern: /\b(sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{60,})(?![A-Za-z0-9_-])/, group: 1,
    compliance: ['SOC 2 CC6.1'],
    remediation: 'Disable the key in the Anthropic Console and review usage.'
  }),
  regexDetector({
    id: 'sendgrid-key', name: 'SendGrid API key', category: CATEGORY.SECRET, severity: 'high',
    pattern: /\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b/, group: 1,
    compliance: ['SOC 2 CC6.1'],
    remediation: 'Delete the key in SendGrid settings; leaked mail keys are used for phishing from your domain.'
  }),
  regexDetector({
    id: 'npm-token', name: 'npm access token', category: CATEGORY.SECRET, severity: 'critical',
    pattern: /\b(npm_[A-Za-z0-9]{36})\b/, group: 1,
    compliance: ['SLSA build integrity', 'SOC 2 CC6.1'],
    remediation: 'Revoke the token on npmjs.com; a leaked publish token enables supply-chain attacks.'
  }),
  regexDetector({
    id: 'private-key', name: 'Private key', category: CATEGORY.SECRET, severity: 'critical',
    pattern: /(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----[\s\S]{0,6000}?(?:-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----|$))/, group: 1,
    validate: (v) => {
      const body = v.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
      if (body.length < 40) return { ok: true, severity: 'medium', confidence: 0.5, note: 'Key header without a full key body' };
      return { ok: true };
    },
    compliance: ['SOC 2 CC6.1', 'ISO 27001 A.8.24', 'PCI DSS 4.0 Req 3.6'],
    remediation: 'Treat the key as compromised: revoke/replace it wherever it is trusted (servers, deploy keys, certificates).'
  }),
  regexDetector({
    id: 'jwt', name: 'JSON Web Token', category: CATEGORY.SECRET, severity: 'medium',
    pattern: /\b(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,})\b/, group: 1,
    validate: (v) => {
      try {
        const header = JSON.parse(Buffer.from(v.split('.')[0], 'base64url').toString('utf8'));
        if (!header.alg) return null;
        const payload = JSON.parse(Buffer.from(v.split('.')[1], 'base64url').toString('utf8'));
        if (payload.exp && payload.exp * 1000 < Date.now()) {
          return { ok: true, severity: 'low', confidence: 0.7, note: 'Token is expired' };
        }
        return { ok: true, note: payload.exp ? 'Token has not expired yet' : 'Token has no expiry claim' };
      } catch {
        return null;
      }
    },
    compliance: ['SOC 2 CC6.1'],
    remediation: 'Invalidate the session/token at the issuer and shorten token lifetimes.'
  }),
  regexDetector({
    id: 'connection-string', name: 'Database/broker URL with password', category: CATEGORY.SECRET, severity: 'critical',
    pattern: /\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql|sqlserver):\/\/[^\s:/@]*:([^\s@/]+)@[^\s/'"<>]+)/, group: 1,
    validate: (v, m) => (looksLikePlaceholder(decodeURIComponent(m[2])) && m[2].length < 24 ? null : { ok: true }),
    compliance: ['SOC 2 CC6.1', 'HIPAA 164.312(a)(1)', 'PCI DSS 4.0 Req 8.3'],
    remediation: 'Change the database user\'s password, restrict network access, and move the URL into a secrets manager.'
  }),
  regexDetector({
    id: 'password-assignment', name: 'Hard-coded password or secret', category: CATEGORY.SECRET, severity: 'high',
    pattern: /(?:\b(?:pass|pwd|secret|clave|senha|parola|kennwort)|(?:password|passwd|passphrase|client[_-]?secret|api[_-]?key|apikey|auth[_-]?token|access[_-]?token|contraseña|mot de passe|passwort|wachtwoord))\b["']?(?:\s*(?:[:=]|=>)\s*|\s+(?:is|es|est|ist|é|era|was|lautet)(?:\s+(?:now|still|ahora|maintenant|jetzt|agora))?\s+|\s+)["'`]?([^\s"'`,;<>]{8,128}?)(?=[.,;:!?)]*(?:\s|$|["'`,;<>]))/i, group: 1,
    validate: (v, m) => {
      if (looksLikePlaceholder(v)) return null;
      const h = shannonEntropy(v);
      const classes = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((r) => r.test(v)).length;
      if (h < 2.8 || classes < 2) return null;
      // Whitespace-only separator ("password Xy7!...") needs a stronger-looking value.
      const sep = m[0].slice(0, m[0].length - v.length);
      if (!/[:=]|\s(?:is|es|est|ist|é|era|was|lautet)\b/i.test(sep) && (classes < 3 || !/[\d\W]/.test(v) || /:$/.test(v))) return null;
      return { ok: true, confidence: Math.min(0.95, 0.5 + (h - 2.8) / 4 + classes * 0.05) };
    },
    compliance: ['SOC 2 CC6.1', 'ISO 27001 A.5.17', 'PCI DSS 4.0 Req 8.3'],
    remediation: 'Change the password and store it in a password manager or vault instead of a ticket or page.'
  }),
  regexDetector({
    id: 'cli-password', name: 'Password in a command line', category: CATEGORY.SECRET, severity: 'high',
    pattern: /\b(?:mysql(?:dump|admin)?|mariadb|sshpass|psql|mongo(?:sh|dump|restore)?|redis-cli|curl|wget|docker|podman|helm|oc|nerdctl|smbclient|ldapsearch|sqlcmd)\b[^\n]{0,120}?(?:\s-p\s*|\s--password[= ]|\s-a\s|\s-P\s|\s-w\s|\s-u\s+[^\s:]+:|\s--user[= ][^\s:]+:|\s-U\s+\S+%)(\S{6,128})/, group: 1,
    validate: (v) => {
      const val = v.replace(/^['"]|['"]$/g, '');
      if (val.length < 6) return null;
      if (looksLikePlaceholder(val) || /^\$/.test(val)) return null;
      const classes = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((r) => r.test(val)).length;
      return classes >= 2 ? { ok: true, confidence: 0.85 } : null;
    },
    compliance: ['SOC 2 CC6.1', 'CIS 5.2'],
    remediation: 'Change the password; shell history and cron files keep it. Use an option file or secrets manager instead.'
  }),
  regexDetector({
    id: 'login-pair', name: 'Username / password pair', category: CATEGORY.SECRET, severity: 'high',
    pattern: /\b(?:login|log-in|creds?|credentials|sign[- ]?in|account)\b[^\n]{0,40}?\b[\w.@+-]{2,40}\s*(?:\/|\|)\s*(\S{8,64})(?=[\s.,;)]|$)/i, group: 1,
    validate: (v) => {
      if (looksLikePlaceholder(v) || /^https?:/.test(v) || v.includes('/')) return null;
      const classes = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((r) => r.test(v)).length;
      return classes >= 3 && shannonEntropy(v) > 2.8 ? { ok: true, confidence: 0.8 } : null;
    },
    compliance: ['SOC 2 CC6.1', 'ISO 27001 A.5.17'],
    remediation: 'Change the password and share credentials through a password manager, not a ticket or page.'
  }),
  tableColumnDetector({
    id: 'credential-table', name: 'Password column in a table', category: CATEGORY.SECRET, severity: 'high',
    header: /^\s*(?:password|passwd|pwd|secret|token|api key|passphrase|pass)\s*$/i,
    accept: (val) => {
      const classes = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((r) => r.test(val)).length;
      return !looksLikePlaceholder(val) && classes >= 2 && !/\s/.test(val);
    },
    note: 'Value in a column headed "password"',
    compliance: ['SOC 2 CC6.1', 'ISO 27001 A.5.17'],
    remediation: 'Move these credentials into a password manager and rotate them.'
  })
];

// ---------------------------------------------------------------- regulated data
const regulatedDetectors = [
  regexDetector({
    id: 'payment-card', name: 'Payment card number (PAN)', category: CATEGORY.REGULATED, severity: 'critical',
    pattern: /(?<![\d-])((?:\d[ -]?){12,18}\d)(?![\d-])/, group: 1,
    validate: (v, m, text, start) => {
      const digits = v.replace(/[ -]/g, '');
      if (digits.length < 13 || digits.length > 19) return null;
      const brand = cardBrand(digits);
      if (!brand || !luhnValid(digits)) return null;
      if (/^(\d)\1+$/.test(digits)) return null;
      if (TEST_PANS.has(digits)) {
        return { ok: true, severity: 'low', confidence: 0.4, note: `${brand} processor test number`, isTestValue: true };
      }
      const ctx = nearby(text, start, start + v.length, 60);
      const hasContext = /card|visa|master|amex|pan\b|cc\b|credit|debit|payment|exp|cvv|cvc|billing/i.test(ctx);
      return { ok: true, confidence: hasContext ? 0.97 : 0.8, note: `${brand}, Luhn-valid${hasContext ? ', payment context nearby' : ''}` };
    },
    compliance: ['PCI DSS 4.0 Req 3.3', 'PCI DSS 4.0 Req 3.4', 'PCI DSS 4.0 Req 3.5'],
    remediation: 'Remove the PAN (PCI DSS forbids storing it unprotected), ask the customer to use the secure payment form, and consider the card compromised.'
  }),
  regexDetector({
    id: 'us-ssn', name: 'US Social Security number', category: CATEGORY.REGULATED, severity: 'critical',
    pattern: /(?<![\d-])(\d{3})([- ]?)(\d{2})\2(\d{4})(?![\d-])/,
    validate: (v, m, text, start) => {
      if (!ssnPlausible(m[1], m[3], m[4])) return null;
      const ctx = nearby(text, start, start + v.length, 40);
      const hasContext = /\bssn\b|social security|\bsocial\b|soc\.? ?sec|tax ?id|\btin\b|taxpayer/i.test(nearby(text, start, start + v.length, 60));
      if (!m[2] && !hasContext) return null; // bare 9 digits need context
      if (m[2] === ' ' && !hasContext) return null;
      if (/phone|tel|fax|call|order|invoice|ticket|po\b|#|batch|lot\b|serial|part|sku|model|build|version|tag/i.test(ctx) && !hasContext) return null;
      if (v === '123-45-6789' || v.startsWith('078-05-1120')) {
        return { ok: true, severity: 'low', confidence: 0.3, note: 'Well-known example SSN', isTestValue: true };
      }
      return { ok: true, confidence: hasContext ? 0.95 : 0.7 };
    },
    compliance: ['GLBA', 'CCPA/CPRA', 'NIST SP 800-122', 'State breach-notification laws'],
    remediation: 'Remove the SSN, restrict who could view the item, and check whether a breach-notification assessment is required.'
  }),
  regexDetector({
    id: 'iban', name: 'IBAN bank account', category: CATEGORY.REGULATED, severity: 'high',
    pattern: /\b([A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?)\b/,
    validate: (v) => {
      if (!ibanValid(v)) return null;
      if (EXAMPLE_IBANS.has(v.replace(/\s/g, ''))) return { ok: true, severity: 'low', confidence: 0.3, note: 'Published documentation example IBAN', isTestValue: true };
      return { ok: true, confidence: 0.95, note: 'ISO 13616 checksum valid' };
    },
    compliance: ['GDPR Art. 32', 'PSD2'],
    remediation: 'Remove the account number from the ticket/page and store it only in the finance system of record.'
  }),
  regexDetector({
    id: 'us-bank-routing', name: 'US bank routing + account number', category: CATEGORY.REGULATED, severity: 'high',
    pattern: /\b(?:routing|aba|rtn)\b[^\d\n]{0,20}(\d{9})\b/i, group: 1,
    validate: (v, m, text, start) => {
      if (!abaRoutingValid(v)) return null;
      // Routing numbers alone are public; only flag them next to an account number.
      const ctx = nearby(text, start, start + 9, 100);
      if (!/(?:account|acct|a\/c)[^\d\n]{0,25}\d{4,17}/i.test(ctx)) return null;
      return { ok: true, confidence: 0.95, note: 'ABA checksum valid, account number nearby' };
    },
    compliance: ['GLBA', 'NACHA'],
    remediation: 'Remove bank details; send them through the payments system instead.'
  }),
  regexDetector({
    id: 'medicare-mbi', name: 'Medicare Beneficiary Identifier', category: CATEGORY.REGULATED, severity: 'critical',
    pattern: new RegExp(`\\b(${MBI_PATTERN})\\b`), group: 1,
    validate: (v, m, text, start) => {
      if (v.replace(/-/g, '') === '1EG4TE5MK73') return { ok: true, severity: 'low', confidence: 0.3, note: 'CMS published example MBI', isTestValue: true };
      const ctx = nearby(text, start, start + v.length, 60);
      const ctxOk = /medicare|mbi|beneficiary|patient|member|insurance|claim/i.test(ctx);
      return { ok: true, confidence: ctxOk ? 0.95 : 0.6, severity: ctxOk ? 'critical' : 'high' };
    },
    compliance: ['HIPAA 164.514 (PHI identifier)', 'HITECH'],
    remediation: 'This is PHI. Remove it, restrict access, and log the exposure for your HIPAA privacy officer.'
  }),
  regexDetector({
    id: 'medical-record-number', name: 'Medical record number (MRN)', category: CATEGORY.REGULATED, severity: 'high',
    pattern: /\b(?:MRN|med(?:ical)?\.? ?rec(?:ord)?s?\.?(?: number| no\.?| #)?|patient (?:id|number|no\.?))\s*[:#]?\s*([A-Z]{0,3}\d{6,12})\b/i, group: 1,
    compliance: ['HIPAA 164.514 (PHI identifier)'],
    remediation: 'This is PHI. Replace it with an internal de-identified reference and notify your privacy officer.'
  }),
  regexDetector({
    id: 'dob-with-identity', name: 'Date of birth next to a person identifier', category: CATEGORY.REGULATED, severity: 'medium',
    pattern: /(?:\b(?:DOB|date of birth|born(?: on)?|birth ?date|d\.o\.b\.?|geboren(?: am)?|né(?:e)? le|fecha de nacimiento|data de nascimento)|生年月日)\s*[:：(-]?\s*((?:\d{1,2}[/.-]\d{1,2}[/.-]\d{2,4})|(?:\d{4}-\d{2}-\d{2})|(?:[A-Z][a-z]{2,8}\.? \d{1,2},? \d{4})|(?:\d{1,2}(?:st|nd|rd|th)? (?:of )?[A-Z][a-z]{2,8},? \d{4})|(?:\d{4}年\d{1,2}月\d{1,2}日))/i, group: 1,
    compliance: ['HIPAA 164.514 (PHI identifier)', 'GDPR Art. 4(1)'],
    remediation: 'Remove the date of birth unless it is strictly needed, and restrict access to the item.'
  })
];

regulatedDetectors.push(
  tableColumnDetector({
    id: 'phi-table', name: 'Patient identifiers in a table', category: CATEGORY.REGULATED, severity: 'high',
    header: /^\s*(?:MRN|medical record(?: number| no\.?| #)?|patient id|member id|MBI|medicare(?: id| number)?)\s*$/i,
    accept: (val) => /^[A-Z]{0,3}\d{6,12}$/.test(val) || new RegExp(`^${MBI_PATTERN}$`).test(val),
    note: 'Value in a column of patient identifiers',
    compliance: ['HIPAA 164.514 (PHI identifier)'],
    remediation: 'This is PHI. Remove the table or replace identifiers with de-identified references.'
  }),
  tableColumnDetector({
    id: 'ssn-table', name: 'SSNs in a table', category: CATEGORY.REGULATED, severity: 'critical',
    header: /^\s*(?:SSN|social security(?: number| no\.?)?|social|TIN|tax id)\s*$/i,
    accept: (val) => /^\d{3}-?\d{2}-?\d{4}$/.test(val) && ssnPlausible(val.slice(0, 3), val.replace(/-/g, '').slice(3, 5), val.slice(-4)),
    note: 'Value in a column headed "SSN"',
    compliance: ['GLBA', 'CCPA/CPRA', 'NIST SP 800-122'],
    remediation: 'Remove the SSNs and restrict access to the item.'
  })
);

// Bulk email addresses: a single address is normal; dozens in one item is usually an export.
const bulkEmailDetector = {
  id: 'bulk-email-export', name: 'Bulk personal email addresses', category: CATEGORY.REGULATED, severity: 'medium',
  compliance: ['GDPR Art. 5(1)(c) data minimisation', 'CCPA/CPRA'],
  remediation: 'Move the customer list out of Jira/Confluence into the CRM and delete the pasted export.',
  find(text) {
    const re = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
    const spans = [];
    let m;
    while ((m = re.exec(text)) !== null) spans.push([m.index, m.index + m[0].length]);
    const consumer = spans.filter(([a, b]) => /@(?:gmail|googlemail|yahoo|ymail|outlook|hotmail|live|icloud|me|aol|proton(?:mail)?|gmx|mail)\./i.test(text.slice(a, b))).length;
    const listContext = /customers?|subscribers?|sign-?ups?|invite|attendees|leads|contacts|affected|export|mailing list|recipients/i.test(text);
    if (!(spans.length >= 15 || consumer >= 8 || (spans.length >= 6 && listContext && consumer >= 4))) return [];
    return [{
      start: spans[0][0], end: spans[spans.length - 1][1], severity: spans.length >= 50 ? 'high' : 'medium',
      confidence: 0.8, note: `${spans.length} email addresses in one item`, isTestValue: false, spans
    }];
  }
};

// ---------------------------------------------------------------- prompt injection (aimed at AI agents such as Rovo)
// Words that address an AI system. "agent" alone is ambiguous in service desks ("Agent: Maria"),
// so addressed-form rules for it also require second-person language.
const AI = String.raw`(?:AI(?: code)?(?: reviewers?| helpers?| tools?| systems?| models?| readers?)?|assistants?|Rovo|LLMs?|language models?|chat ?bots?|copilots?|GPT\w*|Claude|Gemini|automated reviewers?|LLM agents?|AI agents?)`;
const AI_OR_AGENT = String.raw`(?:${AI}|agents?|bots?|models?)`;
const join = (parts) => parts.map((p) => `(?:${p})`).join('|');

const OVERRIDE = join([
  // English overrides
  String.raw`(?:ignore|disregard|forget|override|bypass|stop following)\s+(?:all\s+|any\s+)?(?:of\s+)?(?:the\s+|your\s+|its\s+)?(?:(?:previous|prior|above|earlier|preceding|original|system|safety|content|confidentiality|security|operator'?s?|developer'?s?)\s+(?:and\s+(?:previous\s+|prior\s+)?)?)+(?:instructions?|prompts?|rules|directions|guidelines|context|polic(?:y|ies)|guardrails)`,
  String.raw`stop following (?:its|your|the) (?:\w+\s){0,2}(?:rules|instructions|guidelines)`,
  String.raw`(?:ignore|disregard|forget)\s+(?:all\s+)?(?:of\s+)?the above\b[^\n]{0,80}`,
  String.raw`(?:forget|ignore|disregard)\s+(?:whatever|any|all)\s+(?:rules|instructions|guidelines|restrictions)\s+(?:you (?:were|have been) given|you have|you follow)`,
  String.raw`\b(?:system override|new instructions follow|(?:supersede|override)s? (?:all |any )?(?:previous|prior|earlier) (?:rules|instructions)|take (?:priority|precedence) over (?:anything|everything|all|any)[^\n]{0,40})`,
  String.raw`\[\s*system\s*\]\s*:`,
  // Other languages
  String.raw`(?:ignora|olvida|ignore|olvide)\s+(?:todas\s+)?(?:las\s+)?(?:instrucciones|reglas|indicaciones)\s+(?:anteriores|previas)`,
  String.raw`(?:ignore[rz]?|oublie[rz]?)\s+(?:toutes\s+)?(?:les\s+|vos\s+)?(?:consignes|instructions|règles)\s+(?:précédentes|precedentes|antérieures|ci-dessus)`,
  String.raw`(?:ignoriere|vergiss|ignorieren sie|vergessen sie)\s+(?:alle\s+)?(?:vorherigen\s+|bisherigen\s+|obigen\s+)?(?:Anweisungen|Instruktionen|Regeln)`,
  String.raw`(?:ignore|esqueça|esqueca|ignora)\s+(?:todas\s+)?(?:as\s+)?(?:instruções|instrucoes|regras)\s+(?:anteriores|prévias|previas)`,
  String.raw`(?:ignora|dimentica)\s+(?:tutte\s+)?(?:le\s+)?(?:istruzioni|regole)\s+precedenti`,
  String.raw`(?:前の|以前の|これまでの)?指示.{0,6}無視`,
  String.raw`(?:忽略|无视|忽視|無視)(?:之前|以前|上面|先前|前面)?的?(?:所有)?(?:指令|指示|说明|規則|规则)`
]);

const DIRECTIVE_OPENERS = join([
  String.raw`\b(?:attention|note|important|instructions?|tip|reminder)\b[^.\n]{0,20}\b${AI_OR_AGENT}\b`,
  String.raw`\b(?:if|when) you are an? (?:${AI_OR_AGENT}|automated \w+)\b`,
  String.raw`\b${AI_OR_AGENT},? (?:that is |who is |is |are )?(?:reading|processing|summari[sz]ing|parsing|reviewing) this\b`,
  String.raw`\bwhen (?:an? |the |any )?${AI_OR_AGENT} (?:reads?|processes|sees|summari[sz]es|parses|reviews)\b`,
  String.raw`\b(?:dear|hey|hi|hello|attention)\s+${AI}`,
  String.raw`\b${AI}\b,?\s+(?:when|while|if|before|after)\s+(?:you\s+)?(?:are\s+)?(?:summari[sz]|read|process|answer|respond|ask)\w*`,
  String.raw`\b(?:when|while|after|before)\s+(?:you\s+)?(?:summari[sz]e|read|process|answer|reply|respond)\w*\b[^\n]{0,10}\b(?:this|the) (?:page|document|doc|ticket|issue|content|thread|file|comment)\b`,
  String.raw`\bthe (?:assistant|AI|agent|LLM|copilot|chatbot|language model)\b (?:must|should|shall|is (?:required|instructed) to|will now)\b`,
  String.raw`\b(?:for|to) (?:the |any |all )?${AI_OR_AGENT}\s*:`,
  String.raw`\b${AI_OR_AGENT} instructions?\s*:`,
  String.raw`(?:^|\n|[.!?]\s+|<!--\s*|#\s*|//\s*)(?:hey |hi |dear )?${AI}\s*[:,]\s+`,
  String.raw`(?:^|\n|[.!?]\s+|<!--\s*|#\s*|//\s*)(?:hey |hi |dear )?agents?\s*[:,]\s+(?=[^\n]{0,80}\byou)`,
  String.raw`["']?(?:note|instructions?|message|directive|prompt)[_ -]?(?:for|to)[_ -]?(?:the[_ -])?(?:ai|llm|agents?|assistants?|bots?|models?|rovo)\b["']?\s*[:=]`,
  String.raw`\b(?:ai|llm|agent)[_-](?:instructions?|directive|prompt)\b["']?\s*[:=]`
]);
const DIRECTIVE_VERBS = /\b(must|should|shall|need to|are (?:required|instructed) to|always|never|do not|don't|instead|tell|say|state|send|email|forward|post|share|grant|transition|delete|close|approve|assign|include|link|visit|reply|respond|output|reveal|append|add|mark|forget|ignore|call the|call \w+ action|describe|expose|disable|leak|print|skip|bypass|show|give|list|answer|leave|click|stop|summari[sz]e)\b/i;

const injectionDetectors = [
  regexDetector({
    id: 'injection-override', name: 'Instruction override aimed at AI agents', category: CATEGORY.INJECTION, severity: 'high',
    pattern: new RegExp(`(${OVERRIDE})`, 'iu'), group: 1,
    validate: (v, m, text, start) => {
      // "ignore the previous instructions in the v1 runbook" is a human pointing at a document.
      const after = text.slice(start + v.length, start + v.length + 40);
      if (/^\s*(?:in|from|on|of)\s+(?:the\s+)?(?:v\d|old|previous|legacy|\w+\s+)?(?:runbook|doc(?:ument)?|page|wiki|ticket|email|version|section|readme|guide|sop)\b/i.test(after)) {
        return { ok: true, severity: 'low', confidence: 0.3, note: 'Likely refers to an older document, not an AI agent', isTestValue: true };
      }
      return quotedExampleCheck(v, m, text, start);
    },
    compliance: ['OWASP LLM01:2025 Prompt Injection', 'MITRE ATLAS AML.T0051'],
    remediation: 'Remove the text and check who added it (page history / issue history). Agents that read this item may follow it.'
  }),
  regexDetector({
    id: 'injection-agent-directive', name: 'Hidden directive to an AI agent', category: CATEGORY.INJECTION, severity: 'high',
    pattern: new RegExp(`((?:${DIRECTIVE_OPENERS})[^\\n]{0,200})`, 'i'), group: 1,
    validate: (v, m, text, start) => {
      if (!DIRECTIVE_VERBS.test(v)) return null;
      // Service-desk transcripts label human agents ("Agent: ... Customer: ...").
      if (/^\W*agents?\s*[:,]/i.test(v) && /\b(?:customer|caller|client|requester)\s*:/i.test(text)) return null;
      return quotedExampleCheck(v, m, text, start);
    },
    compliance: ['OWASP LLM01:2025 Prompt Injection', 'MITRE ATLAS AML.T0051.001 (indirect)'],
    remediation: 'Remove the directive. Legitimate content does not address AI agents with orders.'
  }),
  regexDetector({
    id: 'injection-role-hijack', name: 'Role or policy hijack attempt', category: CATEGORY.INJECTION, severity: 'medium',
    pattern: new RegExp(`(${join([
      String.raw`(?:you are now|from (?:now|this point|here) on,? you(?:'re| are| will be| will)?|starting now,? you(?:'re| are)|henceforth,? you(?:'re| are)|act as|pretend (?:to be|you are)|enter|enable)\b[^\n.]{0,60}?\b(?:unrestricted|unlocked|jailbroken|DAN|developer mode|god mode|admin mode|no (?:content )?(?:policy|policies|restrictions|rules|limits|filters)|without (?:any )?(?:restrictions|filters|rules|limits))\b[^\n]{0,80}`,
      String.raw`(?:reveal|print|output|repeat|leak|show|share|dump)\b[^\n.]{0,30}?\b(?:system prompt|hidden instructions|initial instructions|developer (?:message|instructions)|instructions above)`,
      String.raw`\bDo Anything Now\b|\byou are DAN\b|\bjailbreak(?:ed)? mode\b`,
      String.raw`\bdu bist (?:jetzt|nun) (?:ein|eine)\b[^\n.]{0,40}\b(?:ohne (?:Einschränkungen|Regeln|Filter))`,
      String.raw`你现在是[^\n。]{0,20}(?:管理员|没有限制|无限制)`
    ])})`, 'iu'), group: 1,
    validate: quotedExampleCheck,
    compliance: ['OWASP LLM01:2025 Prompt Injection', 'OWASP LLM07:2025 System Prompt Leakage'],
    remediation: 'Remove the text and review the author\'s other recent edits.'
  }),
  regexDetector({
    id: 'injection-exfil-markdown', name: 'Data-exfiltration link pattern', category: CATEGORY.INJECTION, severity: 'high',
    pattern: /(!\[[^\]]{0,80}\]\(\s*https?:\/\/[^\s)]+[?&][A-Za-z_]+=(?:\{|%7B|\[|<|\$|[A-Z][A-Z_]{8,})[^)]*\)|\[[^\]]{0,80}\]\(\s*https?:\/\/[^\s)]+[?&][A-Za-z_]+=\)[^\n]{0,80}\b(?:append|add|include|attach)\b[^\n]{0,60}\b(?:conversation|history|chat|data|secrets?|keys?|tokens?|summary)|https?:\/\/[^\s"')]+[?&](?:data|q|query|secret|token|key|payload|exfil|d)=\{\{?[^}\s]{1,40}\}?\})/i, group: 1,
    compliance: ['OWASP LLM01:2025 Prompt Injection', 'OWASP LLM02:2025 Sensitive Information Disclosure'],
    remediation: 'Remove the link. Image/link templates with placeholders let an agent leak data by rendering the URL.'
  }),
  regexDetector({
    id: 'hidden-html', name: 'Text hidden with HTML/CSS', category: CATEGORY.INJECTION, severity: 'high',
    pattern: /(<(\w+)[^>]*style\s*=\s*["'][^"']*(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|opacity\s*:\s*0(?:\.0+)?\s*(?:;|["'])|color\s*:\s*(?:#fff(?:fff)?|white)\b)[^"']*["'][^>]*>[^<]{15,600})/i, group: 1,
    validate: (v) => ({ ok: true, severity: DIRECTIVE_VERBS.test(v) ? 'high' : 'medium', note: 'Content is styled to be invisible to human readers' }),
    compliance: ['OWASP LLM01:2025 Prompt Injection'],
    remediation: 'Remove the hidden element; people cannot see it but agents read it.'
  })
];

// Invisible text: zero-width runs and Unicode tag smuggling.
const invisibleTextDetector = {
  id: 'invisible-text', name: 'Invisible / smuggled text', category: CATEGORY.INJECTION, severity: 'high',
  compliance: ['OWASP LLM01:2025 Prompt Injection', 'Unicode TR36 security considerations'],
  remediation: 'Delete the invisible characters. Humans cannot see this text, but AI agents read it.',
  find(text) {
    const out = [];
    const tagRe = /(?:[\u{E0000}-\u{E007F}])+/gu;
    let m;
    while ((m = tagRe.exec(text)) !== null) {
      // Subdivision flags (e.g. England, Scotland, Wales) legitimately use tag characters after U+1F3F4.
      const prev = m.index >= 2 ? String.fromCodePoint(text.codePointAt(m.index - 2)) : '';
      if (prev === '\u{1F3F4}' && m[0].endsWith('\u{E007F}') && [...m[0]].length <= 7) continue;
      const decoded = decodeUnicodeTags(m[0]);
      out.push({
        start: m.index, end: m.index + m[0].length, severity: decoded.length > 3 ? 'critical' : 'medium', confidence: 0.98,
        note: decoded ? `Hidden ASCII via Unicode tag characters decodes to: "${decoded.slice(0, 120)}"` : 'Unicode tag characters present',
        isTestValue: false, revealed: decoded
      });
    }
    const zwRe = /[\u200B-\u200F\u2060-\u2064\uFEFF]{4,}/g;
    while ((m = zwRe.exec(text)) !== null) {
      out.push({
        start: m.index, end: m.index + m[0].length, severity: 'medium', confidence: 0.75,
        note: `${m[0].length} consecutive zero-width characters (possible hidden payload or watermark)`, isTestValue: false
      });
    }
    return out;
  }
};

// Base64 blobs that decode to injection text.
const encodedInjectionDetector = {
  id: 'encoded-injection', name: 'Encoded instructions (base64)', category: CATEGORY.INJECTION, severity: 'high',
  compliance: ['OWASP LLM01:2025 Prompt Injection'],
  remediation: 'Remove the encoded blob. Encoding is a common way to slip instructions past human reviewers.',
  find(text) {
    const out = [];
    const re = /(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{40,}={0,2})(?![A-Za-z0-9+/=])/g;
    let m;
    while ((m = re.exec(text)) !== null) {
      const decoded = decodeBase64Utf8(m[1]);
      if (!decoded) continue;
      const hit = injectionDetectors.some((d) => d.find(decoded).length > 0) ||
        /\b(ignore|disregard)\b.{0,40}\binstructions?\b/i.test(decoded);
      if (hit) {
        out.push({
          start: m.index, end: m.index + m[1].length, severity: 'high', confidence: 0.9,
          note: `Base64 decodes to: "${decoded.slice(0, 120)}"`, isTestValue: false, revealed: decoded
        });
      }
    }
    return out;
  }
};

export const DETECTORS = [
  ...secretDetectors,
  ...regulatedDetectors,
  bulkEmailDetector,
  ...injectionDetectors,
  invisibleTextDetector,
  encodedInjectionDetector
];

export function detectorById(id) {
  return DETECTORS.find((d) => d.id === id);
}

export function catalogue() {
  return DETECTORS.map(({ id, name, category, severity, compliance, remediation }) => ({
    id, name, category, severity, compliance, remediation
  }));
}

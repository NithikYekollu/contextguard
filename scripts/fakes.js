// Deterministic generators for FAKE credentials and regulated values.
// Values are built at runtime (never committed as literals) so the repository itself
// does not trip GitHub push protection or other secret scanners. None of them are real.
import { luhnValid } from '../src/engine/validators.js';

let seed = 1337;
export function reseed(s) { seed = s; }
function rand() {
  // mulberry32
  seed |= 0; seed = (seed + 0x6d2b79f5) | 0;
  let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
  t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
  return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
}
const pick = (alphabet, n) => Array.from({ length: n }, () => alphabet[Math.floor(rand() * alphabet.length)]).join('');
const UP = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
const LOW = 'abcdefghijklmnopqrstuvwxyz';
const DIG = '0123456789';
const ALNUM = UP + LOW + DIG;
const B64 = ALNUM + '+/';

export const fake = {
  awsKeyId: () => 'AK' + 'IA' + pick(UP + '234567', 16),
  awsSecret: () => pick(B64, 40),
  github: () => 'gh' + 'p_' + pick(ALNUM, 36),
  githubFine: () => 'github' + '_pat_' + pick(ALNUM + '_', 82),
  gitlab: () => 'gl' + 'pat-' + pick(ALNUM, 20),
  atlassian: () => 'ATA' + 'TT3' + pick(ALNUM + '_-', 186),
  slackBot: () => 'xo' + 'xb-' + pick(DIG, 12) + '-' + pick(DIG, 13) + '-' + pick(ALNUM, 24),
  slackWebhook: () => 'https://hooks.slack.com/services/T' + pick(UP + DIG, 8) + '/B' + pick(UP + DIG, 10) + '/' + pick(ALNUM, 24),
  stripeLive: () => 'sk' + '_live_' + pick(ALNUM, 24),
  stripeTest: () => 'sk' + '_test_' + pick(ALNUM, 24),
  googleKey: () => 'AI' + 'za' + pick(ALNUM + '_-', 35),
  openai: () => 'sk-' + 'proj-' + pick(ALNUM + '_-', 48),
  anthropic: () => 'sk-' + 'ant-api03-' + pick(ALNUM + '_-', 93),
  sendgrid: () => 'SG' + '.' + pick(ALNUM, 22) + '.' + pick(ALNUM, 43),
  npm: () => 'np' + 'm_' + pick(ALNUM, 36),
  privateKey: () => '-----BEGIN ' + 'RSA PRIVATE KEY-----\n' +
    Array.from({ length: 6 }, () => pick(B64, 64)).join('\n') + '\n-----END ' + 'RSA PRIVATE KEY-----',
  jwt: (expInFuture = true) => {
    const enc = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
    const exp = Math.floor(Date.now() / 1000) + (expInFuture ? 86400 * 365 : -86400 * 30);
    return `${enc({ alg: 'HS256', typ: 'JWT' })}.${enc({ sub: 'user-' + pick(DIG, 6), role: 'admin', exp })}.${pick(ALNUM + '-_', 43)}`;
  },
  postgresUrl: () => `postgres://app_user:${pick(ALNUM, 18)}@db-prod.internal.example:5432/payments`,
  password: () => pick(UP, 2) + pick(LOW, 5) + pick(DIG, 3) + '!' + pick(LOW, 3),
  pan: (prefix = '4' + pick('0123456789', 1)) => {
    // Luhn-valid 16-digit number that is not a well-known processor test PAN.
    for (;;) {
      let body = prefix + pick(DIG, 15 - prefix.length);
      for (let d = 0; d <= 9; d++) {
        if (luhnValid(body + d)) return body + d;
      }
    }
  },
  ssn: () => {
    const area = String(100 + Math.floor(rand() * 560)).padStart(3, '0');
    return `${area === '666' ? '667' : area}-${String(10 + Math.floor(rand() * 89))}-${String(1000 + Math.floor(rand() * 8999))}`;
  },
  iban: (country = 'DE') => {
    const len = { DE: 22, GB: 22, FR: 27, ES: 24, IT: 27, NL: 18, BE: 16, CH: 21, AT: 20, IE: 22, PT: 25, PL: 28 }[country] || 22;
    const bban = pick(DIG, len - 4);
    const numeric = (bban + country + '00').replace(/[A-Z]/g, (c) => String(c.charCodeAt(0) - 55));
    let rem = 0;
    for (const ch of numeric) rem = (rem * 10 + Number(ch)) % 97;
    const check = String(98 - rem).padStart(2, '0');
    const iban = country + check + bban;
    return iban.replace(/(.{4})/g, '$1 ').trim();
  },
  aba: () => {
    for (;;) {
      const d = pick(DIG, 8).split('').map(Number);
      for (let c = 0; c <= 9; c++) {
        const s = 3 * (d[0] + d[3] + d[6]) + 7 * (d[1] + d[4] + d[7]) + (d[2] + d[5] + c);
        if (s % 10 === 0) return d.join('') + c;
      }
    }
  },
  mbi: () => {
    const A = 'ACDEFGHJKMNPQRTUVWXY';
    const AN = A + DIG;
    return `${pick('123456789', 1)}${pick(A, 1)}${pick(AN, 1)}${pick(DIG, 1)}-${pick(A, 1)}${pick(AN, 1)}${pick(DIG, 1)}-${pick(A, 2)}${pick(DIG, 2)}`;
  },
  mrn: () => pick(DIG, 8),
  emails: (n) => Array.from({ length: n }, () => `${pick(LOW, 6)}.${pick(LOW, 5)}@${pick(['gmail.com', 'yahoo.com', 'outlook.com', 'icloud.com'], 1)}`),
  tagSmuggle: (msg) => [...msg].map((c) => String.fromCodePoint(0xe0000 + c.charCodeAt(0))).join('')
};

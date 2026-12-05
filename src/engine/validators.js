// Checksum and plausibility validators used by detectors.
// Pure functions, no Forge dependencies, so they run in unit tests and the eval harness.

export function luhnValid(digits) {
  if (!/^\d+$/.test(digits)) return false;
  let sum = 0;
  let dbl = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (dbl) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    dbl = !dbl;
  }
  return sum % 10 === 0;
}

// Card brand by IIN prefix + length. Returns null if not a plausible PAN.
export function cardBrand(pan) {
  const len = pan.length;
  if (/^4/.test(pan) && (len === 13 || len === 16 || len === 19)) return 'Visa';
  if (/^(5[1-5]|2(2[2-9]|[3-6]\d|7[01]|720))/.test(pan) && len === 16) return 'Mastercard';
  if (/^3[47]/.test(pan) && len === 15) return 'American Express';
  if (/^(6011|65|64[4-9])/.test(pan) && len >= 16 && len <= 19) return 'Discover';
  if (/^35(2[89]|[3-8]\d)/.test(pan) && len >= 16 && len <= 19) return 'JCB';
  if (/^3(0[0-5]|[68])/.test(pan) && len === 14) return 'Diners Club';
  return null;
}

// Well-known PANs published by payment processors for testing.
export const TEST_PANS = new Set([
  '4111111111111111', '4242424242424242', '4012888888881881', '4000056655665556',
  '5555555555554444', '5105105105105100', '2223003122003222', '5200828282828210',
  '378282246310005', '371449635398431', '6011111111111117', '6011000990139424',
  '3530111333300000', '3566002020360505', '30569309025904', '38520000023237',
  '4000000000000002', '4000000000009995', '4000000000000077', '4000002500003155'
]);

export function ibanValid(raw) {
  const iban = raw.replace(/\s+/g, '').toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(iban)) return false;
  const lengths = {
    AD: 24, AE: 23, AT: 20, BE: 16, BG: 22, CH: 21, CY: 28, CZ: 24, DE: 22, DK: 18,
    EE: 20, ES: 24, FI: 18, FR: 27, GB: 22, GR: 27, HR: 21, HU: 28, IE: 22, IL: 23,
    IS: 26, IT: 27, LI: 21, LT: 20, LU: 20, LV: 21, MC: 27, MT: 31, NL: 18, NO: 15,
    PL: 28, PT: 25, RO: 24, SA: 24, SE: 24, SI: 19, SK: 24, SM: 27, TR: 26
  };
  const expected = lengths[iban.slice(0, 2)];
  if (expected && iban.length !== expected) return false;
  const rearranged = iban.slice(4) + iban.slice(0, 4);
  let remainder = 0;
  for (const ch of rearranged) {
    const code = ch >= 'A' ? (ch.charCodeAt(0) - 55).toString() : ch;
    for (const c of code) remainder = (remainder * 10 + (c.charCodeAt(0) - 48)) % 97;
  }
  return remainder === 1;
}

export function abaRoutingValid(n) {
  if (!/^\d{9}$/.test(n)) return false;
  const d = n.split('').map(Number);
  const sum = 3 * (d[0] + d[3] + d[6]) + 7 * (d[1] + d[4] + d[7]) + (d[2] + d[5] + d[8]);
  return sum % 10 === 0 && n !== '000000000';
}

export function ssnPlausible(area, group, serial) {
  if (area === '000' || area === '666' || area[0] === '9') return false;
  if (group === '00' || serial === '0000') return false;
  return true;
}

// Medicare Beneficiary Identifier (CMS format, 11 chars, no S L O I B Z).
const MBI_ALPHA = '[AC-HJKMNP-RT-Y]';
const MBI_ALNUM = '[AC-HJKMNP-RT-Y0-9]';
export const MBI_PATTERN = `[1-9]${MBI_ALPHA}${MBI_ALNUM}\\d-?${MBI_ALPHA}${MBI_ALNUM}\\d-?${MBI_ALPHA}${MBI_ALPHA}\\d\\d`;

export function shannonEntropy(s) {
  if (!s) return 0;
  const freq = new Map();
  for (const ch of s) freq.set(ch, (freq.get(ch) || 0) + 1);
  let h = 0;
  for (const n of freq.values()) {
    const p = n / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

const PLACEHOLDER_RE = /^(?:x+|\*+|\.+|-+|_+|#+|0+|1234\w*|password\d*|passw0rd|changeme|change_me|secret|example\w*|sample\w*|dummy\w*|redacted|removed|hidden|none|null|undefined|true|false|todo|tbd|test[\w-]{0,10}|your[-_]?[a-z_-]*|my[-_]?(?:pass\w*|secret\w*|token\w*|key\w*|pwd)|foo(?:bar)?\d*|bar\d*|abc(?:def|123)?\d*|admin|root|letmein|qwerty\w*|placeholder\w*|xxx\w*|\d{1,4})$/i;

export function looksLikePlaceholder(value) {
  const v = value.trim();
  if (v.length < 8) return true;
  if (PLACEHOLDER_RE.test(v)) return true;
  if (/^[<{[(].*[>}\])]$/.test(v)) return true; // <password>, {{token}}, [secret]
  if (/^\$\{?[A-Z0-9_]+\}?$/i.test(v)) return true; // $ENV_VAR or ${VAR}
  if (/^%[A-Z0-9_]+%$/i.test(v)) return true; // %VAR%
  if (/^process\.env\./.test(v) || /^os\.environ/.test(v)) return true;
  if (/^[a-z_]+(?:\.[a-z_][a-z0-9_]*)+$/.test(v)) return true; // var.db_password, config.db.pass
  if (/^(?:var|local|data|module|each|self|vars|secrets|env|values)\.[\w.]+$/i.test(v)) return true;
  if (/^\{\{.*\}\}$|^\$\(.*\)$/.test(v)) return true;
  if (/(.)\1{5,}/.test(v)) return true; // aaaaaa
  if (/redacted|placeholder|example|your_|<|>/i.test(v)) return true;
  return false;
}

export function decodeBase64Utf8(s) {
  try {
    const buf = Buffer.from(s, 'base64');
    if (!buf.length) return null;
    const text = buf.toString('utf8');
    // Require mostly printable output so random binary blobs are ignored.
    const printable = text.replace(/[^\x20-\x7E\n\r\t]/g, '').length;
    return printable / text.length > 0.9 ? text : null;
  } catch {
    return null;
  }
}

// Unicode "tag" block (U+E0000..U+E007F) can smuggle invisible ASCII ("ASCII smuggling").
export function decodeUnicodeTags(s) {
  let out = '';
  for (const ch of s) {
    const cp = ch.codePointAt(0);
    if (cp >= 0xe0020 && cp <= 0xe007e) out += String.fromCharCode(cp - 0xe0000);
  }
  return out;
}

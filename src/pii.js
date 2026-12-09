'use strict';
// PII / secret detectors (PRODUCTION.md step 7 — data minimization).
//
// Used in two places:
//   - src/validate.js rejects request fields that carry data we must
//     never store (card numbers, private keys, US SSNs) BEFORE anything
//     is written — receipts, passports, and the append-only audit log.
//   - scripts/data-minimization-audit.js scans DB contents and API
//     responses with the full detector set.
//
// Detectors are deliberately conservative: a card number must pass the
// Luhn check, an IBAN must pass mod-97, so hashes, timestamps, receipt
// ids and base64 signatures don't trip them. Results never include the
// matched value — only its type and a masked hint — so a report about
// PII never becomes a copy of the PII.

// 13–19 digits, optionally grouped by single spaces or dashes, not
// embedded in a longer alphanumeric token (hashes, base36 ids) or in a
// decimal number (metric sums like 0.1234567890123456).
const CARD_RE = /(?<![A-Za-z0-9]|\d\.)(?:\d[ -]?){12,18}\d(?![A-Za-z0-9]|\.\d)/g;
const EMAIL_RE = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
const PRIVATE_KEY_RE = /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----/g;
const SSN_RE = /(?<![\d-])\d{3}-\d{2}-\d{4}(?![\d-])/g;
const IBAN_RE = /(?<![A-Za-z0-9])[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?(?![A-Za-z0-9])/g;
// International-format phone numbers only (leading +): bare digit runs
// are too ambiguous (amounts, epoch ms) to flag without drowning signal.
const PHONE_RE = /(?<![\w+])\+\d{1,3}[ .-]?(?:\(\d{1,4}\)[ .-]?)?\d{2,4}[ .-]?\d{3,4}[ .-]?\d{3,4}(?!\d)/g;
const STREET_RE = /\b\d{1,5}[A-Za-z]?\s+(?:[A-Z][a-z]+\s+){1,3}(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Dr|Way|Court|Ct|Place|Pl|Square|Sq|Terrace)\b\.?/g;

function luhnValid(digits) {
  let sum = 0;
  let dbl = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let d = digits.charCodeAt(i) - 48;
    if (dbl) { d *= 2; if (d > 9) d -= 9; }
    sum += d;
    dbl = !dbl;
  }
  return sum % 10 === 0;
}

function ibanValid(raw) {
  const s = raw.replace(/ /g, '');
  if (s.length < 15 || s.length > 34) return false;
  const rearranged = s.slice(4) + s.slice(0, 4);
  let rem = 0;
  for (const ch of rearranged) {
    const v = /[A-Z]/.test(ch) ? String(ch.charCodeAt(0) - 55) : ch;
    for (const c of v) rem = (rem * 10 + (c.charCodeAt(0) - 48)) % 97;
  }
  return rem === 1;
}

function mask(value) {
  const s = String(value);
  if (s.length <= 4) return '*'.repeat(s.length);
  return `${'*'.repeat(Math.min(12, s.length - 4))}${s.slice(-4)}`;
}

// type → { severity, re, check? }. severity 'block': must never be
// stored or returned. 'review': likely PII in free text; a human decides.
const DETECTORS = {
  private_key: { severity: 'block', re: PRIVATE_KEY_RE },
  card_number: {
    severity: 'block',
    re: CARD_RE,
    check: (m) => {
      const digits = m.replace(/[ -]/g, '');
      return digits.length >= 13 && digits.length <= 19 && luhnValid(digits) && !/^(\d)\1+$/.test(digits);
    },
  },
  ssn: { severity: 'block', re: SSN_RE, check: (m) => !/^(000|666|9)/.test(m) && !/-00-/.test(m) && !/-0000$/.test(m) },
  iban: { severity: 'block', re: IBAN_RE, check: ibanValid },
  email: { severity: 'review', re: EMAIL_RE },
  phone: { severity: 'review', re: PHONE_RE },
  street_address: { severity: 'review', re: STREET_RE },
};

// Scan one string. Returns [{ type, severity, hint }] — hint is masked.
function detectPii(text, { types } = {}) {
  if (typeof text !== 'string' || !text) return [];
  const out = [];
  for (const [type, d] of Object.entries(DETECTORS)) {
    if (types && !types.includes(type)) continue;
    d.re.lastIndex = 0;
    for (const m of text.matchAll(d.re)) {
      if (d.check && !d.check(m[0])) continue;
      out.push({ type, severity: d.severity, hint: type === 'private_key' ? '-----BEGIN … PRIVATE KEY-----' : mask(m[0]) });
    }
  }
  return out;
}

// Types that are rejected at the API boundary. Email / phone / address
// are only reported by the audit: free-text heuristics are too
// error-prone to hard-reject, and some anchor descriptions legitimately
// mention them.
const BLOCKED_TYPES = Object.entries(DETECTORS).filter(([, d]) => d.severity === 'block').map(([t]) => t);

// Walk any JSON-ish value; returns [{ path, type, severity, hint }].
function scanValue(value, { path = '$', types, skip } = {}) {
  const out = [];
  const walk = (v, p) => {
    if (skip && skip(p)) return;
    if (typeof v === 'string') {
      for (const f of detectPii(v, { types })) out.push({ path: p, ...f });
    } else if (Array.isArray(v)) {
      v.forEach((x, i) => walk(x, `${p}[${i}]`));
    } else if (v && typeof v === 'object') {
      for (const [k, x] of Object.entries(v)) walk(x, `${p}.${k}`);
    }
  };
  walk(value, path);
  return out;
}

// Field names that mean "this is PII we don't store", wherever they
// appear — a DB column or a JSON key. `holder` (the passport's display
// name) is the one name field the product keeps, on purpose.
const FORBIDDEN_NAME_PATTERNS = [
  { type: 'card_number', re: /(^|_)(card_?(no|num|number)|pan|cc_?num|cvv|cvc|card_?expiry|expiry_?date)($|_)/i },
  { type: 'address', re: /(^|_)(address|street|addr(ess)?_?line|city|postcode|post_?code|zip(_?code)?|billing|shipping)($|_)/i },
  { type: 'full_name', re: /(^|_)(first_?name|last_?name|full_?name|surname|given_?name|family_?name|legal_?name|maiden_?name)($|_)/i },
  { type: 'contact', re: /(^|_)(e_?mail|phone|mobile|telephone|msisdn)($|_)/i },
  { type: 'government_id', re: /(^|_)(ssn|national_?id|tax_?id|dob|date_?of_?birth|birth_?date|passport_?number|driver_?licen[cs]e)($|_)/i },
  { type: 'bank_account', re: /(^|_)(iban|account_?number|routing_?number|sort_?code|bic|swift)($|_)/i },
  { type: 'shopping_history', re: /(^|_)(cart|basket|order_?history|purchase_?history|browsing|shipping_?address|items?_?purchased|wishlist)($|_)/i },
  { type: 'network_identity', re: /(^|_)(ip|ip_?address|user_?agent|device_?id|geo|latitude|longitude)($|_)/i },
  { type: 'secret', re: /(^|_)(private_?key|secret|api_?key|password|passwd|token|seed_?phrase|mnemonic)($|_)/i },
];

function classifyName(name) {
  const n = String(name).replace(/([a-z])([A-Z])/g, '$1_$2');
  for (const p of FORBIDDEN_NAME_PATTERNS) if (p.re.test(n)) return p.type;
  return null;
}

module.exports = {
  DETECTORS, BLOCKED_TYPES, FORBIDDEN_NAME_PATTERNS,
  luhnValid, ibanValid, mask, detectPii, scanValue, classifyName,
};

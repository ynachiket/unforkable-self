'use strict';
// Offline / standalone receipt verifier — `npm run verify:receipt`
//
// A verifier (e.g. Nuitée) can check a signed receipt WITHOUT calling our
// server, so it never has to trust the issuer's server to tell the truth
// about its own receipts. No server, no DB, no network, no private key —
// just the receipt, the passport's public key, and this script.
//
// Inputs (any of these shapes):
//   --receipt <file>    a receipt JSON (GET /api/receipts/:id), or a whole
//                       export bundle (GET /api/passports/:id/export shape)
//   --passport <file>   a public passport JSON (GET /api/passports/:id), or
//                       an export bundle (its passport + receipts are used)
//   --public-key <key>  the passport's public key, as PEM, or base64/hex of
//                       the PEM or of the DER (SPKI) encoding — the form the
//                       key is stored in. NEVER a private key: one is refused.
//   --mandate <amount>  override the mandate max (used when only a bare
//                       public key is given and no passport JSON carries it)
//   --receipt-id <id>   when the input is a bundle, verify only this receipt
//   --revocations <file> signed revocation list (GET /api/revocations, or the
//                        revocations field of an export bundle) — a passport
//                        listed there fails as revoked, even if the passport
//                        JSON itself is stale
//   --previous-keys <json|file>  key history to try after the current key:
//                        a JSON array (inline) or a file containing one —
//                        entries are public-key PEM strings, or objects
//                        with a public_key field. Also accepts --key-history
//                        as an alias. When the passport/bundle already
//                        carries previous_public_keys, those are used too.
//                        A receipt signed before a key rotation verifies
//                        against the retired key that signed it; the result
//                        reports which key verified it (verified_with_key).
//   --json               print the result as JSON instead of human-readable
//
// With a passport object available, the full server verification runs:
// the canonical payload is recomputed from the receipt fields, the SHA-256
// hash is re-checked, the Ed25519 signature is verified, and mandate,
// expiry and revocation are checked — the same code the server uses
// (src/verify.js), so offline and online verdicts agree.
// With only a bare public key, the stored payload is checked instead
// (its hash must match, and the signature must verify over it), plus the
// mandate and the receipt's own field consistency; expiry can't be checked
// without the passport, and the output says so.
//
// The verification logic lives in the SDK (src/verify-sdk.js) — this
// script is a thin CLI over verifyReceipt / verifyReceiptWithRevocations.
// When a revocation list is present (--revocations, or the one an export
// bundle carries) the freshness bound applies: a list older than
// --max-age-minutes (default 15) fails high-value receipts (>= $100 by
// default) closed with revocation_list_stale, and lets low-value ones
// through with stale_revocation_list: true and a warning.
//
// Exit codes: 0 = VERIFIED, 1 = FAILED (with a specific reason), 2 = usage
// or input error (missing file, bad JSON, private key supplied, …).
const fs = require('node:fs');
const sdk = require('../src/verify-sdk');
const USAGE = `Usage:
  node scripts/verify-receipt.js --receipt <receipt.json> --passport <passport.json>
  node scripts/verify-receipt.js --receipt <receipt.json> --public-key <key> [--mandate <amount>]
  node scripts/verify-receipt.js --receipt <export-bundle.json> [--receipt-id <id>]
  node scripts/verify-receipt.js --passport <export-bundle.json> [--receipt-id <id>]

Options:
  --receipt <file>     receipt JSON, or an export bundle (unforkable-self-export/1)
  --passport <file>    public passport JSON, or an export bundle
  --public-key <key>   public key as PEM, or base64/hex of the PEM or DER (SPKI) form
  --mandate <amount>   mandate max to check the amount against
  --receipt-id <id>    verify only this receipt from a bundle
  --previous-keys <json|file>  retired public keys to try after the current key
                       (JSON array inline, or a file with one; --key-history is an alias)
  --revocations <file> signed revocation list (GET /api/revocations, or the
                       revocations field of an export bundle)
  --max-age-minutes <n>  revocation-list freshness bound (default 15)
  --high-value-cents <n> value tier threshold in cents (default 10000 = $100);
                       a stale list fails high-value receipts closed
                       (revocation_list_stale) and warns on low-value ones
  --json               machine-readable output
  --help               this help

Exit: 0 VERIFIED, 1 FAILED, 2 usage/input error. Never pass a private key.`;

function failUsage(message) {
  console.error(`Error: ${message}\n\n${USAGE}`);
  process.exit(2);
}

const VALUE_FLAGS = ['--receipt', '--passport', '--public-key', '--mandate', '--receipt-id', '--revocations', '--previous-keys', '--key-history', '--max-age-minutes', '--high-value-cents'];
const FLAGS = [...VALUE_FLAGS, '--json', '--help', '-h'];

function parseArgs(argv) {
  const opts = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') { console.log(USAGE); process.exit(0); }
    if (arg === '--json') { opts.json = true; continue; }
    const name = VALUE_FLAGS.find((flag) => arg === flag);
    if (!name) failUsage(`unknown argument: ${arg}`);
    const value = argv[i + 1];
    // A value that is itself a known flag means the value is missing.
    // (A PEM key starts with '-----…' but is not a known flag, so it passes.)
    if (value == null || FLAGS.includes(value)) failUsage(`${name} needs a value`);
    opts[name.slice(2)] = value;
    i++;
  }
  return opts;
}

function readJson(file, label) {
  let raw;
  try {
    raw = fs.readFileSync(file, 'utf8');
  } catch {
    failUsage(`cannot read ${label} file: ${file}`);
  }
  let data;
  try {
    data = JSON.parse(raw);
  } catch {
    failUsage(`${label} file is not valid JSON: ${file}`);
  }
  return data;
}

// Refuse private keys anywhere they could sneak in: a private key is
// never needed to verify, and accepting one would be a leak vector.
function rejectPrivateKeys(obj, label) {
  const text = JSON.stringify(obj);
  if (/PRIVATE KEY/i.test(text) || /"private_key"\s*:/.test(text)) {
    failUsage(`${label} contains a private key — verification never needs one. Pass only the public key / public passport.`);
  }
}

// Normalise a public key (PEM, base64 or hex) — the SDK does the work;
// the CLI turns a refused private key into a usage error.
function normalisePublicKey(input) {
  try {
    return sdk.normalisePublicKey(input);
  } catch (err) {
    if (err instanceof sdk.VerifyInputError) failUsage(`--public-key: ${err.message}`);
    throw err;
  }
}

// Parse a --previous-keys / --key-history value: either a JSON array
// given inline, or a path to a file containing one. Entries are public
// key PEM strings, or objects with a public_key field. Returns an array
// of PEM strings (rotation order). Private keys are refused.
function parsePreviousKeys(value) {
  let data = null;
  const trimmed = String(value).trim();
  if (trimmed.startsWith('[')) {
    try {
      data = JSON.parse(trimmed);
    } catch {
      failUsage('--previous-keys value is not valid JSON: pass a JSON array or a file path');
    }
  } else {
    data = readJson(value, 'previous-keys');
  }
  if (!Array.isArray(data)) {
    failUsage('--previous-keys must be a JSON array of public keys (PEM strings, or objects with public_key)');
  }
  const keys = [];
  for (const entry of data) {
    const pem = typeof entry === 'string' ? entry : entry && entry.public_key;
    if (typeof pem !== 'string' || !pem.includes('PUBLIC KEY')) {
      failUsage('--previous-keys entries must be public-key PEM strings (or objects with public_key)');
    }
    if (/PRIVATE KEY/i.test(pem)) failUsage('--previous-keys contains a private key — verification never needs one.');
    keys.push(pem);
  }
  return keys;
}

function isBundle(obj) {
  return obj && (obj.format === 'unforkable-self-export/1' || obj.format === 'unforkable-self-export/2') && obj.passport && Array.isArray(obj.receipts);
}

// One receipt, via the SDK (src/verify-sdk.js): with a revocation list,
// verifyReceiptWithRevocations applies the list's signature check and the
// freshness policy; without one, plain offline verifyReceipt.
async function verifyOne({ receipt, passport, publicKeyPem, mandate, revocations, previousKeys = [], maxAgeMs, highValueCents }) {
  const opts = { passport, mandate, previousKeys };
  const key = passport ? passport : publicKeyPem;
  if (passport && publicKeyPem) opts.passport = { ...passport, public_key: publicKeyPem };
  if (revocations) {
    return sdk.verifyReceiptWithRevocations(receipt, opts.passport || key, revocations, { ...opts, maxAgeMs, highValueCents });
  }
  return sdk.verifyReceipt(receipt, opts.passport || key, opts);
}

function printResult(result, asJson) {
  if (asJson) { console.log(JSON.stringify(result, null, 2)); return; }
  const line = result.verdict === 'VERIFIED'
    ? `VERIFIED  ${result.receipt_id || ''} — ${result.detail}`
    : `FAILED (${result.reason})  ${result.receipt_id || ''} — ${result.detail}`;
  console.log(line);
  if (result.verified_with_key) console.log(`  verified with key: ${result.verified_with_key}`);
  if (result.warning) console.log(`  warning: ${result.warning}`);
  console.log(`  checks: ${Object.entries(result.checks || {})
    .map(([k, v]) => `${k}=${v === null ? 'skipped' : v}`).join(', ')}`);
  console.log(`  elapsed: ${result.elapsed_ms?.toFixed(2)} ms`);
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (!opts.receipt && !opts.passport) failUsage('nothing to verify — pass --receipt and/or --passport');

  let passport = null;
  let receipts = [];
  let publicKeyPem = null;
  let revocations = null;

  if (opts['public-key']) {
    publicKeyPem = normalisePublicKey(opts['public-key']);
    if (!publicKeyPem) failUsage('--public-key could not be parsed as a PEM, base64 or hex public key');
  }
  const mandate = opts.mandate != null ? Number(opts.mandate) : null;
  if (opts.mandate != null && (!Number.isFinite(mandate) || mandate < 0)) {
    failUsage('--mandate must be a non-negative number');
  }

  const numFlag = (name) => {
    if (opts[name] == null) return undefined;
    const n = Number(opts[name]);
    if (!Number.isFinite(n) || n < 0) failUsage(`--${name} must be a non-negative number`);
    return n;
  };
  const maxAgeMinutes = numFlag('max-age-minutes');
  const maxAgeMs = maxAgeMinutes != null ? maxAgeMinutes * 60 * 1000 : undefined;
  const highValueCents = numFlag('high-value-cents');

  if (opts.revocations) {
    revocations = readJson(opts.revocations, 'revocations');
  }
  if (opts.passport) {
    const data = readJson(opts.passport, 'passport');
    rejectPrivateKeys(data, 'passport file');
    if (isBundle(data)) {
      passport = data.passport;
      receipts = data.receipts;
      if (data.revocations) revocations = data.revocations;
    } else if (data.public_key || data.id) {
      passport = data;
    } else {
      failUsage('passport file is neither a public passport nor an export bundle');
    }
  }
  if (opts.receipt) {
    const data = readJson(opts.receipt, 'receipt');
    rejectPrivateKeys(data, 'receipt file');
    if (isBundle(data)) {
      if (!passport) passport = data.passport;
      receipts = data.receipts;
      if (data.revocations) revocations = data.revocations;
    } else if (data.id && data.signature) {
      receipts = [data];
    } else {
      failUsage('receipt file is neither a receipt nor an export bundle');
    }
  }
  if (opts['receipt-id']) {
    receipts = receipts.filter((r) => r.id === opts['receipt-id']);
    if (!receipts.length) failUsage(`no receipt ${opts['receipt-id']} in the input`);
  }
  if (!receipts.length) failUsage('no receipts found in the input');
  if (!passport && !publicKeyPem) {
    failUsage('no public key — pass --passport (public passport or export bundle) or --public-key');
  }
  if (passport && !publicKeyPem) publicKeyPem = passport.public_key;
  if (passport && !passport.public_key) failUsage('passport has no public_key');
  if (passport) rejectPrivateKeys(passport, 'passport');

  // Key history: explicit --previous-keys / --key-history first, then
  // whatever the passport or bundle already carries. Duplicates are
  // harmless (verify tries each key once, in order).
  let previousKeys = [];
  const flagValue = opts['previous-keys'] || opts['key-history'];
  if (flagValue) previousKeys = parsePreviousKeys(flagValue);
  if (passport && Array.isArray(passport.previous_public_keys)) {
    for (const pem of passport.previous_public_keys) {
      if (typeof pem === 'string' && !previousKeys.includes(pem)) previousKeys.push(pem);
    }
  }

  const results = [];
  for (const receipt of receipts) {
    try {
      results.push(await verifyOne({ receipt, passport, publicKeyPem, mandate, revocations, previousKeys, maxAgeMs, highValueCents }));
    } catch (err) {
      if (err instanceof sdk.VerifyInputError) failUsage(err.message);
      throw err;
    }
  }
  const failed = results.filter((r) => r.verdict !== 'VERIFIED');
  if (opts.json) {
    console.log(JSON.stringify({ verdict: failed.length ? 'FAILED' : 'VERIFIED', results }, null, 2));
  } else {
    for (const r of results) printResult(r, false);
    if (results.length > 1) {
      console.log(failed.length
        ? `\nFAILED — ${failed.length} of ${results.length} receipts failed verification.`
        : `\nVERIFIED — all ${results.length} receipts verified offline.`);
    }
  }
  process.exit(failed.length ? 1 : 0);
}

if (require.main === module) main();
module.exports = { normalisePublicKey, verifyOne, checkReceiptFields: sdk.checkReceiptFields, parsePreviousKeys };

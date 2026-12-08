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
// Exit codes: 0 = VERIFIED, 1 = FAILED (with a specific reason), 2 = usage
// or input error (missing file, bad JSON, private key supplied, …).
const crypto = require('node:crypto');
const fs = require('node:fs');
const { verifyReceipt } = require('../src/verify');
const cryptoLib = require('../src/crypto');
const { verifyRevocationList, isRevokedInList } = require('../src/revocations');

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
  --json               machine-readable output
  --help               this help

Exit: 0 VERIFIED, 1 FAILED, 2 usage/input error. Never pass a private key.`;

function failUsage(message) {
  console.error(`Error: ${message}\n\n${USAGE}`);
  process.exit(2);
}

const FLAGS = ['--receipt', '--passport', '--public-key', '--mandate', '--receipt-id', '--revocations', '--previous-keys', '--key-history', '--json', '--help', '-h'];

function parseArgs(argv) {
  const opts = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') { console.log(USAGE); process.exit(0); }
    if (arg === '--json') { opts.json = true; continue; }
    const name = FLAGS.slice(0, 8).find((flag) => arg === flag);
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

// Normalise a public key supplied as PEM, base64(PEM), base64(DER SPKI)
// or hex(DER SPKI) into PEM. Returns null when it cannot be parsed.
function normalisePublicKey(input) {
  if (!input) return null;
  if (/PRIVATE KEY/i.test(input)) failUsage('--public-key looks like a private key — verification never needs one.');
  const trimmed = input.trim();
  if (trimmed.startsWith('-----BEGIN PUBLIC KEY-----')) return trimmed;
  const tryDer = (buf) => {
    try {
      return crypto.createPublicKey({ key: buf, format: 'der', type: 'spki' })
        .export({ type: 'spki', format: 'pem' });
    } catch { return null; }
  };
  // base64 of a PEM, or base64 of DER
  if (/^[A-Za-z0-9+/=\s]+$/.test(trimmed)) {
    const decoded = Buffer.from(trimmed.replace(/\s/g, ''), 'base64').toString('utf8');
    if (decoded.startsWith('-----BEGIN PUBLIC KEY-----')) return decoded;
    const pem = tryDer(Buffer.from(trimmed.replace(/\s/g, ''), 'base64'));
    if (pem) return pem;
  }
  // hex of DER
  if (/^[0-9a-fA-F]+$/.test(trimmed) && trimmed.length % 2 === 0) {
    const pem = tryDer(Buffer.from(trimmed, 'hex'));
    if (pem) return pem;
  }
  return null;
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

// The receipt's own fields must be self-consistent before any crypto runs:
// a receipt missing its hash, signature or amount is not verifiable, and
// one whose passport_id disagrees with the passport is not this passport's.
function checkReceiptFields(receipt, passport) {
  const problems = [];
  for (const field of ['id', 'passport_id', 'action', 'merchant', 'amount', 'currency', 'scope', 'payload', 'hash', 'signature']) {
    if (receipt[field] == null || receipt[field] === '') problems.push(`missing field: ${field}`);
  }
  if (receipt.amount != null && (!Number.isFinite(Number(receipt.amount)) || Number(receipt.amount) < 0)) {
    problems.push(`amount is not a non-negative number: ${receipt.amount}`);
  }
  if (receipt.hash != null && !/^[0-9a-f]{64}$/i.test(String(receipt.hash))) {
    problems.push('hash is not a 64-char hex SHA-256');
  }
  if (passport && receipt.passport_id !== passport.id) {
    problems.push(`receipt passport_id ${receipt.passport_id} does not match passport ${passport.id}`);
  }
  return problems;
}

// Full offline verification of one receipt.
// With a passport object: the same verifyReceipt() the server runs —
// payload recomputed from the fields, hash + signature + mandate +
// expiry + revocation. With only a bare public key: the stored payload
// is checked (hash, then signature over it), plus mandate and fields;
// expiry is unknowable and reported as skipped, not passed.
// `previousKeys` (retired public keys, rotation order) are tried after
// the current key, so receipts signed before a rotation still verify —
// and the result reports which key verified them (verified_with_key).
function verifyOne({ receipt, passport, publicKeyPem, mandate, revocations, previousKeys = [] }) {
  const start = process.hrtime.bigint();
  const elapsed = () => Number(process.hrtime.bigint() - start) / 1e6;
  const fieldProblems = checkReceiptFields(receipt, passport);
  if (fieldProblems.length) {
    return {
      verdict: 'FAILED', reason: 'receipt_integrity', receipt_id: receipt.id || null,
      detail: `Receipt fields are inconsistent: ${fieldProblems.join('; ')}`,
      checks: { receipt_integrity: false }, elapsed_ms: elapsed(),
    };
  }
  // Signed revocation list, if supplied: check the list's own signature
  // first (a tampered list fails everything), then whether this passport
  // is on it. This catches revocations that happened after the passport
  // JSON / bundle was exported.
  if (revocations) {
    const listCheck = verifyRevocationList(revocations, cryptoLib);
    if (!listCheck.valid) {
      return {
        verdict: 'FAILED', reason: listCheck.reason, receipt_id: receipt.id,
        detail: listCheck.detail,
        checks: { receipt_integrity: false }, elapsed_ms: elapsed(),
      };
    }
    const entry = isRevokedInList(revocations, receipt.passport_id);
    if (entry) {
      return {
        verdict: 'FAILED', reason: 'revoked', receipt_id: receipt.id,
        detail: `Passport ${receipt.passport_id} was revoked at ${entry.revoked_at} (signed revocation list, issued ${revocations.issued_at}).`,
        checks: { passport_exists: true, key_registration: true, signature: false, live_attestation: true, mandate: false, expiry: true, revocation: false, receipt_integrity: true },
        elapsed_ms: elapsed(),
      };
    }
  }
  if (passport) {
    const candidate = { ...passport };
    if (mandate != null) candidate.mandate_max_amount = mandate;
    const result = verifyReceipt({ passport: candidate, receipt, previousKeys });
    result.receipt_id = receipt.id;
    return result;
  }
  // Bare public key only: try the current key, then each previous key.
  const checks = { receipt_integrity: false, signature: false, mandate: false, expiry: null };
  if (cryptoLib.sha256Hex(receipt.payload) !== receipt.hash) {
    return {
      verdict: 'FAILED', reason: 'receipt_integrity', receipt_id: receipt.id,
      detail: 'Receipt hash does not match SHA-256 of the stored payload — the receipt was changed after signing.',
      checks, elapsed_ms: elapsed(),
    };
  }
  checks.receipt_integrity = true;
  const candidates = [{ pem: publicKeyPem, label: 'current' }];
  for (const pem of previousKeys) {
    if (pem !== publicKeyPem) candidates.push({ pem, label: cryptoLib.fingerprint(pem) });
  }
  let matched = null;
  for (const candidate of candidates) {
    if (cryptoLib.verifySignature(candidate.pem, receipt.payload, receipt.signature)) {
      matched = candidate;
      break;
    }
  }
  checks.signature = !!matched;
  if (!matched) {
    const tried = candidates.length > 1
      ? ` (tried the supplied key and ${candidates.length - 1} previous key${candidates.length - 1 === 1 ? '' : 's'})`
      : '';
    return {
      verdict: 'FAILED', reason: 'bad_signature', receipt_id: receipt.id,
      detail: `Signature does not verify against the supplied public key${tried}.`,
      checks, elapsed_ms: elapsed(),
    };
  }
  if (mandate != null && Number(receipt.amount) > mandate) {
    return {
      verdict: 'FAILED', reason: 'mandate_exceeded', receipt_id: receipt.id,
      detail: `Amount ${receipt.amount} exceeds mandate max ${mandate}.`,
      checks, elapsed_ms: elapsed(),
    };
  }
  checks.mandate = true;
  return {
    verdict: 'VERIFIED', reason: null, receipt_id: receipt.id,
    verified_with_key: matched.label,
    detail: `Receipt ${receipt.id} verified offline against the supplied public key` +
      (matched.label === 'current' ? '' : ` (previous key ${matched.label.slice(0, 12)}…)`) +
      '. Expiry could not be checked — no passport was supplied (pass --passport for the full check).',
    checks, elapsed_ms: elapsed(),
  };
}

function printResult(result, asJson) {
  if (asJson) { console.log(JSON.stringify(result, null, 2)); return; }
  const line = result.verdict === 'VERIFIED'
    ? `VERIFIED  ${result.receipt_id || ''} — ${result.detail}`
    : `FAILED (${result.reason})  ${result.receipt_id || ''} — ${result.detail}`;
  console.log(line);
  if (result.verified_with_key) console.log(`  verified with key: ${result.verified_with_key}`);
  console.log(`  checks: ${Object.entries(result.checks || {})
    .map(([k, v]) => `${k}=${v === null ? 'skipped' : v}`).join(', ')}`);
  console.log(`  elapsed: ${result.elapsed_ms?.toFixed(2)} ms`);
}

function main() {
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

  const results = receipts.map((receipt) => verifyOne({ receipt, passport, publicKeyPem, mandate, revocations, previousKeys }));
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
module.exports = { normalisePublicKey, verifyOne, checkReceiptFields, parsePreviousKeys };

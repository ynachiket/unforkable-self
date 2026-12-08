'use strict';
// Offline-first verification SDK — the merchant-side library.
//
// The critical path (verify a receipt) needs zero network calls to us:
// a receipt is self-contained and Ed25519-signed, so it verifies against
// the passport's public key alone. Revocation is the one thing a receipt
// cannot tell you about itself, so it comes from a signed revocation list
// (GET /api/revocations) that is fetched, signature-checked, cached
// locally, and held to a freshness bound decided in advance:
//
//   list age <= maxAgeMs (default 15 min)  → normal verdict
//   list stale, high-value (>= $100)       → re-fetch; if that fails,
//                                            FAILED revocation_list_stale
//   list stale, low-value                  → verdict stands, with
//                                            stale_revocation_list: true
//
// Freshness is measured from the list's *signed* issued_at, never from
// when we fetched it — so a replayed old list can't pass as fresh.
//
// Public API:
//   verifyReceipt(receipt, publicKey, opts)                          → result (sync)
//   verifyReceiptWithRevocations(receipt, publicKey, list, opts)     → Promise<result>
//   createRevocationCache(opts)                                      → RevocationCache
//
// Revocation sequences (list format /2): every revocation carries a
// monotonic sequence and the signed list carries the highest one. The
// cache exposes the highest sequence it has seen (latestSequence()), never
// accepts a list with a lower sequence than it holds (a rolled-back
// server or replayed list), and every verdict from
// verifyReceiptWithRevocations reports revocation_sequence — the
// watermark the decision was made against (null without a list, or for a
// legacy /1 list) — so an audit can show which revocations it knew about.
//
// `publicKey` is a PEM / base64 / hex public key, or a public passport
// object (anything with public_key). With a passport the full server check
// runs (src/verify.js: payload recomputed, hash, signature, mandate,
// expiry, revocation) so offline and online verdicts agree. With a bare
// key the stored payload is checked (hash + signature) plus mandate; expiry
// is reported as skipped (null), not passed.

const nodeCrypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const cryptoLib = require('./crypto');
const serverVerify = require('./verify');
const { FORMAT: REVOCATION_FORMAT, verifyRevocationList, isRevokedInList, revocationSequence } = require('./revocations');

const DEFAULT_MAX_AGE_MS = 15 * 60 * 1000;
const DEFAULT_HIGH_VALUE_CENTS = 10000; // $100
const DEFAULT_CLOCK_SKEW_MS = 60 * 1000;

class VerifyInputError extends Error {
  constructor(message) {
    super(message);
    this.name = 'VerifyInputError';
  }
}

// --- Inputs -------------------------------------------------------------

// Normalise a public key supplied as PEM, base64(PEM), base64(DER SPKI)
// or hex(DER SPKI) into PEM. Returns null when it cannot be parsed.
// Throws VerifyInputError for a private key — verification never needs one.
function normalisePublicKey(input) {
  if (!input || typeof input !== 'string') return null;
  if (/PRIVATE KEY/i.test(input)) {
    throw new VerifyInputError('public key looks like a private key — verification never needs one.');
  }
  const trimmed = input.trim();
  if (trimmed.startsWith('-----BEGIN PUBLIC KEY-----')) return trimmed;
  const tryDer = (buf) => {
    try {
      return nodeCrypto.createPublicKey({ key: buf, format: 'der', type: 'spki' })
        .export({ type: 'spki', format: 'pem' });
    } catch { return null; }
  };
  if (/^[A-Za-z0-9+/=\s]+$/.test(trimmed)) {
    const compact = trimmed.replace(/\s/g, '');
    const decoded = Buffer.from(compact, 'base64').toString('utf8');
    if (decoded.startsWith('-----BEGIN PUBLIC KEY-----')) {
      if (/PRIVATE KEY/i.test(decoded)) throw new VerifyInputError('public key looks like a private key.');
      return decoded;
    }
    const pem = tryDer(Buffer.from(compact, 'base64'));
    if (pem) return pem;
  }
  if (/^[0-9a-fA-F]+$/.test(trimmed) && trimmed.length % 2 === 0) {
    const pem = tryDer(Buffer.from(trimmed, 'hex'));
    if (pem) return pem;
  }
  return null;
}

// The receipt's own fields must be self-consistent before any crypto runs.
function checkReceiptFields(receipt, passport) {
  const problems = [];
  if (!receipt || typeof receipt !== 'object') return ['receipt is not an object'];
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

// Receipts carry amounts in major units today (e.g. 189.99 = $189.99).
// The value-tier threshold is in integer cents, so convert once, rounding
// away float noise. Only the signed `amount` is used — never an unsigned
// side field, which an attacker could lower to dodge the high-value tier.
function receiptAmountCents(receipt) {
  const n = Number(receipt && receipt.amount);
  return Number.isFinite(n) ? Math.round(n * 100) : NaN;
}

function resolveKeyInput(publicKey, opts) {
  let passport = opts.passport || null;
  let pem = null;
  if (publicKey && typeof publicKey === 'object') {
    passport = passport || publicKey;
  } else if (publicKey != null) {
    pem = normalisePublicKey(publicKey);
    if (!pem) throw new VerifyInputError('public key could not be parsed as a PEM, base64 or hex public key');
  }
  if (passport) {
    if (/PRIVATE KEY/i.test(JSON.stringify(passport)) || passport.private_key != null) {
      throw new VerifyInputError('passport contains a private key — pass only the public passport.');
    }
    if (!passport.public_key) throw new VerifyInputError('passport has no public_key');
    if (!pem) pem = passport.public_key;
  }
  if (!pem) throw new VerifyInputError('no public key — pass a public key or a public passport');
  const previousKeys = [];
  for (const k of [...(opts.previousKeys || []), ...((passport && passport.previous_public_keys) || [])]) {
    const keyPem = typeof k === 'string' ? k : k && k.public_key;
    if (typeof keyPem !== 'string') continue;
    if (/PRIVATE KEY/i.test(keyPem)) throw new VerifyInputError('previous keys contain a private key.');
    if (!previousKeys.includes(keyPem)) previousKeys.push(keyPem);
  }
  return { passport, pem, previousKeys };
}

function timer() {
  const start = process.hrtime.bigint();
  return () => Number(process.hrtime.bigint() - start) / 1e6;
}

// --- verifyReceipt (offline, no revocation list) -------------------------

// opts: { passport, mandate, previousKeys }
function verifyReceipt(receipt, publicKey, opts = {}) {
  const elapsed = timer();
  const { passport, pem, previousKeys } = resolveKeyInput(publicKey, opts);
  const mandate = opts.mandate != null ? Number(opts.mandate) : null;

  const fieldProblems = checkReceiptFields(receipt, passport);
  if (fieldProblems.length) {
    return {
      verdict: 'FAILED', reason: 'receipt_integrity', receipt_id: (receipt && receipt.id) || null,
      detail: `Receipt fields are inconsistent: ${fieldProblems.join('; ')}`,
      checks: { receipt_integrity: false }, elapsed_ms: elapsed(),
    };
  }

  if (passport) {
    const candidate = { ...passport, public_key: pem };
    if (mandate != null) candidate.mandate_max_amount = mandate;
    const result = serverVerify.verifyReceipt({ passport: candidate, receipt, previousKeys });
    result.receipt_id = receipt.id;
    return result;
  }

  // Bare public key: check the stored payload, then try each key.
  const checks = { receipt_integrity: false, signature: false, mandate: false, expiry: null };
  if (cryptoLib.sha256Hex(receipt.payload) !== receipt.hash) {
    return {
      verdict: 'FAILED', reason: 'receipt_integrity', receipt_id: receipt.id,
      detail: 'Receipt hash does not match SHA-256 of the stored payload — the receipt was changed after signing.',
      checks, elapsed_ms: elapsed(),
    };
  }
  // The signed payload must also agree with the receipt's visible fields
  // (holder/agent are unknown without a passport, so check prefix+suffix):
  // otherwise someone could keep the signed payload and edit the amount.
  const prefix = `${receipt.id}|${receipt.passport_id}|`;
  const suffix = `|${receipt.action}|${receipt.merchant}|${String(receipt.amount)}|${receipt.currency}|${receipt.scope}` +
    (receipt.booking_ref ? `|${receipt.booking_ref}` : '');
  if (!receipt.payload.startsWith(prefix) || !receipt.payload.endsWith(suffix)) {
    return {
      verdict: 'FAILED', reason: 'receipt_integrity', receipt_id: receipt.id,
      detail: 'Receipt fields (id, passport, action, merchant, amount, currency, scope) do not match the signed payload — the receipt was changed after signing.',
      checks, elapsed_ms: elapsed(),
    };
  }
  checks.receipt_integrity = true;
  const candidates = [{ pem, label: 'current' }];
  for (const prev of previousKeys) {
    if (prev !== pem) candidates.push({ pem: prev, label: cryptoLib.fingerprint(prev) });
  }
  const matched = candidates.find((c) => cryptoLib.verifySignature(c.pem, receipt.payload, receipt.signature)) || null;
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
      '. Expiry could not be checked — no passport was supplied.',
    checks, elapsed_ms: elapsed(),
  };
}

// --- Revocation lists ----------------------------------------------------

// Signature + format check, plus optional issuer pinning. The list embeds
// its own public key, so without a pin anyone could mint a self-signed
// "empty" list; pin the issuer key (opts.issuerPublicKey) in production.
function checkRevocationList(list, { issuerPublicKey, now = Date.now(), clockSkewMs = DEFAULT_CLOCK_SKEW_MS } = {}) {
  // Pin first: a list from the wrong signer is rejected as such, whatever
  // its payload looks like.
  if (issuerPublicKey && list && typeof list.public_key === 'string') {
    const pinned = normalisePublicKey(issuerPublicKey);
    if (!pinned || pinned.trim() !== list.public_key.trim()) {
      return { valid: false, reason: 'revocation_list_integrity', detail: 'Revocation list is signed by a key other than the pinned issuer key.' };
    }
  }
  const sig = verifyRevocationList(list, cryptoLib);
  if (!sig.valid) return sig;
  const issuedMs = Date.parse(list.issued_at);
  if (!Number.isFinite(issuedMs)) {
    return { valid: false, reason: 'revocation_list_integrity', detail: 'Revocation list issued_at is not a valid timestamp.' };
  }
  if (issuedMs - now > clockSkewMs) {
    return { valid: false, reason: 'revocation_list_integrity', detail: `Revocation list issued_at ${list.issued_at} is in the future.` };
  }
  return { valid: true, issued_ms: issuedMs };
}

// Fetches, verifies and caches GET /api/revocations. In-memory always;
// on disk too when cacheFile is set (re-verified on load — the disk is
// not trusted). Never replaces a cached list with an older one (rollback
// protection). Network failure keeps the last good list.
class RevocationCache {
  constructor({
    url, fetch: fetchImpl = globalThis.fetch, cacheFile = null, issuerPublicKey = null,
    maxAgeMs = DEFAULT_MAX_AGE_MS, now = () => Date.now(), timeoutMs = 5000,
  } = {}) {
    this.url = url ? (/\/api\/revocations\/?$/.test(url) ? url : `${url.replace(/\/+$/, '')}/api/revocations`) : null;
    this.fetchImpl = fetchImpl;
    this.cacheFile = cacheFile;
    this.issuerPublicKey = issuerPublicKey;
    this.maxAgeMs = maxAgeMs;
    this.now = now;
    this.timeoutMs = timeoutMs;
    this.list = null;
    this.fetchedAt = null;
    this.lastError = null;
    this.maxSequenceSeen = null;
    if (cacheFile) this._loadFromDisk();
  }

  _loadFromDisk() {
    try {
      const stored = JSON.parse(fs.readFileSync(this.cacheFile, 'utf8'));
      const list = stored && stored.list;
      if (checkRevocationList(list, { issuerPublicKey: this.issuerPublicKey, now: this.now() }).valid) {
        this.list = list;
        this.fetchedAt = stored.fetched_at || null;
        this._noteSequence(list);
      }
    } catch { /* missing or corrupt cache — start empty */ }
  }

  _saveToDisk() {
    if (!this.cacheFile) return;
    const tmp = `${this.cacheFile}.${process.pid}.tmp`;
    fs.mkdirSync(path.dirname(this.cacheFile), { recursive: true });
    fs.writeFileSync(tmp, JSON.stringify({ fetched_at: this.fetchedAt, list: this.list }));
    fs.renameSync(tmp, this.cacheFile); // atomic replace
  }

  // Age in ms from the signed issued_at; Infinity when nothing is cached.
  ageMs() {
    if (!this.list) return Infinity;
    return this.now() - Date.parse(this.list.issued_at);
  }

  isStale() {
    return this.ageMs() > this.maxAgeMs;
  }

  _noteSequence(list) {
    const seq = revocationSequence(list);
    if (seq != null && (this.maxSequenceSeen == null || seq > this.maxSequenceSeen)) this.maxSequenceSeen = seq;
  }

  // Highest revocation sequence this cache has seen in a valid signed
  // list (null if none, or only legacy /1 lists). The cache never holds a
  // list below this watermark.
  latestSequence() {
    return this.maxSequenceSeen;
  }

  // Accept a list obtained some other way (e.g. an export bundle).
  // Returns the check result; only valid, newer lists replace the cache.
  ingest(list) {
    const check = checkRevocationList(list, { issuerPublicKey: this.issuerPublicKey, now: this.now() });
    if (!check.valid) return check;
    this._noteSequence(list);
    if (this.list && Date.parse(this.list.issued_at) > check.issued_ms) {
      return { valid: true, kept_newer: true };
    }
    // Sequence rollback: a validly signed list that knows about fewer
    // revocations than the one we hold (server restored from an old
    // backup, or a lagging edge) never replaces it, however new it looks.
    const heldSeq = revocationSequence(this.list);
    const newSeq = revocationSequence(list);
    if (heldSeq != null && (newSeq == null || newSeq < heldSeq)) {
      return { valid: true, kept_newer: true, sequence_regressed: true };
    }
    this.list = list;
    this.fetchedAt = new Date(this.now()).toISOString();
    this._saveToDisk();
    return { valid: true };
  }

  // Fetch a fresh list. Resolves { ok, reason?, detail? }; never throws.
  async refresh() {
    if (!this.url || !this.fetchImpl) {
      this.lastError = { reason: 'revocation_list_unavailable', detail: 'No revocation list URL / fetch configured.' };
      return { ok: false, ...this.lastError };
    }
    let body;
    try {
      const res = await this.fetchImpl(this.url, { signal: AbortSignal.timeout(this.timeoutMs) });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      body = await res.json();
    } catch (err) {
      this.lastError = { reason: 'revocation_list_unavailable', detail: `Fetching ${this.url} failed: ${err.message}` };
      return { ok: false, ...this.lastError };
    }
    const check = this.ingest(body);
    if (!check.valid) {
      this.lastError = { reason: check.reason, detail: check.detail };
      return { ok: false, ...this.lastError };
    }
    this.lastError = null;
    return { ok: true };
  }

  // Current list, refreshing first if stale (or forced). Never throws.
  async get({ forceRefresh = false } = {}) {
    let refresh = null;
    if (forceRefresh || this.isStale()) refresh = await this.refresh();
    return { list: this.list, stale: this.isStale(), age_ms: this.ageMs(), sequence: revocationSequence(this.list), refresh };
  }
}

function createRevocationCache(opts) {
  return new RevocationCache(opts);
}

// --- verifyReceiptWithRevocations ----------------------------------------

// `revocationSource` is a signed list object, or a RevocationCache (which
// can re-fetch), or null (no list at all — treated as infinitely stale).
// opts (in addition to verifyReceipt's):
//   maxAgeMs          freshness bound (default 15 min)
//   highValueCents    value-tier threshold (default 10000 = $100)
//   issuerPublicKey   pin the revocation-list signer
//   now               ms timestamp, for tests / deterministic replays
async function verifyReceiptWithRevocations(receipt, publicKey, revocationSource, opts = {}) {
  const elapsed = timer();
  const isCache = revocationSource instanceof RevocationCache;
  const now = opts.now != null ? Number(opts.now) : (isCache ? revocationSource.now() : Date.now());
  const maxAgeMs = opts.maxAgeMs != null ? opts.maxAgeMs : (isCache ? revocationSource.maxAgeMs : DEFAULT_MAX_AGE_MS);
  const highValueCents = opts.highValueCents != null ? opts.highValueCents : DEFAULT_HIGH_VALUE_CENTS;
  const issuerPublicKey = opts.issuerPublicKey || (isCache ? revocationSource.issuerPublicKey : null);
  const amountCents = receiptAmountCents(receipt);
  // Unknown amount → treat as high value (fail closed).
  const highValue = !Number.isFinite(amountCents) || amountCents >= highValueCents;

  // 1. The list itself: integrity first — a tampered list fails everything.
  let list = isCache ? revocationSource.list : revocationSource;
  if (list) {
    const check = checkRevocationList(list, { issuerPublicKey, now });
    if (!check.valid) {
      return {
        verdict: 'FAILED', reason: check.reason, receipt_id: (receipt && receipt.id) || null,
        detail: check.detail, checks: { revocation_list_integrity: false }, revocation_sequence: null, elapsed_ms: elapsed(),
      };
    }
  }
  const ageOf = (l) => (l ? now - Date.parse(l.issued_at) : Infinity);

  // 2. High value + stale: re-fetch before deciding (cache only).
  let refreshError = null;
  if (highValue && ageOf(list) > maxAgeMs && isCache) {
    const r = await revocationSource.refresh();
    list = revocationSource.list;
    if (!r.ok) refreshError = r;
    if (r.reason === 'revocation_list_integrity') {
      return {
        verdict: 'FAILED', reason: r.reason, receipt_id: (receipt && receipt.id) || null,
        detail: r.detail, checks: { revocation_list_integrity: false }, revocation_sequence: null, elapsed_ms: elapsed(),
      };
    }
  }
  const ageMs = ageOf(list);
  const stale = ageMs > maxAgeMs;
  const freshness = {
    revocation_list_issued_at: list ? list.issued_at : null,
    revocation_list_age_ms: Number.isFinite(ageMs) ? ageMs : null,
    revocation_sequence: revocationSequence(list),
    stale_revocation_list: stale,
    value_tier: highValue ? 'high' : 'low',
  };

  // 3. The receipt itself (integrity, signature, mandate, expiry).
  const result = verifyReceipt(receipt, publicKey, opts);
  Object.assign(result, freshness);
  if (list) result.checks.revocation_list_integrity = true;
  if (result.verdict !== 'VERIFIED') {
    result.elapsed_ms = elapsed();
    return result;
  }

  // 4. On the list? Revoked is revoked, however old the list.
  const entry = list ? isRevokedInList(list, receipt.passport_id) : null;
  if (entry) {
    result.checks.revocation = false;
    return {
      ...result, verdict: 'FAILED', reason: 'revoked', verified_with_key: undefined,
      detail: `Passport ${receipt.passport_id} was revoked at ${entry.revoked_at} (signed revocation list, issued ${list.issued_at}).`,
      elapsed_ms: elapsed(),
    };
  }

  // 5. Freshness bound: high value fails closed, low value warns.
  if (stale && highValue) {
    result.checks.revocation = false;
    const why = refreshError ? ` Re-fetch failed: ${refreshError.detail}` : (isCache ? '' : ' No revocation cache to re-fetch from.');
    return {
      ...result, verdict: 'FAILED', reason: 'revocation_list_stale', verified_with_key: undefined,
      detail: (list
        ? `Revocation list issued ${list.issued_at} is older than ${Math.round(maxAgeMs / 60000)} min`
        : 'No revocation list is available') +
        ` and the amount (${amountCents} cents) is high value (>= ${highValueCents}); refusing to verify.${why}`,
      elapsed_ms: elapsed(),
    };
  }
  if (stale) {
    result.warning = list
      ? `Revocation list is stale (issued ${list.issued_at}); low-value receipt verified anyway per policy.`
      : 'No revocation list available; low-value receipt verified without a revocation check per policy.';
  }
  result.elapsed_ms = elapsed();
  return result;
}

module.exports = {
  verifyReceipt,
  verifyReceiptWithRevocations,
  createRevocationCache,
  RevocationCache,
  checkRevocationList,
  revocationSequence,
  normalisePublicKey,
  checkReceiptFields,
  receiptAmountCents,
  VerifyInputError,
  REVOCATION_FORMAT,
  DEFAULT_MAX_AGE_MS,
  DEFAULT_HIGH_VALUE_CENTS,
};

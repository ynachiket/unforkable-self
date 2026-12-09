'use strict';
const crypto = require('node:crypto');
const express = require('express');
const path = require('node:path');
const cryptoLib = require('./crypto');
const { openDb, publicPassport } = require('./db');
const { seed } = require('./seed');
const { verifyPassport, verifyReceipt } = require('./verify');
const { createRateLimiter, createPerPassportRateLimiter, createSqliteStore } = require('./rateLimit');
const { requireApiKey, isAuthEnabled } = require('./auth');
const { validateReceiptBody, validateVerifyBody, validatePassportBody, validateRenewBody } = require('./validate');
const { logAttempt, listAttempts } = require('./audit');
const { buildRevocationList, recordRevocation, revocationStatus } = require('./revocations');
const { listPreviousKeys, rotatePassportKey } = require('./keys');
const { buildWebhookPayload, deliverWebhook } = require('./webhooks');
const { createKeyStoreFromEnv } = require('./keystore');
const idempotency = require('./idempotency');
const { assertSafeStartup } = require('./runtime');
const { checkReadiness } = require('./health');
const sloMetrics = require('./metrics');

const PORT = process.env.PORT || 3000;
// Demo signing is OFF by default. Set DEMO_SIGNING=1 only for a local
// demo/tamper test — never in production. Keys must live on the holder's device.
const DEMO_SIGNING = process.env.DEMO_SIGNING === '1';
// Startup safety + region identity (PRODUCTION.md step 5): refuses
// DEMO_SIGNING=1 when NODE_ENV=production, and resolves REGION /
// INSTANCE_ID (see src/runtime.js). Fails loudly, before touching the DB.
let runtime;
try {
  runtime = assertSafeStartup(process.env);
} catch (err) {
  console.error(`FATAL: startup config: ${err.message}`);
  if (require.main === module) process.exit(1);
  throw err;
}
const db = openDb();
// Issuer key custody (PRODUCTION.md step 3). Fails loudly at startup if
// an issuer key is configured but unreadable, if none is configured, or
// if demo custody is requested in production — never a silent fallback.
let keyStore;
try {
  keyStore = createKeyStoreFromEnv({ db, cryptoLib });
} catch (err) {
  console.error(`FATAL: issuer key custody: ${err.message}`);
  if (require.main === module) process.exit(1);
  throw err;
}
const seeded = seed(db, cryptoLib);
if (seeded.length) console.log(`Seeded personas: ${seeded.join(', ')}`);

// SLO metrics + verify load shedding (PRODUCTION.md step 6, src/metrics.js).
// MAX_CONCURRENT_VERIFY (default 50) caps in-flight POST /api/verify per
// process; over it → 503 load_shedding + Retry-After. A malformed value
// fails startup rather than silently becoming the default.
let metrics;
let verifyGate;
try {
  metrics = sloMetrics.createMetrics({
    maxConcurrentVerify: sloMetrics.positiveIntFromEnv(process.env, 'MAX_CONCURRENT_VERIFY', sloMetrics.DEFAULT_MAX_CONCURRENT_VERIFY),
  });
  verifyGate = sloMetrics.createVerifyGate({
    metrics,
    retryAfterSeconds: sloMetrics.positiveIntFromEnv(process.env, 'LOAD_SHED_RETRY_AFTER_SECONDS', sloMetrics.DEFAULT_RETRY_AFTER_SECONDS),
  });
} catch (err) {
  console.error(`FATAL: load shedding config: ${err.message}`);
  if (require.main === module) process.exit(1);
  throw err;
}

const app = express();
// The verify gate runs before body parsing, auth and the rate limiters:
// in-flight counting starts at arrival, and a shed request costs almost
// nothing and consumes no per-IP / per-passport budget.
app.use(verifyGate);
app.use(express.json({ limit: '64kb' }));
// Malformed JSON -> clear 400, not a crash / HTML error page.
app.use((err, req, res, next) => {
  if (err && err.type === 'entity.parse.failed') {
    return res.status(400).json({ error: 'invalid_json', detail: 'Request body is not valid JSON.' });
  }
  // Client hung up mid-body: nobody is listening, nothing to log or send.
  if (err && err.type === 'request.aborted') return res.end();
  return next(err);
});
app.use(express.static(path.join(__dirname, '..', 'public')));

// Rate limits: 60/min per IP per endpoint by default.
// Override in tests / deploys with RATE_LIMIT_MAX / RATE_LIMIT_WINDOW_MS.
// Plus a per-passport cap (default 10/min, shared across receipt creation
// and verify attempts for that passport) — PER_PASSPORT_RATE_LIMIT_MAX /
// PER_PASSPORT_RATE_LIMIT_WINDOW_MS. A 429 from either carries a `scope`
// field: 'global' or 'per_passport'.
// Multi-instance (step 5): per-IP counters are per-process by design
// (edge concern; up to N x the limit across N instances); per-passport
// counters live in SQLite so all instances share one limit.
const verifyLimiter = createRateLimiter();
const receiptsLimiter = createRateLimiter();
const rotateLimiter = createRateLimiter();
const perPassportLimiter = createPerPassportRateLimiter({ store: createSqliteStore(db) });

function getPassport(id) {
  return db.prepare('SELECT * FROM passports WHERE id = ?').get(id);
}

// Enrich a public passport with mandate spend/remaining, revocation
// status, and key-rotation history, so the frontend can show them
// without a second call. previous_public_keys are public keys only —
// the private keys of retired keys are never exposed.
function enrichPassport(row) {
  if (!row) return null;
  const pub = publicPassport(row);
  const spent = db.prepare('SELECT COALESCE(SUM(amount), 0) AS s FROM receipts WHERE passport_id = ?').get(row.id).s;
  pub.mandate_spent = Number(spent) || 0;
  pub.mandate_remaining = pub.mandate_max_amount != null
    ? Math.max(0, pub.mandate_max_amount - pub.mandate_spent)
    : null;
  pub.revoked = !!row.revoked_at;
  const previous = listPreviousKeys(db, row.id);
  pub.previous_public_keys = previous.map((k) => k.public_key);
  pub.key_rotation_count = previous.length;
  pub.key_rotated_at = row.key_rotated_at || null;
  return pub;
}

// --- Health (liveness) + readiness ---
// /api/health is LIVENESS: 200 whenever the process answers. DB counts
// are best-effort (null + db: 'unavailable' if the DB is down) — a DB
// outage must not get a healthy process killed. Route traffic on
// /api/ready instead. See src/health.js.
app.get('/api/health', (req, res) => {
  let counts;
  try {
    counts = {
      db: 'ok',
      passports: db.prepare('SELECT COUNT(*) AS n FROM passports').get().n,
      receipts: db.prepare('SELECT COUNT(*) AS n FROM receipts').get().n,
      audit_attempts: db.prepare('SELECT COUNT(*) AS n FROM verify_attempts').get().n,
    };
  } catch {
    counts = { db: 'unavailable', passports: null, receipts: null, audit_attempts: null };
  }
  let keyCustody;
  try { keyCustody = keyStore.describe(); } catch { keyCustody = { kind: keyStore.kind, error: 'unavailable' }; }
  res.json({
    ok: true, status: 'live', service: 'unforkable-self', region: runtime.region, instance_id: runtime.instance_id,
    ...counts, demo_signing: DEMO_SIGNING, auth_enabled: isAuthEnabled(), key_custody: keyCustody,
    uptime_seconds: Math.round(process.uptime()), time: new Date().toISOString(),
  });
});

// READINESS: 200 only when the DB is reachable, the issuer keystore can
// sign, and the revocation list can be built + signed + verified; 503
// otherwise. Per-check breakdown in `checks`.
app.get('/api/ready', (req, res) => {
  const { ready, checks } = checkReadiness({ db, keyStore, cryptoLib });
  res.set('Cache-Control', 'no-store');
  res.status(ready ? 200 : 503).json({
    ready, status: ready ? 'ready' : 'not_ready', service: 'unforkable-self',
    region: runtime.region, instance_id: runtime.instance_id, checks, time: new Date().toISOString(),
  });
});

// --- SLO metrics (PRODUCTION.md step 6, docs/SLOS.md) ---
// Prometheus text format, per instance. Verify latency histogram, outcome
// counters + error rate, shed count, in-flight, revocation lag, uptime.
// Public like /api/health: counts and timings only, no identifiers.
app.get('/api/metrics', (req, res) => {
  let revocation;
  try {
    revocation = revocationStatus(db, cryptoLib, { keyStore });
  } catch (err) {
    revocation = { error: err.code || 'unavailable' };
  }
  res.set('Content-Type', 'text/plain; version=0.0.4; charset=utf-8');
  res.set('Cache-Control', 'no-store');
  res.send(sloMetrics.renderMetrics(metrics, {
    region: runtime.region, instanceId: runtime.instance_id, uptimeSeconds: process.uptime(),
    revocation, maxLagSeconds: REVOCATION_MAX_LAG_SECONDS, // defined below; read at request time
  }));
});

// --- Audit trail ---
app.get('/api/audit', (req, res) => {
  // Entries carry prev_hash + entry_hash; `chain` reports the head so an
  // external party can witness it (scripts/verify-audit.js --expect-head).
  res.json(listAttempts(db, req.query.limit, req.query.after_id));
});

// --- Signed revocation list ---
// GET /api/revocations → { format, issued_at, sequence, entries, count, public_key, signature }
// Each entry: { sequence, passport_id, revoked_at, issued_at }; `sequence`
// on the list is the highest entry sequence (0 when empty) — the
// propagation watermark, covered by the signature.
// Ed25519-signed by the server issuer key, so an offline verifier can
// check it without trusting the server's word. A snapshot: only as fresh
// as issued_at — fetch a fresh list for high-value checks.
app.get('/api/revocations', (req, res) => {
  res.json(buildRevocationList(db, cryptoLib, { keyStore }));
});

// GET /api/revocations/status — propagation monitoring (PRODUCTION.md
// step 2). Latest sequence + its issued_at and age, and the propagation
// lag estimate (now - issued_at of the list the origin serves). Unsigned:
// it is for dashboards and alerts, not for verification decisions.
// within_bound compares lag to REVOCATION_MAX_LAG_SECONDS (default 15).
const REVOCATION_MAX_LAG_SECONDS = Number(process.env.REVOCATION_MAX_LAG_SECONDS) > 0
  ? Number(process.env.REVOCATION_MAX_LAG_SECONDS) : 15;
app.get('/api/revocations/status', (req, res) => {
  res.json(revocationStatus(db, cryptoLib, { maxLagSeconds: REVOCATION_MAX_LAG_SECONDS, keyStore }));
});

// --- Passports ---
// Default listing is the demo cohort only — alpha travellers are excluded
// unless explicitly requested: ?cohort=alpha for the sandbox travellers,
// ?cohort=all for everything. The frontend demo keeps showing the four
// personas either way.
app.get('/api/passports', (req, res) => {
  const cohort = req.query.cohort;
  let rows;
  if (cohort === 'alpha') {
    rows = db.prepare("SELECT * FROM passports WHERE cohort = 'alpha' ORDER BY passport_no").all();
  } else if (cohort === 'all') {
    rows = db.prepare('SELECT * FROM passports ORDER BY passport_no').all();
  } else {
    rows = db.prepare("SELECT * FROM passports WHERE cohort = 'demo' ORDER BY passport_no").all();
  }
  res.json(rows.map(enrichPassport));
});

app.get('/api/passports/:id', (req, res) => {
  const row = getPassport(req.params.id);
  if (!row) return res.status(404).json({ error: 'passport_not_found' });
  res.json(enrichPassport(row));
});

// Export bundle: everything a verifier (e.g. Nuitée) needs to check a
// passport offline — the public passport view, every receipt, and each
// receipt's verification status recomputed at export time. Read-only:
// exporting never bumps verified_count and never writes audit entries.
// The bundle carries signatures + hashes, so the verifier can re-check
// them independently against the passport's public key.
app.get('/api/passports/:id/export', (req, res) => {
  const row = getPassport(req.params.id);
  if (!row) return res.status(404).json({ error: 'passport_not_found' });
  const receipts = db.prepare('SELECT * FROM receipts WHERE passport_id = ? ORDER BY created_at DESC').all(row.id);
  // Receipts signed before a key rotation verify against the retired
  // key — the export's verification status must reflect that, and the
  // passport view above already carries previous_public_keys so an
  // offline verifier has the full key history.
  const previousKeys = listPreviousKeys(db, row.id);
  const entries = receipts.map((receipt) => ({
    ...receipt,
    verification: verifyReceipt({ passport: row, receipt, previousKeys }),
  }));
  const verified = entries.filter((e) => e.verification.verdict === 'VERIFIED').length;
  res.json({
    format: 'unforkable-self-export/2',
    exported_at: new Date().toISOString(),
    passport: enrichPassport(row),
    receipts: entries,
    // Signed revocation list at export time, so an offline verifier can
    // also know this passport was revoked — without calling the server.
    // A revocation that happens *after* export is not in this snapshot;
    // fetch GET /api/revocations fresh for high-value checks.
    revocations: buildRevocationList(db, cryptoLib, { keyStore }),
    summary: {
      receipt_count: entries.length,
      verified,
      failed: entries.length - verified,
      total_verified_count: entries.reduce((sum, e) => sum + (e.verified_count || 0), 0),
    },
  });
});

app.post('/api/passports', requireApiKey, (req, res) => {
  const v = validatePassportBody(req.body || {});
  if (!v.ok) return res.status(400).json({ error: v.error, detail: v.detail, field: v.field, type: v.type });
  const { holder, role, attestor, anchor_type, anchor_detail,
    mandate_max_amount, mandate_scope, mandate_detail, expires_days } = req.body;
  const { publicKeyPem, privateKeyPem } = cryptoLib.generateKeypair();
  const id = `p-${crypto.randomUUID().slice(0, 8)}`;
  const no = String(db.prepare('SELECT COUNT(*) AS n FROM passports').get().n + 1).padStart(3, '0');
  const now = new Date().toISOString();
  const expires = new Date(Date.now() + (Number(expires_days) || 365) * 24 * 3600 * 1000).toISOString();
  db.prepare(`INSERT INTO passports
    (id, passport_no, holder, role, attestor, anchor_type, anchor_detail,
     mandate_max_amount, mandate_scope, mandate_detail,
     public_key, private_key, fingerprint, expires_at, created_at)
    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(
    id, no, holder, role || '', attestor, anchor_type, anchor_detail || '',
    mandate_max_amount != null ? Number(mandate_max_amount) : null,
    mandate_scope, mandate_detail || '',
    publicKeyPem, privateKeyPem, cryptoLib.fingerprint(publicKeyPem), expires, now,
  );
  // Private keys are NEVER returned in any API response, including at
  // issuance. The server is the demo custodian; in production keys live
  // on the holder's device and the server only ever sees public keys.
  res.status(201).json(enrichPassport(getPassport(id)));
});

app.post('/api/passports/:id/revoke', requireApiKey, (req, res) => {
  const row = getPassport(req.params.id);
  if (!row) return res.status(404).json({ error: 'passport_not_found' });
  // Sequenced + idempotent: a repeat revoke keeps the original
  // revoked_at and sequence. revocation_sequence lets the caller watch
  // for that sequence to reach edges / caches.
  const rev = recordRevocation(db, req.params.id);
  res.json({ ...enrichPassport(getPassport(req.params.id)), revocation_sequence: Number(rev.sequence) });
});

// Renew a passport's expiry — extends from now, never shortens it.
// Revoked passports cannot be renewed; renewing is the way back from
// an expired (but not revoked) passport.
app.post('/api/passports/:id/renew', requireApiKey, (req, res) => {
  const row = getPassport(req.params.id);
  if (!row) return res.status(404).json({ error: 'passport_not_found' });
  if (row.revoked_at) return res.status(422).json({ error: 'revoked', detail: 'A revoked passport cannot be renewed. Issue a new one.' });
  const v = validateRenewBody(req.body || {});
  if (!v.ok) return res.status(400).json({ error: v.error, detail: v.detail });
  const { expires_days, expires_at } = req.body;
  const next = expires_at
    ? new Date(expires_at).toISOString()
    : new Date(Date.now() + Number(expires_days) * 24 * 3600 * 1000).toISOString();
  db.prepare('UPDATE passports SET expires_at = ? WHERE id = ?').run(next, req.params.id);
  res.json(enrichPassport(getPassport(req.params.id)));
});

// Rotate a passport's keypair — the recovery path for a lost device or
// a suspected key compromise. Generates a fresh Ed25519 keypair, retires
// the old public key into key history, and returns the public view with
// the new public key. The new private key is NEVER returned (same rule
// as issuance). Old receipts stay valid: they verify against the retired
// key. New receipts are signed with the new key only. An expired
// passport can rotate (rotation is not expiry — renew separately); a
// revoked passport cannot — revocation is final.
app.post('/api/passports/:id/rotate', requireApiKey, rotateLimiter, perPassportLimiter, (req, res) => {
  const row = getPassport(req.params.id);
  if (!row) return res.status(404).json({ error: 'passport_not_found' });
  if (row.revoked_at) {
    return res.status(409).json({
      error: 'revoked',
      detail: 'A revoked passport cannot rotate its key. Issue a new passport.',
    });
  }
  rotatePassportKey(db, row, cryptoLib);
  res.json(enrichPassport(getPassport(req.params.id)));
});

// Demo-only signing endpoint, gated behind DEMO_SIGNING=1 (default off).
// Remove in production — keys must live on the holder's device.
app.post('/api/passports/:id/sign', requireApiKey, (req, res) => {
  if (!DEMO_SIGNING) {
    return res.status(403).json({
      error: 'demo_signing_disabled',
      detail: 'Demo signing is off. Set DEMO_SIGNING=1 for a local demo only; never in production.',
    });
  }
  const row = getPassport(req.params.id);
  if (!row) return res.status(404).json({ error: 'passport_not_found' });
  const { payload } = req.body || {};
  if (typeof payload !== 'string' || !payload) return res.status(400).json({ error: 'missing_fields', detail: 'payload (string) is required' });
  res.json({ passport_id: row.id, payload, signature: cryptoLib.signPayload(row.private_key, payload) });
});

// --- Receipts (AP2-style) ---
app.post('/api/receipts', requireApiKey, receiptsLimiter, perPassportLimiter, (req, res) => {
  const v = validateReceiptBody(req.body || {});
  if (!v.ok) return res.status(400).json({ error: v.error, detail: v.detail, field: v.field, type: v.type });
  const { passport_id, action, instruction, merchant, amount, currency, scope, booking_ref, callback_url } = req.body;
  // Idempotency (PRODUCTION.md step 4): same key + same request → the
  // original receipt, nothing re-signed or re-charged; same key + a
  // different request → 409. Checked before any mandate/state check so a
  // retry still returns the original even if the mandate is now spent.
  const ik = idempotency.extractIdempotencyKey(req);
  if (!ik.ok) return res.status(400).json({ error: ik.error, detail: ik.detail });
  const idemScope = idempotency.callerScope(req);
  const reqHash = ik.key ? idempotency.requestHash(req.body) : null;
  if (ik.key) {
    idempotency.purgeExpired(db);
    const prior = idempotency.lookup(db, idemScope, ik.key);
    if (prior) {
      if (prior.request_hash !== reqHash) {
        return res.status(409).json({
          error: 'idempotency_key_conflict',
          detail: 'This idempotency key was already used for a different request. Use a new key for a new receipt.',
          receipt_id: prior.receipt_id,
        });
      }
      const original = db.prepare('SELECT * FROM receipts WHERE id = ?').get(prior.receipt_id);
      if (original) {
        res.set('Idempotent-Replayed', 'true');
        return res.status(200).json(original);
      }
    }
  }
  const passport = getPassport(passport_id);
  if (!passport) return res.status(404).json({ error: 'passport_not_found' });
  // Mandate check before signing anything.
  if (passport.mandate_max_amount != null && Number(amount) > passport.mandate_max_amount) {
    return res.status(422).json({ error: 'mandate_exceeded', detail: `Amount ${amount} exceeds mandate max ${passport.mandate_max_amount}` });
  }
  if (passport.revoked_at) return res.status(422).json({ error: 'revoked', detail: 'Passport is revoked' });
  if (new Date(passport.expires_at) <= new Date()) return res.status(422).json({ error: 'expired', detail: 'Passport is expired' });

  // Random suffix: two receipts in the same millisecond must not collide.
  const id = `RCP-${passport.passport_no}-${Date.now().toString(36).toUpperCase()}-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;
  const payload = cryptoLib.canonicalPayload({
    receipt_id: id, passport_id: passport.id, holder: passport.holder,
    agent: passport.attestor, instruction: instruction || '', action,
    merchant, amount: Number(amount), currency: currency || 'USD',
    scope: scope || passport.mandate_scope, booking_ref: booking_ref || undefined,
  });
  const hash = cryptoLib.sha256Hex(payload);
  const signature = cryptoLib.signPayload(passport.private_key, payload);
  const now = new Date().toISOString();
  // Receipt row + idempotency key commit together: a crash can't leave a
  // receipt without its key (which would let a retry create a second one).
  db.exec('BEGIN IMMEDIATE');
  try {
    db.prepare(`INSERT INTO receipts
      (id, passport_id, action, booking_ref, instruction, merchant, amount, currency, scope, payload, hash, signature, created_at)
      VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(
      id, passport.id, action, booking_ref || null, instruction || '', merchant, Number(amount), currency || 'USD',
      scope || passport.mandate_scope, payload, hash, signature, now,
    );
    if (ik.key) idempotency.record(db, { scope: idemScope, key: ik.key, hash: reqHash, receiptId: id });
    db.exec('COMMIT');
  } catch (err) {
    try { db.exec('ROLLBACK'); } catch { /* already rolled back */ }
    if (/UNIQUE|PRIMARY KEY/i.test(err.message)) {
      // Duplicate receipt IDs are rejected, never overwritten.
      return res.status(409).json({ error: 'duplicate_receipt_id', detail: 'A receipt with this id already exists; retry the request.' });
    }
    throw err;
  }
  const receipt = db.prepare('SELECT * FROM receipts WHERE id = ?').get(id);
  // Webhook (optional): POST the signed receipt to callback_url, fire
  // and forget — a slow/down callback must never fail or delay receipt
  // creation. The payload carries no private keys or API keys; its
  // authenticity is the receipt's own Ed25519 signature, verifiable
  // against the passport public_key included in the payload.
  if (callback_url) {
    const verification = verifyReceipt({ passport, receipt, previousKeys: listPreviousKeys(db, passport.id) });
    deliverWebhook(callback_url, buildWebhookPayload({ receipt, passport, verification })).catch(() => {});
  }
  res.status(201).json(receipt);
});

app.get('/api/receipts/:id', (req, res) => {
  const row = db.prepare('SELECT * FROM receipts WHERE id = ?').get(req.params.id);
  if (!row) return res.status(404).json({ error: 'receipt_not_found' });
  res.json(row);
});

app.get('/api/receipts', (req, res) => {
  const rows = req.query.passport_id
    ? db.prepare('SELECT * FROM receipts WHERE passport_id = ? ORDER BY created_at DESC').all(req.query.passport_id)
    : db.prepare('SELECT * FROM receipts ORDER BY created_at DESC LIMIT 100').all();
  res.json(rows);
});

// --- Verify ---
// Body options:
//   { passport_id, receipt_id, amount?, action? }  — verify a stored receipt (tamper test: pass a different amount)
//   { passport_id, payload, signature, amount?, action? } — verify a raw signed payload
app.post('/api/verify', requireApiKey, verifyLimiter, perPassportLimiter, (req, res) => {
  const v = validateVerifyBody(req.body || {});
  if (!v.ok) {
    const status = v.error === 'missing_fields' && !req.body?.passport_id ? 400 : 400;
    // Keep the original missing-passport_id shape (400 missing_fields).
    return res.status(status).json({ error: v.error, detail: v.detail, field: v.field, type: v.type });
  }
  const { passport_id, receipt_id, payload, signature, amount, action } = req.body;
  const passport = getPassport(passport_id);
  // Record the attempt in the audit trail, then return it.
  // A successful receipt verification also bumps that receipt's
  // verified_count — the tamper test (FAILED) must not.
  const record = (result, status = 200) => {
    res.locals.verifyVerdict = result.verdict; // for SLO outcome metrics
    logAttempt(db, {
      passport_id, receipt_id: receipt_id || null,
      verdict: result.verdict, reason: result.reason || null,
      elapsed_ms: result.elapsed_ms,
      region: runtime.region, instance_id: runtime.instance_id,
    });
    if (result.verdict === 'VERIFIED' && receipt_id) {
      db.prepare('UPDATE receipts SET verified_count = verified_count + 1 WHERE id = ?').run(receipt_id);
    }
    return res.status(status).json(result);
  };
  if (!passport) {
    return record({ verdict: 'FAILED', reason: 'passport_not_found', detail: 'No passport with that id.', checks: { passport_exists: false }, elapsed_ms: 0 }, 404);
  }

  if (receipt_id) {
    const receipt = db.prepare('SELECT * FROM receipts WHERE id = ? AND passport_id = ?').get(receipt_id, passport_id);
    if (!receipt) {
      return record({ verdict: 'FAILED', reason: 'receipt_not_found', detail: 'No receipt with that id for this passport.', elapsed_ms: 0 }, 404);
    }
    // Receipts signed before a key rotation verify against the retired key.
    return record(verifyReceipt({ passport, receipt, amount, action, previousKeys: listPreviousKeys(db, passport_id) }));
  }
  return record(verifyPassport({ passport, payload, signature, amount, action, previousKeys: listPreviousKeys(db, passport_id) }));
});

app.get('/api/docs', (req, res) => res.redirect('/docs/API.md'));

if (require.main === module) {
  if (!isAuthEnabled()) {
    console.log('WARNING: API_KEYS is not set — POST /api/* routes are open (local/demo mode). Set API_KEYS before any public deploy.');
  }
  const server = app.listen(PORT, () => console.log(`Unforkable Self listening on http://localhost:${server.address().port} (region=${runtime.region}, instance_id=${runtime.instance_id}, demo_signing=${DEMO_SIGNING}, auth_enabled=${isAuthEnabled()}, key_custody=${keyStore.kind}${keyStore.demo ? ' DEMO' : ''})`));
}
module.exports = { app, db, keyStore, runtime, metrics, DEMO_SIGNING, isAuthEnabled };

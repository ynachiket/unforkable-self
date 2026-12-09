'use strict';
// Fixed-window rate limiters — no new dependencies.
//
// Two limiters, two storage choices (PRODUCTION.md step 5, statelessness):
//
// 1. Per-IP limiter (createRateLimiter): one per route, keyed by client
//    IP + route. Config: RATE_LIMIT_MAX (default 60),
//    RATE_LIMIT_WINDOW_MS (default 60000).
//    Storage: PER-PROCESS (in memory) by design. It is a cheap flood
//    guard on the hot path; with N instances behind a balancer the
//    effective ceiling is up to N x RATE_LIMIT_MAX per IP. That is a
//    documented limitation, not a bug: per-IP limiting belongs at the
//    edge / load balancer in a multi-instance deploy. Pass
//    { store: createSqliteStore(db) } to make it shared if needed.
//
// 2. Per-passport limiter (createPerPassportRateLimiter): a second,
//    independent cap keyed on the passport_id, shared across receipt
//    creation, verify attempts and key rotation — so one passport can't
//    hammer the API even from many IPs, and a busy passport can't starve
//    the others. Config: PER_PASSPORT_RATE_LIMIT_MAX (default 10),
//    PER_PASSPORT_RATE_LIMIT_WINDOW_MS (default 60000).
//    Storage: SHARED — the server passes a SQLite store, so every
//    instance on the same DB enforces ONE limit per passport. This is a
//    mandate/abuse control, so N x overshoot is not acceptable.
//
// A store implements hit(key, now, windowMs) -> { count, windowStart }:
// atomically count one hit in key's current fixed window.

const { isSafeIdentifier } = require('./validate');

function createMemoryStore() {
  const hits = new Map(); // key -> { count, windowStart }
  return {
    kind: 'memory',
    hit(key, now, windowMs) {
      const entry = hits.get(key);
      if (!entry || now - entry.windowStart >= windowMs) {
        const fresh = { count: 1, windowStart: now };
        hits.set(key, fresh);
        return { ...fresh };
      }
      entry.count += 1;
      return { ...entry };
    },
    reset() { hits.clear(); },
  };
}

// SQLite-backed store (table rate_limits, created in src/db.js). One
// UPSERT statement per hit: SQLite runs it atomically under the write
// lock, so two instances can't both read count=N and write N+1. In the
// UPDATE branch every right-hand side sees the OLD row, so the window
// test is consistent across both columns. Expired buckets are pruned
// opportunistically (about every 256 hits per process).
function createSqliteStore(db) {
  const upsert = db.prepare(`
    INSERT INTO rate_limits (bucket, window_start, count) VALUES (:bucket, :now, 1)
    ON CONFLICT(bucket) DO UPDATE SET
      count = CASE WHEN :now - window_start >= :window THEN 1 ELSE count + 1 END,
      window_start = CASE WHEN :now - window_start >= :window THEN :now ELSE window_start END
    RETURNING count, window_start`);
  const prune = db.prepare('DELETE FROM rate_limits WHERE window_start < ?');
  let calls = 0;
  return {
    kind: 'sqlite',
    hit(key, now, windowMs) {
      if ((++calls & 0xff) === 0) {
        // Keep buckets for an hour or two windows, whichever is longer:
        // the prune is shared by limiters with different windows.
        try { prune.run(now - Math.max(2 * windowMs, 3600000)); } catch { /* best effort */ }
      }
      const row = upsert.get({ bucket: key, now, window: windowMs });
      return { count: Number(row.count), windowStart: Number(row.window_start) };
    },
    reset() { db.exec('DELETE FROM rate_limits'); },
  };
}

// Shared fixed-window check: sets X-RateLimit-* headers, 429 on overflow.
function applyLimit(res, { store, key, limit, windowMs, reject }) {
  const now = Date.now();
  const { count, windowStart } = store.hit(key, now, windowMs);
  res.setHeader('X-RateLimit-Limit', String(limit));
  res.setHeader('X-RateLimit-Remaining', String(Math.max(0, limit - count)));
  if (count > limit) {
    const retryAfter = Math.max(1, Math.ceil((windowMs - (now - windowStart)) / 1000));
    res.setHeader('Retry-After', String(retryAfter));
    reject(retryAfter);
    return false;
  }
  return true;
}

function createRateLimiter({ windowMs, max, store } = {}) {
  const window = Number(windowMs ?? process.env.RATE_LIMIT_WINDOW_MS ?? 60000);
  const limit = Number(max ?? process.env.RATE_LIMIT_MAX ?? 60);
  const backing = store || createMemoryStore();
  function middleware(req, res, next) {
    const ok = applyLimit(res, {
      store: backing,
      key: `ip:${req.ip || 'unknown'}:${req.path}`,
      limit,
      windowMs: window,
      reject: (retryAfter) => res.status(429).json({
        error: 'rate_limited',
        scope: 'global',
        detail: `Too many requests — limit is ${limit} per ${Math.round(window / 1000)}s for this endpoint.`,
        retry_after_seconds: retryAfter,
      }),
    });
    if (ok) next();
  }
  middleware._reset = () => backing.reset();
  middleware._limit = limit;
  middleware._store = backing.kind;
  return middleware;
}

// Per-passport limiter: requests without a passport_id in the body pass
// through untouched — input validation (400) handles those downstream.
// Routes that carry the passport in the URL instead (e.g. POST
// /api/passports/:id/rotate) are keyed on req.params.id. A 429 here
// carries scope: 'per_passport' so callers can tell it apart from the
// per-IP limiter.
function createPerPassportRateLimiter({ windowMs, max, store } = {}) {
  const window = Number(windowMs ?? process.env.PER_PASSPORT_RATE_LIMIT_WINDOW_MS ?? 60000);
  const limit = Number(max ?? process.env.PER_PASSPORT_RATE_LIMIT_MAX ?? 10);
  const backing = store || createMemoryStore();
  function middleware(req, res, next) {
    const passportId = (req.body && typeof req.body.passport_id === 'string' ? req.body.passport_id : null)
      || (req.params && typeof req.params.id === 'string' ? req.params.id : null);
    if (!passportId) return next();
    // Data minimization (step 7): the bucket key is persisted (rate_limits
    // table), so only ids that validation would accept become buckets. A
    // card number / email sent as passport_id passes through to the
    // validator's 400 (or the route's 404) and is never stored.
    if (!isSafeIdentifier(passportId)) return next();
    const ok = applyLimit(res, {
      store: backing,
      key: `passport:${passportId}`,
      limit,
      windowMs: window,
      reject: (retryAfter) => res.status(429).json({
        error: 'rate_limited',
        scope: 'per_passport',
        passport_id: passportId,
        detail: `Too many requests for passport ${passportId} — limit is ${limit} per ${Math.round(window / 1000)}s across receipt creation, verify attempts and key rotation.`,
        retry_after_seconds: retryAfter,
      }),
    });
    if (ok) next();
    return undefined;
  }
  middleware._reset = () => backing.reset();
  middleware._limit = limit;
  middleware._store = backing.kind;
  return middleware;
}

module.exports = { createRateLimiter, createPerPassportRateLimiter, createMemoryStore, createSqliteStore };

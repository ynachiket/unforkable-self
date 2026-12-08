'use strict';
// In-memory fixed-window rate limiter — no new dependencies.
// One limiter per route; keyed by client IP + route.
// Config via env: RATE_LIMIT_MAX (default 60), RATE_LIMIT_WINDOW_MS (default 60000).
//
// Per-passport limiter (below): a second, independent cap keyed on the
// passport_id in the request body, shared across receipt creation and
// verify attempts for that passport — so one passport can't hammer the
// API even from many IPs, and a busy passport can't starve the others.
// Config via env: PER_PASSPORT_RATE_LIMIT_MAX (default 10),
// PER_PASSPORT_RATE_LIMIT_WINDOW_MS (default 60000).
function createRateLimiter({ windowMs, max } = {}) {
  const window = Number(windowMs ?? process.env.RATE_LIMIT_WINDOW_MS ?? 60000);
  const limit = Number(max ?? process.env.RATE_LIMIT_MAX ?? 60);
  const hits = new Map(); // key -> { count, windowStart }
  function middleware(req, res, next) {
    const key = `${req.ip || 'unknown'}:${req.path}`;
    const now = Date.now();
    const entry = hits.get(key);
    if (!entry || now - entry.windowStart >= window) {
      hits.set(key, { count: 1, windowStart: now });
      res.setHeader('X-RateLimit-Limit', String(limit));
      res.setHeader('X-RateLimit-Remaining', String(limit - 1));
      return next();
    }
    entry.count += 1;
    const remaining = Math.max(0, limit - entry.count);
    res.setHeader('X-RateLimit-Limit', String(limit));
    res.setHeader('X-RateLimit-Remaining', String(remaining));
    if (entry.count > limit) {
      const retryAfter = Math.ceil((window - (now - entry.windowStart)) / 1000);
      res.setHeader('Retry-After', String(retryAfter));
      return res.status(429).json({
        error: 'rate_limited',
        scope: 'global',
        detail: `Too many requests — limit is ${limit} per ${Math.round(window / 1000)}s for this endpoint.`,
        retry_after_seconds: retryAfter,
      });
    }
    return next();
  }
  middleware._reset = () => hits.clear();
  middleware._limit = limit;
  return middleware;
}

// Per-passport limiter: counts receipt-creation + verify attempts per
// passport_id, across endpoints and IPs. Requests without a passport_id
// in the body pass through untouched — input validation (400) handles
// those downstream. Routes that carry the passport in the URL instead
// (e.g. POST /api/passports/:id/rotate) are keyed on req.params.id.
// A 429 here carries scope: 'per_passport' so callers can tell it apart
// from the global per-IP limiter.
function createPerPassportRateLimiter({ windowMs, max } = {}) {
  const window = Number(windowMs ?? process.env.PER_PASSPORT_RATE_LIMIT_WINDOW_MS ?? 60000);
  const limit = Number(max ?? process.env.PER_PASSPORT_RATE_LIMIT_MAX ?? 10);
  const hits = new Map(); // passport_id -> { count, windowStart }
  function middleware(req, res, next) {
    const passportId = (req.body && typeof req.body.passport_id === 'string' ? req.body.passport_id : null)
      || (req.params && typeof req.params.id === 'string' ? req.params.id : null);
    if (!passportId) return next();
    const now = Date.now();
    const entry = hits.get(passportId);
    if (!entry || now - entry.windowStart >= window) {
      hits.set(passportId, { count: 1, windowStart: now });
      res.setHeader('X-RateLimit-Limit', String(limit));
      res.setHeader('X-RateLimit-Remaining', String(limit - 1));
      return next();
    }
    entry.count += 1;
    const remaining = Math.max(0, limit - entry.count);
    res.setHeader('X-RateLimit-Limit', String(limit));
    res.setHeader('X-RateLimit-Remaining', String(remaining));
    if (entry.count > limit) {
      const retryAfter = Math.ceil((window - (now - entry.windowStart)) / 1000);
      res.setHeader('Retry-After', String(retryAfter));
      return res.status(429).json({
        error: 'rate_limited',
        scope: 'per_passport',
        passport_id: passportId,
        detail: `Too many requests for passport ${passportId} — limit is ${limit} per ${Math.round(window / 1000)}s across receipt creation, verify attempts and key rotation.`,
        retry_after_seconds: retryAfter,
      });
    }
    return next();
  }
  middleware._reset = () => hits.clear();
  middleware._limit = limit;
  return middleware;
}

module.exports = { createRateLimiter, createPerPassportRateLimiter };

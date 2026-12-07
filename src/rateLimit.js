'use strict';
// In-memory fixed-window rate limiter — no new dependencies.
// One limiter per route; keyed by client IP + route.
// Config via env: RATE_LIMIT_MAX (default 60), RATE_LIMIT_WINDOW_MS (default 60000).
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

module.exports = { createRateLimiter };

'use strict';
// Optional API-key auth for POST /api/* routes — no new dependencies.
// Config via env: API_KEYS="key-one,key-two" (comma-separated).
// If API_KEYS is unset or empty, local/demo mode stays open and the
// server logs a warning. If set, every POST /api/* route requires a
// matching X-API-Key header. GET routes stay public either way.
// Keys are compared in constant time (SHA-256 + timingSafeEqual) so
// key length never leaks through timing.
const crypto = require('node:crypto');

function parseApiKeys(value) {
  if (typeof value !== 'string') return [];
  return value.split(',').map((k) => k.trim()).filter(Boolean);
}

function getApiKeys() {
  return parseApiKeys(process.env.API_KEYS);
}

function isAuthEnabled() {
  return getApiKeys().length > 0;
}

function keyMatches(supplied, configured) {
  const a = crypto.createHash('sha256').update(supplied).digest();
  const b = crypto.createHash('sha256').update(configured).digest();
  return crypto.timingSafeEqual(a, b);
}

function requireApiKey(req, res, next) {
  const keys = getApiKeys();
  if (keys.length === 0) return next();
  const supplied = req.get('X-API-Key');
  if (!supplied) {
    // Log the failure (IP + path only) — never log the key itself.
    console.warn(`[auth] missing_api_key ip=${req.ip || 'unknown'} path=${req.path}`);
    return res.status(401).json({
      error: 'missing_api_key',
      detail: 'This server requires an API key. Send it as the X-API-Key header.',
    });
  }
  if (!keys.some((k) => keyMatches(supplied, k))) {
    // Log only a fingerprint of the wrong key, never the key value.
    const fp = crypto.createHash('sha256').update(supplied).digest('hex').slice(0, 12);
    console.warn(`[auth] invalid_api_key ip=${req.ip || 'unknown'} path=${req.path} key_fp=${fp}`);
    return res.status(403).json({
      error: 'invalid_api_key',
      detail: 'The X-API-Key header does not match any configured key.',
    });
  }
  return next();
}

module.exports = { parseApiKeys, getApiKeys, isAuthEnabled, requireApiKey };

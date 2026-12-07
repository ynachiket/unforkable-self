'use strict';
// Verifiable audit trail for verification attempts.
// Every POST /api/verify outcome is recorded (verdict, reason,
// elapsed_ms) in SQLite — no API keys, payloads, or private keys are
// ever stored here. GET /api/audit lists recent attempts.

function logAttempt(db, { passport_id, receipt_id, verdict, reason, elapsed_ms }) {
  try {
    db.prepare(`INSERT INTO verify_attempts
      (passport_id, receipt_id, verdict, reason, elapsed_ms, created_at)
      VALUES (?,?,?,?,?,?)`).run(
      passport_id || null, receipt_id || null, verdict,
      reason || null, elapsed_ms != null ? Number(elapsed_ms) : null,
      new Date().toISOString(),
    );
  } catch (e) {
    // Audit logging must never break verification itself.
    console.error('[audit] failed to record verify attempt:', e.message);
  }
}

function listAttempts(db, limit = 20) {
  const n = Math.max(1, Math.min(100, Number(limit) || 20));
  const rows = db.prepare(
    'SELECT * FROM verify_attempts ORDER BY id DESC LIMIT ?').all(n);
  const counts = db.prepare(
    `SELECT COUNT(*) AS total,
            COALESCE(SUM(CASE WHEN verdict = 'VERIFIED' THEN 1 ELSE 0 END), 0) AS verified,
            COALESCE(SUM(CASE WHEN verdict = 'FAILED' THEN 1 ELSE 0 END), 0) AS failed
     FROM verify_attempts`).get();
  return { attempts: rows, total: counts.total, verified: counts.verified, failed: counts.failed };
}

function countAttempts(db) {
  try {
    return db.prepare('SELECT COUNT(*) AS n FROM verify_attempts').get().n;
  } catch { return 0; }
}

module.exports = { logAttempt, listAttempts, countAttempts };

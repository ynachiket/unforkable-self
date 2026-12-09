'use strict';
// Verifiable, tamper-evident audit trail for verification attempts.
// Every POST /api/verify outcome is recorded (verdict, reason,
// elapsed_ms) in SQLite — no API keys, payloads, or private keys are
// ever stored here. GET /api/audit lists recent attempts.
//
// Hash chain (PRODUCTION.md step 4): each entry stores
//   prev_hash  = entry_hash of the entry before it (GENESIS_HASH for #1)
//   entry_hash = SHA-256(prev_hash + entryPayload(entry))
// where entryPayload is a canonical JSON array of the entry's fields,
// *including its id*. Editing any field breaks that entry's hash;
// deleting or reordering entries breaks the prev_hash link (and the id
// sequence); truncating the tail is caught against sqlite_sequence or a
// previously witnessed head (scripts/verify-audit.js --expect-head).
// History can't be edited, only corrected by appending.
const crypto = require('node:crypto');

const GENESIS_HASH = '0'.repeat(64);
const ALGORITHM = 'sha256-chain/1';

function sha256Hex(text) {
  return crypto.createHash('sha256').update(text, 'utf8').digest('hex');
}

// Canonical, unambiguous serialisation of the hashed fields (fixed order,
// JSON-escaped strings, null for absent).
// Region awareness (PRODUCTION.md step 5): entries written by a
// region-aware instance also hash [region, instance_id], appended to the
// array. Entries without them (written before step 5) hash exactly as
// before, so existing chains keep verifying; on new entries, editing or
// nulling the region/instance breaks the hash like any other field.
function entryPayload(e) {
  const n = (v) => (v === undefined ? null : v);
  const fields = [
    Number(e.id), n(e.passport_id), n(e.receipt_id), n(e.verdict), n(e.reason),
    e.elapsed_ms == null ? null : Number(e.elapsed_ms), n(e.created_at),
  ];
  if (e.region != null || e.instance_id != null) fields.push(n(e.region), n(e.instance_id));
  return JSON.stringify(fields);
}

function computeEntryHash(prevHash, entry) {
  return sha256Hex(prevHash + entryPayload(entry));
}

function headOf(db) {
  const row = db.prepare('SELECT id, entry_hash FROM verify_attempts ORDER BY id DESC LIMIT 1').get();
  return row || null;
}

function sequenceOf(db) {
  try {
    const r = db.prepare("SELECT seq FROM sqlite_sequence WHERE name = 'verify_attempts'").get();
    return r ? Number(r.seq) : 0;
  } catch { return 0; }
}

// Run fn inside an IMMEDIATE transaction (write lock taken up front, so
// two writers can't both read the same head and fork the chain).
function inWriteTxn(db, fn) {
  db.exec('BEGIN IMMEDIATE');
  try {
    const out = fn();
    db.exec('COMMIT');
    return out;
  } catch (e) {
    try { db.exec('ROLLBACK'); } catch { /* already rolled back */ }
    throw e;
  }
}

function appendEntry(db, fields) {
  return inWriteTxn(db, () => {
    const head = headOf(db);
    const id = Math.max(sequenceOf(db), head ? Number(head.id) : 0) + 1;
    const prevHash = head ? head.entry_hash : GENESIS_HASH;
    if (!prevHash) throw new Error('audit chain head has no hash');
    const entry = { id, ...fields };
    const entryHash = computeEntryHash(prevHash, entry);
    db.prepare(`INSERT INTO verify_attempts
      (id, passport_id, receipt_id, verdict, reason, elapsed_ms, created_at, region, instance_id, prev_hash, entry_hash)
      VALUES (?,?,?,?,?,?,?,?,?,?,?)`).run(
      id, entry.passport_id, entry.receipt_id, entry.verdict, entry.reason,
      entry.elapsed_ms, entry.created_at, entry.region ?? null, entry.instance_id ?? null, prevHash, entryHash,
    );
    return { id, prev_hash: prevHash, entry_hash: entryHash };
  });
}

function logAttempt(db, { passport_id, receipt_id, verdict, reason, elapsed_ms, region, instance_id }) {
  try {
    return appendEntry(db, {
      passport_id: passport_id || null,
      receipt_id: receipt_id || null,
      verdict,
      reason: reason || null,
      elapsed_ms: elapsed_ms != null ? Number(elapsed_ms) : null,
      created_at: new Date().toISOString(),
      region: region || null,
      instance_id: instance_id || null,
    });
  } catch (e) {
    // Audit logging must never break verification itself.
    console.error('[audit] failed to record verify attempt:', e.message);
    return null;
  }
}

// One-time migration: chain rows written before the chain existed.
function backfillChain(db) {
  const pending = db.prepare('SELECT * FROM verify_attempts WHERE entry_hash IS NULL ORDER BY id').all();
  if (!pending.length) return 0;
  inWriteTxn(db, () => {
    const update = db.prepare('UPDATE verify_attempts SET prev_hash = ?, entry_hash = ? WHERE id = ?');
    for (const row of pending) {
      const prev = db.prepare('SELECT entry_hash FROM verify_attempts WHERE id < ? ORDER BY id DESC LIMIT 1').get(row.id);
      const prevHash = prev ? prev.entry_hash : GENESIS_HASH;
      update.run(prevHash, computeEntryHash(prevHash, row), row.id);
    }
  });
  return pending.length;
}

// Replay a chain. `entries` must be in id order. Options:
//   startPrevHash / startId — resume mid-chain (pagination); default genesis.
//   expectedLastId          — highest id ever issued (sqlite_sequence);
//                             a lower actual tail means truncation.
//   expectHead {id, hash}   — a previously witnessed head that must still
//                             be present with the same hash.
// Returns { ok, length, head_id, head_hash, errors: [{ id, error, detail }] }.
function verifyChain(entries, opts = {}) {
  const errors = [];
  let prev = opts.startPrevHash || GENESIS_HASH;
  let lastId = opts.startId != null ? Number(opts.startId) : 0;
  for (const e of entries) {
    const id = Number(e.id);
    if (!(id > lastId)) {
      errors.push({ id, error: 'id_out_of_order', detail: `entry id ${id} does not follow ${lastId}` });
    } else if (id !== lastId + 1) {
      errors.push({ id, error: 'id_gap', detail: `entries ${lastId + 1}..${id - 1} are missing (deleted?)` });
    }
    if (!e.entry_hash || !e.prev_hash) {
      errors.push({ id, error: 'missing_hash', detail: 'entry has no chain hash' });
    } else {
      if (e.prev_hash !== prev) {
        errors.push({ id, error: 'prev_hash_mismatch', detail: 'link to previous entry broken (entry deleted, inserted, or reordered)' });
      }
      const recomputed = computeEntryHash(e.prev_hash, e);
      if (recomputed !== e.entry_hash) {
        errors.push({ id, error: 'entry_hash_mismatch', detail: 'entry contents do not match its hash (entry edited)' });
      }
    }
    // Continue from the stored hash so one bad entry doesn't cascade.
    prev = e.entry_hash || prev;
    lastId = Math.max(lastId, id);
  }
  if (opts.expectedLastId != null && Number(opts.expectedLastId) > lastId) {
    errors.push({ id: lastId + 1, error: 'tail_truncated', detail: `ids up to ${opts.expectedLastId} were issued but the log ends at ${lastId}` });
  }
  if (opts.expectHead) {
    const want = opts.expectHead;
    const found = entries.find((e) => Number(e.id) === Number(want.id));
    if (!found) {
      errors.push({ id: Number(want.id), error: 'witnessed_head_missing', detail: `witnessed entry ${want.id} is no longer in the log` });
    } else if (found.entry_hash !== want.hash) {
      errors.push({ id: Number(want.id), error: 'witnessed_head_mismatch', detail: `entry ${want.id} hash differs from the witnessed head (history rewritten)` });
    }
  }
  return { ok: errors.length === 0, length: entries.length, head_id: entries.length ? lastId : null, head_hash: entries.length ? prev : GENESIS_HASH, errors };
}

// Replay the whole chain straight from the DB.
function verifyDbChain(db, opts = {}) {
  const rows = db.prepare('SELECT * FROM verify_attempts ORDER BY id').all();
  return verifyChain(rows, { expectedLastId: sequenceOf(db), ...opts });
}

function chainInfo(db) {
  const head = headOf(db);
  return {
    algorithm: ALGORITHM,
    genesis_hash: GENESIS_HASH,
    head_id: head ? Number(head.id) : null,
    head_hash: head ? head.entry_hash : GENESIS_HASH,
    last_issued_id: sequenceOf(db),
  };
}

// Default: most recent first, limit 20 (max 100).
// With after_id: ascending from after_id+1 — the replay/pagination mode
// scripts/verify-audit.js --url uses.
function listAttempts(db, limit = 20, afterId) {
  const n = Math.max(1, Math.min(100, Number(limit) || 20));
  const rows = afterId != null && afterId !== ''
    ? db.prepare('SELECT * FROM verify_attempts WHERE id > ? ORDER BY id ASC LIMIT ?').all(Math.max(0, Number(afterId) || 0), n)
    : db.prepare('SELECT * FROM verify_attempts ORDER BY id DESC LIMIT ?').all(n);
  const counts = db.prepare(
    `SELECT COUNT(*) AS total,
            COALESCE(SUM(CASE WHEN verdict = 'VERIFIED' THEN 1 ELSE 0 END), 0) AS verified,
            COALESCE(SUM(CASE WHEN verdict = 'FAILED' THEN 1 ELSE 0 END), 0) AS failed
     FROM verify_attempts`).get();
  return { attempts: rows, total: counts.total, verified: counts.verified, failed: counts.failed, chain: chainInfo(db) };
}

function countAttempts(db) {
  try {
    return db.prepare('SELECT COUNT(*) AS n FROM verify_attempts').get().n;
  } catch { return 0; }
}

module.exports = {
  GENESIS_HASH, ALGORITHM, entryPayload, computeEntryHash, logAttempt, backfillChain,
  verifyChain, verifyDbChain, chainInfo, listAttempts, countAttempts,
};

'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');

const DATA_DIR = path.join(__dirname, '..', 'data');
const DB_PATH = process.env.DB_PATH || path.join(DATA_DIR, 'unforkable.db');

function openDb(dbPath = DB_PATH) {
  fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  const db = new DatabaseSync(dbPath);
  // Multi-instance access (PRODUCTION.md step 5): several server
  // processes may open the same DB file. WAL lets readers proceed while
  // one writer commits; busy_timeout makes a writer wait for another
  // instance's write lock instead of failing with SQLITE_BUSY. Set before
  // the migrations below, which may run concurrently on two instances.
  db.exec(`PRAGMA busy_timeout = ${Number(process.env.DB_BUSY_TIMEOUT_MS) > 0 ? Number(process.env.DB_BUSY_TIMEOUT_MS) : 5000}`);
  db.exec('PRAGMA journal_mode = WAL');
  db.exec(`
    CREATE TABLE IF NOT EXISTS passports (
      id TEXT PRIMARY KEY,
      passport_no TEXT NOT NULL,
      holder TEXT NOT NULL,
      role TEXT NOT NULL,
      attestor TEXT NOT NULL,
      anchor_type TEXT NOT NULL,
      anchor_detail TEXT NOT NULL,
      mandate_max_amount REAL,
      mandate_scope TEXT NOT NULL,
      mandate_detail TEXT NOT NULL,
      cohort TEXT NOT NULL DEFAULT 'demo',
      public_key TEXT NOT NULL,
      private_key TEXT NOT NULL,
      fingerprint TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      revoked_at TEXT,
      created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS receipts (
      id TEXT PRIMARY KEY,
      passport_id TEXT NOT NULL REFERENCES passports(id),
      action TEXT NOT NULL,
      booking_ref TEXT,
      instruction TEXT NOT NULL,
      merchant TEXT NOT NULL,
      amount REAL NOT NULL,
      currency TEXT NOT NULL DEFAULT 'USD',
      scope TEXT NOT NULL,
      payload TEXT NOT NULL,
      hash TEXT NOT NULL,
      signature TEXT NOT NULL,
      verified_count INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS verify_attempts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      passport_id TEXT,
      receipt_id TEXT,
      verdict TEXT NOT NULL,
      reason TEXT,
      elapsed_ms REAL,
      created_at TEXT NOT NULL
    );
    -- Key rotation history: every public key a passport has retired, in
    -- rotation order. Old receipts stay valid because verification tries
    -- the current key first, then each previous key. Private keys are
    -- never stored here — only public keys.
    CREATE TABLE IF NOT EXISTS passport_keys (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      passport_id TEXT NOT NULL REFERENCES passports(id),
      public_key TEXT NOT NULL,
      fingerprint TEXT NOT NULL,
      rotated_at TEXT NOT NULL
    );
  `);
  // Migration for DBs created before verified_count / verify_attempts
  // existed: add the column if it is missing, ignore if already there.
  const receiptCols = db.prepare('PRAGMA table_info(receipts)').all().map((c) => c.name);
  if (!receiptCols.includes('verified_count')) {
    db.exec('ALTER TABLE receipts ADD COLUMN verified_count INTEGER NOT NULL DEFAULT 0');
  }
  // Alpha prep: cohort flags passports as 'demo' or 'alpha' so the
  // Nuitée sandbox travellers never mix into the demo listing; receipts
  // gain an optional booking_ref tying the book/pay/modify/cancel
  // receipts of one stay together.
  const passportCols = db.prepare('PRAGMA table_info(passports)').all().map((c) => c.name);
  if (!passportCols.includes('cohort')) {
    db.exec("ALTER TABLE passports ADD COLUMN cohort TEXT NOT NULL DEFAULT 'demo'");
  }
  // Key rotation: timestamp of the most recent rotation, null if never rotated.
  if (!passportCols.includes('key_rotated_at')) {
    db.exec('ALTER TABLE passports ADD COLUMN key_rotated_at TEXT');
  }
  if (!receiptCols.includes('booking_ref')) {
    db.exec('ALTER TABLE receipts ADD COLUMN booking_ref TEXT');
  }
  // Revocation log (PRODUCTION.md step 2): every revocation gets a
  // monotonic sequence number and an issued_at timestamp. AUTOINCREMENT
  // guarantees a sequence is never reused, even after a row is deleted,
  // so "highest sequence seen" is a safe propagation watermark.
  // passport_id is UNIQUE: revocation is final, re-revoking is a no-op.
  db.exec(`
    CREATE TABLE IF NOT EXISTS revocations (
      sequence INTEGER PRIMARY KEY AUTOINCREMENT,
      passport_id TEXT NOT NULL UNIQUE REFERENCES passports(id),
      revoked_at TEXT NOT NULL,
      issued_at TEXT NOT NULL
    );
  `);
  // Backfill passports revoked before the log existed, in revocation
  // order; issued_at = revoked_at (the best timestamp we have).
  db.exec(`
    INSERT INTO revocations (passport_id, revoked_at, issued_at)
    SELECT id, revoked_at, revoked_at FROM passports
    WHERE revoked_at IS NOT NULL AND id NOT IN (SELECT passport_id FROM revocations)
    ORDER BY revoked_at, id;
  `);
  // Idempotency keys (PRODUCTION.md step 4): a retried receipt creation
  // with the same key returns the original receipt. Scoped per caller
  // (API-key fingerprint), 24h TTL via expires_at. See src/idempotency.js.
  db.exec(`
    CREATE TABLE IF NOT EXISTS idempotency_keys (
      scope TEXT NOT NULL,
      idem_key TEXT NOT NULL,
      request_hash TEXT NOT NULL,
      receipt_id TEXT NOT NULL REFERENCES receipts(id),
      created_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      PRIMARY KEY (scope, idem_key)
    );
    CREATE INDEX IF NOT EXISTS idx_idempotency_expires ON idempotency_keys(expires_at);
  `);
  // Tamper-evident audit (PRODUCTION.md step 4): every verify_attempts
  // row carries prev_hash + entry_hash, a SHA-256 chain (src/audit.js).
  // Rows written before the chain existed are chained once, here, in id
  // order — the chain attests to them from migration time onwards.
  const auditCols = db.prepare('PRAGMA table_info(verify_attempts)').all().map((c) => c.name);
  if (!auditCols.includes('prev_hash')) db.exec('ALTER TABLE verify_attempts ADD COLUMN prev_hash TEXT');
  if (!auditCols.includes('entry_hash')) db.exec('ALTER TABLE verify_attempts ADD COLUMN entry_hash TEXT');
  require('./audit').backfillChain(db);
  // Region awareness (step 5): which region / instance wrote each audit
  // entry. NULL on entries written before this existed; when present they
  // are covered by entry_hash (src/audit.js entryPayload).
  if (!auditCols.includes('region')) addColumn(db, 'verify_attempts', 'region TEXT');
  if (!auditCols.includes('instance_id')) addColumn(db, 'verify_attempts', 'instance_id TEXT');
  // Shared rate-limit counters (step 5): the per-passport limiter keeps
  // its fixed-window counters here, not in process memory, so N
  // instances enforce one limit, not N. See src/rateLimit.js.
  db.exec(`
    CREATE TABLE IF NOT EXISTS rate_limits (
      bucket TEXT PRIMARY KEY,
      window_start INTEGER NOT NULL,
      count INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_rate_limits_window ON rate_limits(window_start);
  `);
  // Append-only at the storage layer: UPDATE / DELETE on a chained entry
  // is refused. This stops accidental edits through the app or a stray
  // SQL session; someone who drops the triggers (raw file access) is
  // caught by the hash chain instead — npm run verify:audit.
  db.exec(`
    CREATE TRIGGER IF NOT EXISTS verify_attempts_no_update
    BEFORE UPDATE ON verify_attempts WHEN OLD.entry_hash IS NOT NULL
    BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
    CREATE TRIGGER IF NOT EXISTS verify_attempts_no_delete
    BEFORE DELETE ON verify_attempts
    BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
  `);
  return db;
}

// ALTER TABLE ADD COLUMN that tolerates losing a race to another
// instance migrating the same DB file at the same moment.
function addColumn(db, table, columnDef) {
  try {
    db.exec(`ALTER TABLE ${table} ADD COLUMN ${columnDef}`);
  } catch (err) {
    if (!/duplicate column/i.test(err.message)) throw err;
  }
}

// Public view: never leak private keys in list/get responses.
function publicPassport(row) {
  if (!row) return null;
  const { private_key, ...rest } = row;
  return rest;
}

module.exports = { openDb, publicPassport, DB_PATH };

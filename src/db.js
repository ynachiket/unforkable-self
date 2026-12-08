'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');

const DATA_DIR = path.join(__dirname, '..', 'data');
const DB_PATH = process.env.DB_PATH || path.join(DATA_DIR, 'unforkable.db');

function openDb(dbPath = DB_PATH) {
  fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  const db = new DatabaseSync(dbPath);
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
  return db;
}

// Public view: never leak private keys in list/get responses.
function publicPassport(row) {
  if (!row) return null;
  const { private_key, ...rest } = row;
  return rest;
}

module.exports = { openDb, publicPassport, DB_PATH };

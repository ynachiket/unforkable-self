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
      instruction TEXT NOT NULL,
      merchant TEXT NOT NULL,
      amount REAL NOT NULL,
      currency TEXT NOT NULL DEFAULT 'USD',
      scope TEXT NOT NULL,
      payload TEXT NOT NULL,
      hash TEXT NOT NULL,
      signature TEXT NOT NULL,
      created_at TEXT NOT NULL
    );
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

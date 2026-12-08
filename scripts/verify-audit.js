#!/usr/bin/env node
'use strict';
// Replay the audit hash chain and fail if history was edited.
// (PRODUCTION.md step 4 — tamper-evident audit.)
//
// Usage:
//   npm run verify:audit                              # local DB (DB_PATH or data/unforkable.db)
//   npm run verify:audit -- --db path/to/file.db
//   npm run verify:audit -- --url http://localhost:3000   # replay via GET /api/audit?after_id=
//   npm run verify:audit -- --expect-head 42:<hex>    # a head you witnessed earlier must still match
//   add --json for machine-readable output
//
// Exit 0: every entry re-hashes, every link holds, no ids missing.
// Exit 1: an entry was edited (entry_hash_mismatch), deleted (id_gap /
//         prev_hash_mismatch / tail_truncated), reordered
//         (id_out_of_order / prev_hash_mismatch), or the witnessed head
//         no longer matches. Exit 2: usage / read error.
//
// What it can't catch on its own: someone with write access who rewrites
// the *entire* chain consistently. That is what --expect-head is for —
// periodically record chain.head_id/head_hash from GET /api/audit
// somewhere the DB owner can't edit, and check against it.
const fs = require('node:fs');
const path = require('node:path');
const { verifyChain, verifyDbChain, GENESIS_HASH } = require('../src/audit');

function parseArgs(argv) {
  const out = { json: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--db') out.db = argv[++i];
    else if (a === '--url') out.url = argv[++i];
    else if (a === '--expect-head') out.expectHead = argv[++i];
    else if (a === '--json') out.json = true;
    else if (a === '-h' || a === '--help') out.help = true;
    else throw new Error(`unknown argument: ${a}`);
  }
  return out;
}

function parseHead(s) {
  const m = /^(\d+):([0-9a-f]{64})$/i.exec(s || '');
  if (!m) throw new Error('--expect-head must be <id>:<64-hex sha256>');
  return { id: Number(m[1]), hash: m[2].toLowerCase() };
}

function verifyDbFile(dbPath, opts) {
  if (!fs.existsSync(dbPath)) throw new Error(`database not found: ${dbPath}`);
  const { DatabaseSync } = require('node:sqlite');
  // Read-only: verification must never write (or migrate) the log it checks.
  const db = new DatabaseSync(dbPath, { readOnly: true });
  try {
    return verifyDbChain(db, opts);
  } finally {
    db.close();
  }
}

async function verifyUrl(base, opts) {
  const entries = [];
  let after = 0;
  let lastIssued = null;
  for (;;) {
    const res = await fetch(`${base.replace(/\/$/, '')}/api/audit?after_id=${after}&limit=100`);
    if (!res.ok) throw new Error(`GET /api/audit failed: HTTP ${res.status}`);
    const body = await res.json();
    if (body.chain && lastIssued == null) lastIssued = body.chain.last_issued_id;
    const page = body.attempts || [];
    entries.push(...page);
    if (page.length < 100) break;
    after = Number(page[page.length - 1].id);
  }
  return verifyChain(entries, { expectedLastId: lastIssued, ...opts });
}

async function main(argv = process.argv.slice(2)) {
  let args;
  try {
    args = parseArgs(argv);
    if (args.help) {
      console.log(fs.readFileSync(__filename, 'utf8').split('\n').slice(2, 22).map((l) => l.replace(/^\/\/ ?/, '')).join('\n'));
      return 0;
    }
  } catch (e) {
    console.error(`verify-audit: ${e.message}`);
    return 2;
  }
  let result;
  try {
    const opts = {};
    if (args.expectHead) opts.expectHead = parseHead(args.expectHead);
    if (args.url) {
      result = await verifyUrl(args.url, opts);
    } else {
      const dbPath = args.db || process.env.DB_PATH || path.join(__dirname, '..', 'data', 'unforkable.db');
      result = verifyDbFile(dbPath, opts);
    }
  } catch (e) {
    console.error(`verify-audit: ${e.message}`);
    return 2;
  }
  if (args.json) {
    console.log(JSON.stringify(result, null, 2));
  } else if (result.ok) {
    console.log(`AUDIT CHAIN OK — ${result.length} entries, head #${result.head_id ?? 0} ${result.head_hash}`);
  } else {
    console.log(`AUDIT CHAIN BROKEN — ${result.errors.length} problem(s) in ${result.length} entries:`);
    for (const e of result.errors) console.log(`  #${e.id} ${e.error}: ${e.detail}`);
  }
  return result.ok ? 0 : 1;
}

if (require.main === module) {
  main().then((code) => process.exit(code));
}
module.exports = { main, parseHead, GENESIS_HASH };

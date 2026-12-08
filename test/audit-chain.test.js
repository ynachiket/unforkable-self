'use strict';
// PRODUCTION.md step 4 — tamper-evident audit hash chain.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { execFileSync } = require('node:child_process');
const { DatabaseSync } = require('node:sqlite');

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'unforkable-auditchain-'));
process.env.DB_PATH = path.join(tmp, 'test.db');
process.env.PORT = '0';
process.env.DEMO_KEY_CUSTODY = '1'; // demo issuer-key custody, throwaway temp DB (PRODUCTION.md step 3)
process.env.RATE_LIMIT_MAX = '1000';
process.env.PER_PASSPORT_RATE_LIMIT_MAX = '1000';
delete process.env.API_KEYS;
const { app, db } = require('../src/server');
const audit = require('../src/audit');
const { openDb } = require('../src/db');

const SCRIPT = path.join(__dirname, '..', 'scripts', 'verify-audit.js');

let server, base;
test.before(async () => {
  server = app.listen(0);
  await new Promise((r) => server.on('listening', r));
  base = `http://127.0.0.1:${server.address().port}`;
  // Build a small audit history: 2 VERIFIED, 1 tampered FAILED, 1 not found.
  const r = await post('/api/receipts', { passport_id: 'maya-002', action: 'book', instruction: 'x', merchant: 'Shop', amount: 100 });
  await post('/api/verify', { passport_id: 'maya-002', receipt_id: r.data.id });
  await post('/api/verify', { passport_id: 'maya-002', receipt_id: r.data.id, amount: 999 });
  await post('/api/verify', { passport_id: 'maya-002', receipt_id: r.data.id });
  await post('/api/verify', { passport_id: 'nobody', receipt_id: 'RCP-NONE' });
});
test.after(() => server.close());

async function post(p, body) {
  const res = await fetch(base + p, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  return { status: res.status, data: await res.json() };
}
async function get(p) {
  const res = await fetch(base + p);
  return { status: res.status, data: await res.json() };
}

// Run the CLI against a DB file; returns { code, out }.
function runVerify(args) {
  try {
    const out = execFileSync(process.execPath, [SCRIPT, ...args], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
    return { code: 0, out };
  } catch (e) {
    return { code: e.status, out: `${e.stdout || ''}${e.stderr || ''}` };
  }
}

// Snapshot the live DB to a copy we can tamper with as an attacker with
// raw file access would: drop the append-only triggers, then edit.
function tamperableCopy(name) {
  const file = path.join(tmp, `${name}.db`);
  db.exec(`VACUUM INTO '${file.replace(/'/g, "''")}'`);
  const copy = new DatabaseSync(file);
  copy.exec('DROP TRIGGER verify_attempts_no_update; DROP TRIGGER verify_attempts_no_delete;');
  return { file, copy };
}

test('GET /api/audit returns entries with chain hashes and the chain head', async () => {
  const res = await get('/api/audit');
  assert.equal(res.status, 200);
  assert.equal(res.data.total, 4);
  for (const e of res.data.attempts) {
    assert.match(e.prev_hash, /^[0-9a-f]{64}$/);
    assert.match(e.entry_hash, /^[0-9a-f]{64}$/);
  }
  const newest = res.data.attempts[0];
  assert.equal(res.data.chain.algorithm, 'sha256-chain/1');
  assert.equal(res.data.chain.head_id, newest.id);
  assert.equal(res.data.chain.head_hash, newest.entry_hash);
  assert.equal(res.data.chain.last_issued_id, 4);

  // after_id → ascending replay pages that link up.
  const asc = await get('/api/audit?after_id=0');
  assert.deepEqual(asc.data.attempts.map((e) => e.id), [1, 2, 3, 4]);
  assert.equal(asc.data.attempts[0].prev_hash, audit.GENESIS_HASH);
  for (let i = 1; i < 4; i++) assert.equal(asc.data.attempts[i].prev_hash, asc.data.attempts[i - 1].entry_hash);
  const page2 = await get('/api/audit?after_id=2');
  assert.deepEqual(page2.data.attempts.map((e) => e.id), [3, 4]);
});

test('hash = SHA-256(previous hash + entry payload)', () => {
  const rows = db.prepare('SELECT * FROM verify_attempts ORDER BY id').all();
  let prev = audit.GENESIS_HASH;
  for (const r of rows) {
    const expected = crypto.createHash('sha256').update(prev + audit.entryPayload(r)).digest('hex');
    assert.equal(r.entry_hash, expected);
    prev = r.entry_hash;
  }
});

test('audit chain verifies: in-process, CLI on the DB file, and CLI over HTTP', async () => {
  const result = audit.verifyDbChain(db);
  assert.equal(result.ok, true, JSON.stringify(result.errors));
  assert.equal(result.length, 4);

  const cli = runVerify(['--db', process.env.DB_PATH]);
  assert.equal(cli.code, 0, cli.out);
  assert.match(cli.out, /AUDIT CHAIN OK — 4 entries/);

  const { main } = require('../scripts/verify-audit');
  const log = console.log; const lines = [];
  console.log = (s) => lines.push(s);
  try {
    assert.equal(await main(['--url', base]), 0);
    const head = (await get('/api/audit')).data.chain;
    assert.equal(await main(['--url', base, '--expect-head', `${head.head_id}:${head.head_hash}`]), 0);
  } finally { console.log = log; }
  assert.match(lines.join('\n'), /AUDIT CHAIN OK/);
});

test('the live log refuses UPDATE and DELETE (append-only triggers)', () => {
  assert.throws(() => db.prepare("UPDATE verify_attempts SET verdict = 'VERIFIED' WHERE id = 2").run(), /append-only/);
  assert.throws(() => db.prepare('DELETE FROM verify_attempts WHERE id = 2').run(), /append-only/);
  assert.equal(audit.verifyDbChain(db).ok, true);
});

test('tampered audit entry fails verification', () => {
  const { file, copy } = tamperableCopy('edited');
  // Rewrite the tamper-test FAILED into a VERIFIED, keep its hashes.
  copy.prepare("UPDATE verify_attempts SET verdict = 'VERIFIED', reason = NULL WHERE id = 2").run();
  const result = audit.verifyDbChain(copy);
  copy.close();
  assert.equal(result.ok, false);
  assert.deepEqual(result.errors.map((e) => [e.id, e.error]), [[2, 'entry_hash_mismatch']]);

  const cli = runVerify(['--db', file]);
  assert.equal(cli.code, 1);
  assert.match(cli.out, /AUDIT CHAIN BROKEN/);
  assert.match(cli.out, /#2 entry_hash_mismatch/);
});

test('tampered entry with a recomputed own hash still fails (next link breaks)', () => {
  const { file, copy } = tamperableCopy('rehashed');
  const row = copy.prepare('SELECT * FROM verify_attempts WHERE id = 2').get();
  const forged = { ...row, verdict: 'VERIFIED', reason: null };
  copy.prepare("UPDATE verify_attempts SET verdict = 'VERIFIED', reason = NULL, entry_hash = ? WHERE id = 2")
    .run(audit.computeEntryHash(row.prev_hash, forged));
  copy.close();
  const cli = runVerify(['--db', file, '--json']);
  assert.equal(cli.code, 1);
  const out = JSON.parse(cli.out);
  assert.deepEqual(out.errors.map((e) => [e.id, e.error]), [[3, 'prev_hash_mismatch']]);
});

test('deleted audit entry fails verification', () => {
  const { file, copy } = tamperableCopy('deleted');
  copy.prepare('DELETE FROM verify_attempts WHERE id = 2').run();
  copy.close();
  const cli = runVerify(['--db', file, '--json']);
  assert.equal(cli.code, 1);
  const errs = JSON.parse(cli.out).errors.map((e) => e.error);
  assert.ok(errs.includes('id_gap'), errs.join(','));
  assert.ok(errs.includes('prev_hash_mismatch'), errs.join(','));
});

test('deleting the newest entry (tail truncation) fails verification', () => {
  const { file, copy } = tamperableCopy('truncated');
  const head = audit.chainInfo(copy);
  copy.prepare('DELETE FROM verify_attempts WHERE id = 4').run();
  copy.close();
  const cli = runVerify(['--db', file, '--json']);
  assert.equal(cli.code, 1);
  assert.deepEqual(JSON.parse(cli.out).errors.map((e) => e.error), ['tail_truncated']);
  // Even if the attacker also rewinds sqlite_sequence, a witnessed head catches it.
  const c2 = new DatabaseSync(file);
  c2.prepare("UPDATE sqlite_sequence SET seq = 3 WHERE name = 'verify_attempts'").run();
  c2.close();
  assert.equal(runVerify(['--db', file]).code, 0, 'chain alone is consistent after a careful truncation');
  const witnessed = runVerify(['--db', file, '--expect-head', `${head.head_id}:${head.head_hash}`]);
  assert.equal(witnessed.code, 1);
  assert.match(witnessed.out, /witnessed_head_missing/);
});

test('reordered audit entries fail verification', () => {
  const { file, copy } = tamperableCopy('reordered');
  const a = copy.prepare('SELECT * FROM verify_attempts WHERE id = 2').get();
  const b = copy.prepare('SELECT * FROM verify_attempts WHERE id = 3').get();
  const swap = copy.prepare(`UPDATE verify_attempts SET passport_id = ?, receipt_id = ?, verdict = ?, reason = ?,
    elapsed_ms = ?, created_at = ?, prev_hash = ?, entry_hash = ? WHERE id = ?`);
  swap.run(b.passport_id, b.receipt_id, b.verdict, b.reason, b.elapsed_ms, b.created_at, b.prev_hash, b.entry_hash, 2);
  swap.run(a.passport_id, a.receipt_id, a.verdict, a.reason, a.elapsed_ms, a.created_at, a.prev_hash, a.entry_hash, 3);
  copy.close();
  const cli = runVerify(['--db', file]);
  assert.equal(cli.code, 1);
  assert.match(cli.out, /prev_hash_mismatch|entry_hash_mismatch/);
});

test('legacy rows without hashes are chained on migration, then verify', () => {
  const file = path.join(tmp, 'legacy.db');
  const legacy = new DatabaseSync(file);
  legacy.exec(`CREATE TABLE verify_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT, passport_id TEXT, receipt_id TEXT,
    verdict TEXT NOT NULL, reason TEXT, elapsed_ms REAL, created_at TEXT NOT NULL)`);
  const ins = legacy.prepare('INSERT INTO verify_attempts (passport_id, verdict, reason, elapsed_ms, created_at) VALUES (?,?,?,?,?)');
  ins.run('maya-002', 'VERIFIED', null, 1.25, '2026-12-01T00:00:00.000Z');
  ins.run('maya-002', 'FAILED', 'receipt_integrity', 2, '2026-12-01T00:00:01.000Z');
  legacy.close();

  const migrated = openDb(file);
  assert.equal(audit.verifyDbChain(migrated).ok, true);
  audit.logAttempt(migrated, { passport_id: 'jay-003', verdict: 'VERIFIED', elapsed_ms: 0.5 });
  const result = audit.verifyDbChain(migrated);
  migrated.close();
  assert.equal(result.ok, true, JSON.stringify(result.errors));
  assert.equal(result.length, 3);
  assert.equal(runVerify(['--db', file]).code, 0);
});

test('verify-audit exits 2 on usage errors', () => {
  assert.equal(runVerify(['--db', path.join(tmp, 'missing.db')]).code, 2);
  assert.equal(runVerify(['--expect-head', 'nope', '--db', process.env.DB_PATH]).code, 2);
  assert.equal(runVerify(['--bogus']).code, 2);
});

'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');

// Revocation propagation (PRODUCTION.md step 2): sequenced revocations,
// the status endpoint, the propagation check script, and the SDK's
// sequence watermark — against the real server on a temp DB.
process.env.DB_PATH = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'unforkable-propagation-')), 'test.db');
process.env.PORT = '0';
process.env.PER_PASSPORT_RATE_LIMIT_MAX = '100';
delete process.env.REVOCATION_MAX_LAG_SECONDS;
process.env.DEMO_KEY_CUSTODY = '1'; // demo issuer-key custody, throwaway temp DB (PRODUCTION.md step 3)
const { app, db } = require('../src/server');
const cryptoLib = require('../src/crypto');
const { openDb } = require('../src/db');
const revocations = require('../src/revocations');
const sdk = require('../src/verify-sdk');
const { checkPropagation } = require('../scripts/check-revocation-propagation');

const SCRIPT = path.join(__dirname, '..', 'scripts', 'check-revocation-propagation.js');
const execFileP = promisify(execFile);

let server, base;
test.before(async () => {
  server = app.listen(0);
  await new Promise((r) => server.on('listening', r));
  base = `http://127.0.0.1:${server.address().port}`;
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

// Run the CLI as a child process (async, so the in-process server keeps serving).
async function runScript(args, env = {}) {
  const childEnv = { ...process.env, ...env };
  if (!('REVOCATION_MAX_LAG_SECONDS' in env)) delete childEnv.REVOCATION_MAX_LAG_SECONDS;
  try {
    const { stdout } = await execFileP(process.execPath, [SCRIPT, ...args, '--json'], { env: childEnv, encoding: 'utf8' });
    return { code: 0, report: JSON.parse(stdout) };
  } catch (e) {
    return { code: e.code, report: e.stdout ? JSON.parse(e.stdout) : null, stderr: e.stderr };
  }
}

// A validly signed /2 list with a chosen issued_at — what a lagging edge
// cache would serve. Signed by a throwaway key (the script is not pinned
// in that case) or checked with an explicit pin.
function signedList(issuedAt, entries = []) {
  const kp = cryptoLib.generateKeypair();
  const sequence = entries.length ? entries[entries.length - 1].sequence : 0;
  return {
    format: revocations.FORMAT, issued_at: issuedAt, sequence, entries, count: entries.length,
    public_key: kp.publicKeyPem,
    signature: cryptoLib.signPayload(kp.privateKeyPem, revocations.canonicalRevocationPayloadV2(issuedAt, sequence, entries)),
  };
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

test('empty list: sequence 0, status reports no revocations', async () => {
  const list = (await get('/api/revocations')).data;
  assert.equal(list.format, 'unforkable-self-revocations/2');
  assert.equal(list.sequence, 0);
  assert.deepEqual(list.entries, []);
  assert.deepEqual(revocations.verifyRevocationList(list, cryptoLib), { valid: true });

  const status = (await get('/api/revocations/status')).data;
  assert.equal(status.latest_sequence, 0);
  assert.equal(status.issued_at, null);
  assert.equal(status.age_seconds, null);
  assert.equal(status.max_lag_seconds, 15);
  assert.equal(status.within_bound, true);
});

test('each revocation gets the next sequence and an issued_at; the signed list carries both', async () => {
  const before = Date.now();
  const a = await post('/api/passports/maya-002/revoke', {});
  assert.equal(a.status, 200);
  assert.equal(a.data.revocation_sequence, 1);
  const b = await post('/api/passports/jay-003/revoke', {});
  assert.equal(b.data.revocation_sequence, 2);

  // Repeat revoke is idempotent: same sequence, original timestamp.
  const again = await post('/api/passports/maya-002/revoke', {});
  assert.equal(again.data.revocation_sequence, 1);
  assert.equal(again.data.revoked_at, a.data.revoked_at);

  // Stored in the revocations table.
  const rows = db.prepare('SELECT * FROM revocations ORDER BY sequence').all();
  assert.deepEqual(rows.map((r) => [Number(r.sequence), r.passport_id]), [[1, 'maya-002'], [2, 'jay-003']]);
  for (const r of rows) {
    assert.ok(Date.parse(r.issued_at) >= before - 1);
    assert.ok(Date.parse(r.issued_at) <= Date.now());
  }

  // Served in GET /api/revocations, and covered by the signature.
  const list = (await get('/api/revocations')).data;
  assert.equal(list.sequence, 2);
  assert.deepEqual(list.entries.map((e) => e.sequence), [1, 2]);
  assert.equal(list.entries[0].passport_id, 'maya-002');
  assert.equal(list.entries[0].issued_at, rows[0].issued_at);
  assert.equal(list.entries[1].revoked_at, b.data.revoked_at);
  assert.deepEqual(revocations.verifyRevocationList(list, cryptoLib), { valid: true });

  // Tampering with any sequence field breaks integrity.
  const bumped = { ...list, sequence: 3, entries: [...list.entries, { ...list.entries[1], sequence: 3 }] };
  assert.equal(revocations.verifyRevocationList(bumped, cryptoLib).valid, false);
  const renumbered = { ...list, entries: [{ ...list.entries[0], sequence: 1 }, { ...list.entries[1], sequence: 5 }], sequence: 5 };
  assert.equal(revocations.verifyRevocationList(renumbered, cryptoLib).valid, false);
  const watermarkLie = { ...list, sequence: 1 };
  assert.equal(revocations.verifyRevocationList(watermarkLie, cryptoLib).reason, 'revocation_list_integrity');

  // Export bundles carry the sequenced list too.
  const exp = (await get('/api/passports/maya-002/export')).data;
  assert.equal(exp.revocations.sequence, 2);
});

test('sequence numbers are monotonic across restarts and never reused; legacy DBs are backfilled', () => {
  // Same file, fresh connection (a restart): sequences continue.
  const reopened = openDb(process.env.DB_PATH);
  assert.equal(revocations.latestRevocation(reopened).sequence, 2);
  const r = revocations.recordRevocation(reopened, 'priya-004');
  assert.equal(Number(r.sequence), 3);
  assert.equal(r.created, true);
  // AUTOINCREMENT: deleting the newest row does not free its sequence.
  reopened.prepare('DELETE FROM revocations WHERE sequence = 3').run();
  reopened.prepare('UPDATE passports SET revoked_at = NULL WHERE id = ?').run('priya-004');
  const again = revocations.recordRevocation(reopened, 'priya-004');
  assert.equal(Number(again.sequence), 4);
  reopened.close();

  // A DB revoked before the log existed: openDb backfills in revoked_at order.
  const legacyPath = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'unforkable-legacy-')), 'legacy.db');
  const legacy = openDb(legacyPath);
  require('../src/seed').seed(legacy, cryptoLib);
  legacy.exec('DROP TABLE revocations');
  legacy.prepare('UPDATE passports SET revoked_at = ? WHERE id = ?').run('2026-12-01T00:00:00.000Z', 'jay-003');
  legacy.prepare('UPDATE passports SET revoked_at = ? WHERE id = ?').run('2026-11-01T00:00:00.000Z', 'dario-005');
  legacy.close();
  const migrated = openDb(legacyPath);
  const rows = migrated.prepare('SELECT * FROM revocations ORDER BY sequence').all();
  assert.deepEqual(rows.map((x) => [Number(x.sequence), x.passport_id, x.issued_at]), [
    [1, 'dario-005', '2026-11-01T00:00:00.000Z'],
    [2, 'jay-003', '2026-12-01T00:00:00.000Z'],
  ]);
  migrated.close();
});

test('status endpoint reports latest sequence, age and propagation lag', async () => {
  const rev = await post('/api/passports/dario-005/revoke', {});
  const seq = rev.data.revocation_sequence;
  assert.ok(seq >= 3);

  const s1 = (await get('/api/revocations/status')).data;
  assert.equal(s1.latest_sequence, seq);
  assert.equal(s1.latest_passport_id, 'dario-005');
  assert.equal(s1.list_sequence, seq);
  assert.ok(s1.age_seconds >= 0 && s1.age_seconds < 1, `age ${s1.age_seconds}`);
  // The origin signs per request, so its own lag is ~0.
  assert.ok(s1.propagation_lag_seconds >= 0 && s1.propagation_lag_seconds < 1);
  assert.equal(s1.within_bound, true);
  // Fields are mutually consistent: age = now - issued_at, lag = now - list_issued_at.
  assert.equal(s1.age_seconds, Math.max(0, (Date.parse(s1.now) - Date.parse(s1.issued_at)) / 1000));
  assert.equal(s1.propagation_lag_seconds, Math.max(0, (Date.parse(s1.now) - Date.parse(s1.list_issued_at)) / 1000));

  // Age grows with time since the latest revocation.
  await sleep(1100);
  const s2 = (await get('/api/revocations/status')).data;
  assert.equal(s2.latest_sequence, seq);
  assert.ok(s2.age_seconds >= 1, `age ${s2.age_seconds}`);
  assert.ok(s2.propagation_lag_seconds < 1);

  // Same computation with a controlled clock: a list signed 20s ago is
  // 20s behind and outside the 15s bound.
  const latest = revocations.latestRevocation(db);
  const at = revocations.revocationStatus(db, cryptoLib, { now: Date.parse(latest.issued_at) + 20000, maxLagSeconds: 15 });
  assert.equal(at.age_seconds, 20);
  assert.equal(at.latest_sequence, seq);
});

test('propagation script passes on a fresh list and fails on a stale one', async () => {
  // Fresh from the live server, default 15s bound.
  const fresh = await runScript(['--url', base]);
  assert.equal(fresh.code, 0, JSON.stringify(fresh));
  assert.equal(fresh.report.ok, true);
  assert.equal(fresh.report.signature_valid, true);
  assert.equal(fresh.report.max_lag_seconds, 15);
  assert.ok(fresh.report.lag_seconds < 15);
  const status = (await get('/api/revocations/status')).data;
  assert.equal(fresh.report.sequence, status.latest_sequence);

  // Pinned to the server's issuer key and required to be at the origin's
  // sequence: passes.
  const pin = (await get('/api/revocations')).data.public_key;
  const pinned = await checkPropagation({ url: base, 'issuer-public-key': pin, 'min-sequence': String(status.latest_sequence) });
  assert.equal(pinned.ok, true, pinned.detail);

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'unforkable-propagation-files-'));
  const write = (name, data) => {
    const f = path.join(dir, name);
    fs.writeFileSync(f, JSON.stringify(data));
    return f;
  };

  // A lagging edge copy: validly signed, but issued 60s ago.
  const staleFile = write('stale.json', signedList(new Date(Date.now() - 60000).toISOString()));
  const stale = await runScript(['--file', staleFile]);
  assert.equal(stale.code, 1);
  assert.equal(stale.report.ok, false);
  assert.equal(stale.report.signature_valid, true);
  assert.equal(stale.report.reason, 'revocation_lag_exceeded');
  assert.ok(stale.report.lag_seconds >= 60);

  // The threshold comes from REVOCATION_MAX_LAG_SECONDS (and --max-lag wins over it).
  const relaxed = await runScript(['--file', staleFile], { REVOCATION_MAX_LAG_SECONDS: '120' });
  assert.equal(relaxed.code, 0, JSON.stringify(relaxed.report));
  assert.equal(relaxed.report.max_lag_seconds, 120);
  const flag = await runScript(['--file', staleFile, '--max-lag', '30'], { REVOCATION_MAX_LAG_SECONDS: '120' });
  assert.equal(flag.code, 1);
  assert.equal(flag.report.max_lag_seconds, 30);
  // A fresh 5s-old list passes the default bound but fails a 1s bound.
  const fiveFile = write('five.json', signedList(new Date(Date.now() - 5000).toISOString()));
  assert.equal((await runScript(['--file', fiveFile])).code, 0);
  assert.equal((await runScript(['--file', fiveFile], { REVOCATION_MAX_LAG_SECONDS: '1' })).code, 1);

  // A tampered list fails integrity, however fresh it is.
  const live = (await get('/api/revocations')).data;
  const tampered = await runScript(['--file', write('tampered.json', { ...live, entries: [], sequence: 0 })]);
  assert.equal(tampered.code, 1);
  assert.equal(tampered.report.reason, 'revocation_list_integrity');
  // Wrong signer with a pin; a sequence behind the origin.
  const wrongSigner = await checkPropagation({ file: fiveFile, 'issuer-public-key': pin });
  assert.equal(wrongSigner.reason, 'revocation_list_integrity');
  const behind = await checkPropagation({ file: fiveFile, 'min-sequence': '1' });
  assert.equal(behind.reason, 'revocation_sequence_behind');

  // Unreachable origin fails; bad flags are usage errors (exit 2).
  const down = await runScript(['--url', 'http://127.0.0.1:1']);
  assert.equal(down.code, 1);
  assert.equal(down.report.reason, 'revocation_list_unavailable');
  const bad = await runScript(['--max-lag', 'soon', '--url', base]);
  assert.equal(bad.code, 2);
});

test('SDK verdict includes revocation_sequence; the cache exposes the highest sequence seen', async () => {
  // The seeded personas are revoked by now; issue a fresh passport.
  const issued = await post('/api/passports', {
    holder: 'Sam', role: 'Tester', attestor: 'Test agent', anchor_type: 'email', anchor_detail: 'sam@example.test',
    mandate_max_amount: 500, mandate_scope: 'travel', mandate_detail: 'test',
  });
  assert.equal(issued.status, 201, JSON.stringify(issued.data));
  const pid = issued.data.id;
  const receipt = (await post('/api/receipts', {
    passport_id: pid, action: 'book', instruction: 'Hotel night', merchant: 'Hotel', amount: 150,
  })).data;
  const passport = (await get(`/api/passports/${pid}`)).data;

  const cache = sdk.createRevocationCache({ url: base });
  assert.equal(cache.latestSequence(), null);
  assert.deepEqual(await cache.refresh(), { ok: true });
  const seq = (await get('/api/revocations/status')).data.latest_sequence;
  assert.equal(cache.latestSequence(), seq);
  assert.equal((await cache.get()).sequence, seq);

  const ok = await sdk.verifyReceiptWithRevocations(receipt, passport, cache);
  assert.equal(ok.verdict, 'VERIFIED', ok.detail);
  assert.equal(ok.revocation_sequence, seq);

  // Revoke: the next list has sequence + 1, and the verdict records it.
  const rev = await post(`/api/passports/${pid}/revoke`, {});
  assert.equal(rev.data.revocation_sequence, seq + 1);
  await cache.refresh();
  assert.equal(cache.latestSequence(), seq + 1);
  const revoked = await sdk.verifyReceiptWithRevocations(receipt, passport, cache);
  assert.equal(revoked.reason, 'revoked');
  assert.equal(revoked.revocation_sequence, seq + 1);

  // Static lists work too; no list → null.
  const list = (await get('/api/revocations')).data;
  assert.equal((await sdk.verifyReceiptWithRevocations(receipt, passport, list)).revocation_sequence, seq + 1);
  assert.equal((await sdk.verifyReceiptWithRevocations(receipt, passport, null)).revocation_sequence, null);

  // Rollback protection by sequence: a newer-looking but validly signed
  // list with a lower sequence (an origin restored from an old backup)
  // never replaces the held list.
  const pinnedCache = sdk.createRevocationCache({ url: base });
  assert.equal(pinnedCache.ingest(list).valid, true);
  const rolledBack = signedList(new Date(Date.now() + 1000).toISOString());
  const res = pinnedCache.ingest(rolledBack);
  assert.equal(res.kept_newer, true);
  assert.equal(res.sequence_regressed, true);
  assert.equal(pinnedCache.list.sequence, seq + 1);
  assert.equal(pinnedCache.latestSequence(), seq + 1);

  // A legacy /1 list still verifies; its verdict has no sequence.
  const kp = cryptoLib.generateKeypair();
  const issuedAt = new Date().toISOString();
  const legacy = {
    format: revocations.LEGACY_FORMAT, issued_at: issuedAt, entries: [], count: 0, public_key: kp.publicKeyPem,
    signature: cryptoLib.signPayload(kp.privateKeyPem, revocations.canonicalRevocationPayload(issuedAt, [])),
  };
  assert.deepEqual(revocations.verifyRevocationList(legacy, cryptoLib), { valid: true });
  const legacyVerdict = await sdk.verifyReceiptWithRevocations(receipt, { ...passport, revoked_at: null }, legacy);
  assert.equal(legacyVerdict.revocation_sequence, null);
});

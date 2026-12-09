'use strict';
// PRODUCTION.md step 5 — multi-region active-active foundation:
// statelessness (shared state in the DB), liveness vs readiness, region
// awareness, startup safety. Each test file runs in its own process, so
// the env below doesn't leak into other files.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'unforkable-multiregion-'));
process.env.DB_PATH = path.join(TMP, 'test.db');
process.env.DEMO_KEY_CUSTODY = '1'; // demo issuer-key custody, throwaway temp DB
process.env.REGION = 'test-region-1';
process.env.INSTANCE_ID = 'test-instance-1';
delete process.env.API_KEYS;
const { app, db, keyStore } = require('../src/server');
const cryptoLib = require('../src/crypto');
const { openDb } = require('../src/db');
const { checkReadiness } = require('../src/health');
const { assertSafeStartup, resolveRuntimeIdentity } = require('../src/runtime');
const { createPerPassportRateLimiter, createSqliteStore } = require('../src/rateLimit');
const audit = require('../src/audit');
const { runMultiInstanceCheck } = require('../scripts/multi-instance-check');

let server, base;
test.before(async () => {
  server = app.listen(0);
  await new Promise((r) => server.on('listening', r));
  base = `http://127.0.0.1:${server.address().port}`;
});
test.after(() => server.close());

async function get(p) {
  const res = await fetch(base + p);
  return { status: res.status, data: await res.json() };
}
async function post(p, body) {
  const res = await fetch(base + p, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  return { status: res.status, data: await res.json() };
}

// --- Region awareness -------------------------------------------------------

test('health (liveness) includes region + instance_id', async () => {
  const h = await get('/api/health');
  assert.equal(h.status, 200);
  assert.equal(h.data.ok, true);
  assert.equal(h.data.status, 'live');
  assert.equal(h.data.region, 'test-region-1');
  assert.equal(h.data.instance_id, 'test-instance-1');
  assert.equal(h.data.passports, 4, 'existing health fields are kept');
});

test('REGION / INSTANCE_ID: defaults, and malformed values are refused', () => {
  const d = resolveRuntimeIdentity({});
  assert.equal(d.region, 'local');
  assert.match(d.instance_id, /^[A-Za-z0-9._-]+-\d+$/);
  assert.throws(() => resolveRuntimeIdentity({ REGION: 'eu west' }), /REGION/);
  assert.throws(() => resolveRuntimeIdentity({ INSTANCE_ID: 'x'.repeat(65) }), /INSTANCE_ID/);
});

test('audit entries carry region + instance_id, covered by the hash chain', async () => {
  const r = await post('/api/verify', { passport_id: 'maya-002', receipt_id: 'RCP-missing' });
  assert.equal(r.status, 404);
  const a = await get('/api/audit?limit=1');
  const entry = a.data.attempts[0];
  assert.equal(entry.region, 'test-region-1');
  assert.equal(entry.instance_id, 'test-instance-1');
  assert.ok(audit.verifyDbChain(db).ok, 'chain verifies with region-aware entries');
  // Editing the region breaks the entry hash.
  assert.notEqual(audit.computeEntryHash(entry.prev_hash, { ...entry, region: 'elsewhere' }), entry.entry_hash);
  assert.notEqual(audit.computeEntryHash(entry.prev_hash, { ...entry, region: null, instance_id: null }), entry.entry_hash);
  // Entries without region/instance (pre-step-5) hash exactly as before.
  const legacy = { id: 1, passport_id: 'p', receipt_id: null, verdict: 'VERIFIED', reason: null, elapsed_ms: 1, created_at: 't' };
  assert.equal(audit.entryPayload(legacy), JSON.stringify([1, 'p', null, 'VERIFIED', null, 1, 't']));
});

// --- Startup safety -----------------------------------------------------------

test('startup refuses DEMO_SIGNING=1 in production mode', () => {
  assert.throws(() => assertSafeStartup({ NODE_ENV: 'production', DEMO_SIGNING: '1' }), (e) => e.code === 'demo_signing_refused');
  assert.doesNotThrow(() => assertSafeStartup({ NODE_ENV: 'production' }));
  assert.doesNotThrow(() => assertSafeStartup({ DEMO_SIGNING: '1' }), 'demo signing outside production is allowed');
  // And the real server process exits non-zero.
  const env = { ...process.env, NODE_ENV: 'production', DEMO_SIGNING: '1', PORT: '0', DB_PATH: path.join(TMP, 'refused.db') };
  const r = spawnSync(process.execPath, [path.join(__dirname, '..', 'src', 'server.js')], { env, encoding: 'utf8', timeout: 10000 });
  assert.equal(r.status, 1);
  assert.match(r.stderr, /DEMO_SIGNING=1 is refused/);
  assert.ok(!fs.existsSync(path.join(TMP, 'refused.db')), 'refused before opening the DB');
});

// --- Readiness ------------------------------------------------------------------

test('readiness passes when healthy, with a per-check breakdown', async () => {
  const r = await get('/api/ready');
  assert.equal(r.status, 200);
  assert.equal(r.data.ready, true);
  assert.equal(r.data.region, 'test-region-1');
  assert.equal(r.data.instance_id, 'test-instance-1');
  for (const name of ['db', 'keystore', 'revocation_list']) {
    assert.equal(r.data.checks[name].ok, true, `${name} check should pass`);
    assert.equal(typeof r.data.checks[name].elapsed_ms, 'number');
  }
  assert.ok(!JSON.stringify(r.data).includes('PRIVATE KEY'), 'no key material in readiness output');
});

test('readiness fails when the keystore cannot sign (unit)', () => {
  const broken = {
    kind: 'env',
    publicKey: () => keyStore.publicKey(),
    fingerprint: () => keyStore.fingerprint(),
    sign: () => { throw Object.assign(new Error('signer unavailable'), { code: 'signer_down' }); },
  };
  const r = checkReadiness({ db, keyStore: broken, cryptoLib });
  assert.equal(r.ready, false);
  assert.equal(r.checks.db.ok, true);
  assert.equal(r.checks.keystore.ok, false);
  assert.equal(r.checks.keystore.error, 'signer_down');
  assert.equal(r.checks.revocation_list.ok, false);
});

test('readiness fails when the DB is unreachable (unit)', () => {
  const other = openDb(path.join(TMP, 'closed.db'));
  other.close();
  const r = checkReadiness({ db: other, keyStore, cryptoLib });
  assert.equal(r.ready, false);
  assert.equal(r.checks.db.ok, false);
  assert.ok(r.checks.db.error);
  assert.equal(r.checks.revocation_list.ok, false, 'cannot build the list without the DB');
});

// --- Shared state across instances ----------------------------------------------

test('per-passport rate limit is one limit across two DB connections (two instances)', () => {
  const file = path.join(TMP, 'shared-limit.db');
  const dbA = openDb(file);
  const dbB = openDb(file);
  const limA = createPerPassportRateLimiter({ max: 3, windowMs: 60000, store: createSqliteStore(dbA) });
  const limB = createPerPassportRateLimiter({ max: 3, windowMs: 60000, store: createSqliteStore(dbB) });
  const fire = (lim) => {
    let status = 200;
    let passed = false;
    const res = { setHeader() {}, status(s) { status = s; return this; }, json() { return this; } };
    lim({ body: { passport_id: 'maya-002' }, params: {} }, res, () => { passed = true; });
    return passed ? 200 : status;
  };
  assert.deepEqual([fire(limA), fire(limB), fire(limA)], [200, 200, 200]);
  assert.equal(fire(limB), 429, 'the 4th hit trips the shared limit, whichever instance gets it');
  assert.equal(fire(limA), 429);
  dbA.close();
  dbB.close();
});

test('two server processes on one DB file share state (scripts/multi-instance-check.js)', { timeout: 60000 }, async () => {
  const result = await runMultiInstanceCheck({ dbPath: path.join(TMP, 'multi', 'shared.db') });
  const failed = result.checks.filter((c) => !c.ok);
  assert.deepEqual(failed, [], `failed checks: ${JSON.stringify(failed)}`);
  assert.ok(result.ok);
  const names = result.checks.map((c) => c.name).join('\n');
  assert.match(names, /B verifies the receipt A created/);
  assert.deepEqual(result.instances.map((i) => [i.region, i.instance_id]), [['region-a', 'instance-a'], ['region-b', 'instance-b']]);
});

// Last: closes this process's DB handle for good.
test('readiness is 503 when the DB is unreachable, liveness stays 200', async () => {
  db.close();
  const r = await get('/api/ready');
  assert.equal(r.status, 503);
  assert.equal(r.data.ready, false);
  assert.equal(r.data.status, 'not_ready');
  assert.equal(r.data.checks.db.ok, false);
  assert.equal(r.data.region, 'test-region-1');
  const h = await get('/api/health');
  assert.equal(h.status, 200, 'liveness must not fail on a DB outage');
  assert.equal(h.data.db, 'unavailable');
  assert.equal(h.data.passports, null);
});

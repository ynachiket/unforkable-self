'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const util = require('node:util');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');

// Key custody (PRODUCTION.md step 3): KeyStore selection policy, env-loaded
// issuer key, "no API returns a private key", and the rotation drill.
// This file runs the real server in PRODUCTION mode with an env-loaded
// issuer key (a throwaway key generated into a temp dir — nothing on disk
// in the repo, nothing committed).
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'unforkable-keystore-'));
const ISSUER_KEY_FILE = path.join(TMP, 'issuer.pem');
const issuerPrivatePem = crypto.generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' });
fs.writeFileSync(ISSUER_KEY_FILE, issuerPrivatePem, { mode: 0o600 });
const issuerPublicPem = crypto.createPublicKey(issuerPrivatePem).export({ type: 'spki', format: 'pem' });

process.env.DB_PATH = path.join(TMP, 'test.db');
process.env.PORT = '0';
process.env.NODE_ENV = 'production';
process.env.ISSUER_KEY_PATH = ISSUER_KEY_FILE;
process.env.PER_PASSPORT_RATE_LIMIT_MAX = '100';
delete process.env.ISSUER_PRIVATE_KEY;
delete process.env.DEMO_KEY_CUSTODY;
delete process.env.API_KEYS;
delete process.env.DEMO_SIGNING;
const { app, db, keyStore } = require('../src/server');
const cryptoLib = require('../src/crypto');
const { openDb } = require('../src/db');
const { buildRevocationList, recordRevocation } = require('../src/revocations');
const {
  KeyCustodyError, FileKeyStore, EnvKeyStore, createKeyStoreFromEnv,
} = require('../src/keystore');
const sdk = require('../src/verify-sdk');
const { runRotationDrill, verifyTransition } = require('../scripts/rotate-issuer-key');

const ROOT = path.join(__dirname, '..');
const execFileP = promisify(execFile);
const silent = { warn() {} };
const pemBody = (pem) => pem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
const tmpDb = () => openDb(path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'unforkable-ks-db-')), 't.db'));
const newKeyPem = () => crypto.generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' });
const custodyError = (code) => (err) => err instanceof KeyCustodyError && err.code === code;

let server, base;
test.before(async () => {
  server = app.listen(0);
  await new Promise((r) => server.on('listening', r));
  base = `http://127.0.0.1:${server.address().port}`;
});
test.after(() => server.close());

async function call(method, p, body) {
  const res = await fetch(base + p, {
    method, headers: { 'Content-Type': 'application/json' }, body: body ? JSON.stringify(body) : undefined,
  });
  return { status: res.status, text: await res.text() };
}

// --- Selection policy -------------------------------------------------------

test('demo custody is refused in production mode, even with DEMO_KEY_CUSTODY=1', () => {
  assert.throws(
    () => createKeyStoreFromEnv({ env: { NODE_ENV: 'production', DEMO_KEY_CUSTODY: '1' }, db: tmpDb(), logger: silent }),
    custodyError('demo_custody_refused'),
  );
});

test('no issuer key and no demo flag → startup refuses (no silent demo fallback)', () => {
  assert.throws(() => createKeyStoreFromEnv({ env: {}, db: tmpDb(), logger: silent }), custodyError('issuer_key_missing'));
  assert.throws(() => createKeyStoreFromEnv({ env: { DEMO_KEY_CUSTODY: 'true' }, db: tmpDb(), logger: silent }), custodyError('issuer_key_missing'));
});

test('demo custody only with explicit DEMO_KEY_CUSTODY=1 outside production, with a warning', () => {
  const warnings = [];
  const ks = createKeyStoreFromEnv({ env: { DEMO_KEY_CUSTODY: '1' }, db: tmpDb(), logger: { warn: (m) => warnings.push(m) } });
  assert.ok(ks instanceof FileKeyStore);
  assert.equal(ks.demo, true);
  assert.equal(warnings.length, 1);
  assert.match(warnings[0], /DEMO_KEY_CUSTODY=1/);
  assert.match(ks.describe().warning, /DEMO/);
});

test('configured but unreadable issuer key fails loudly — never falls back to demo', () => {
  const env = { ISSUER_KEY_PATH: path.join(TMP, 'does-not-exist.pem'), DEMO_KEY_CUSTODY: '1' };
  assert.throws(() => createKeyStoreFromEnv({ env, db: tmpDb(), logger: silent }), custodyError('issuer_key_unreadable'));

  const garbage = 'not-a-key-but-maybe-a-secret-value';
  assert.throws(
    () => createKeyStoreFromEnv({ env: { ISSUER_PRIVATE_KEY: garbage, DEMO_KEY_CUSTODY: '1' }, logger: silent }),
    (err) => err.code === 'issuer_key_invalid' && !err.message.includes(garbage),
  );
  const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({ type: 'pkcs8', format: 'pem' });
  assert.throws(() => createKeyStoreFromEnv({ env: { ISSUER_PRIVATE_KEY: rsa }, logger: silent }), custodyError('issuer_key_invalid'));
  assert.throws(
    () => createKeyStoreFromEnv({ env: { ISSUER_PRIVATE_KEY: newKeyPem(), ISSUER_KEY_PATH: ISSUER_KEY_FILE }, logger: silent }),
    custodyError('issuer_key_ambiguous'),
  );
});

test('server process exits non-zero with a FATAL message on bad custody config', async () => {
  const run = (env) => execFileP(process.execPath, [path.join(ROOT, 'src', 'server.js')], {
    env: { PATH: process.env.PATH, DB_PATH: path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'unforkable-ks-srv-')), 's.db'), PORT: '0', ...env },
    timeout: 10000,
  }).then(() => ({ code: 0, stderr: '' }), (err) => ({ code: err.code, stderr: err.stderr }));

  const prodDemo = await run({ NODE_ENV: 'production', DEMO_KEY_CUSTODY: '1' });
  assert.equal(prodDemo.code, 1);
  assert.match(prodDemo.stderr, /FATAL: issuer key custody: DEMO_KEY_CUSTODY=1 is refused/);

  const unreadable = await run({ ISSUER_KEY_PATH: path.join(TMP, 'missing.pem'), DEMO_KEY_CUSTODY: '1' });
  assert.equal(unreadable.code, 1);
  assert.match(unreadable.stderr, /FATAL: issuer key custody: Cannot read issuer key/);

  const nothing = await run({});
  assert.equal(nothing.code, 1);
  assert.match(nothing.stderr, /No issuer key configured/);
});

// --- Env key loads and signs -----------------------------------------------

test('env key loads (file path, inline PEM, \\n-escaped, base64) and signs', () => {
  const pem = newKeyPem();
  const pub = crypto.createPublicKey(pem).export({ type: 'spki', format: 'pem' });
  const variants = [
    { ISSUER_PRIVATE_KEY: pem },
    { ISSUER_PRIVATE_KEY: pem.replace(/\n/g, '\\n') },
    { ISSUER_PRIVATE_KEY: Buffer.from(pem).toString('base64') },
  ];
  for (const env of variants) {
    const ks = createKeyStoreFromEnv({ env, logger: silent });
    assert.ok(ks instanceof EnvKeyStore);
    assert.equal(ks.demo, false);
    assert.equal(ks.publicKey(), pub);
    const sig = ks.sign('hello issuer');
    assert.ok(cryptoLib.verifySignature(pub, 'hello issuer', sig));
  }
  const fromFile = createKeyStoreFromEnv({ env: { ISSUER_KEY_PATH: ISSUER_KEY_FILE }, logger: silent });
  assert.equal(fromFile.publicKey(), issuerPublicPem);
  assert.equal(fromFile.describe().source, 'file');
});

test('server in production mode signs revocation lists with the env key, never stored in the DB', async () => {
  assert.ok(keyStore instanceof EnvKeyStore);
  const health = JSON.parse((await call('GET', '/api/health')).text);
  assert.equal(health.key_custody.kind, 'env');
  assert.equal(health.key_custody.demo, false);
  assert.equal(health.key_custody.public_key_fingerprint, cryptoLib.fingerprint(issuerPublicPem));

  const list = JSON.parse((await call('GET', '/api/revocations')).text);
  assert.equal(list.public_key, issuerPublicPem);
  assert.equal(sdk.checkRevocationList(list, { issuerPublicKey: issuerPublicPem }).valid, true);

  const table = db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'issuer_key'").get();
  if (table) assert.equal(db.prepare('SELECT COUNT(*) AS n FROM issuer_key').get().n, 0);
});

// --- No API returns a private key ---------------------------------------------

test('no API response contains a private key (issuer or passport)', async () => {
  const created = await call('POST', '/api/passports', {
    holder: 'Key Custody Tester', attestor: 'test-agent', anchor_type: 'email', mandate_scope: 'travel', mandate_max_amount: 500,
  });
  assert.equal(created.status, 201);
  const pid = JSON.parse(created.text).id;
  const receipt = await call('POST', '/api/receipts', { passport_id: pid, action: 'book', merchant: 'Hotel', amount: 120, instruction: 'book' });
  assert.equal(receipt.status, 201);
  const rid = JSON.parse(receipt.text).id;

  const responses = [
    created, receipt,
    await call('GET', '/api/health'),
    await call('GET', '/api/revocations'),
    await call('GET', '/api/revocations/status'),
    await call('GET', '/api/passports'),
    await call('GET', '/api/passports?cohort=all'),
    await call('GET', `/api/passports/${pid}`),
    await call('GET', `/api/passports/${pid}/export`),
    await call('GET', `/api/receipts/${rid}`),
    await call('GET', '/api/receipts'),
    await call('POST', '/api/verify', { passport_id: pid, receipt_id: rid }),
    await call('GET', '/api/audit'),
    await call('POST', `/api/passports/${pid}/rotate`),
    await call('POST', `/api/passports/${pid}/sign`, { payload: 'x' }),
    await call('POST', `/api/passports/${pid}/revoke`),
    await call('GET', `/api/passports/${pid}/export`),
  ];

  const secrets = [pemBody(issuerPrivatePem)];
  for (const row of db.prepare('SELECT private_key FROM passports').all()) secrets.push(pemBody(row.private_key));
  for (const r of responses) {
    assert.doesNotMatch(r.text, /PRIVATE KEY/);
    assert.doesNotMatch(r.text, /private_key/);
    const flat = r.text.replace(/\\n/g, '').replace(/\s+/g, '');
    for (const s of secrets) assert.ok(!flat.includes(s), 'response leaked private key material');
  }
});

test('KeyStore objects never expose private key material via JSON or inspect', () => {
  const ks = new EnvKeyStore({ keyPath: ISSUER_KEY_FILE });
  const body = pemBody(issuerPrivatePem);
  for (const text of [JSON.stringify(ks), JSON.stringify({ ks }), util.inspect(ks, { depth: 5, showHidden: true })]) {
    assert.doesNotMatch(text, /PRIVATE KEY/);
    assert.ok(!text.replace(/\s+/g, '').includes(body));
  }
  assert.equal(typeof ks.privateKey, 'undefined');
  const demo = new FileKeyStore(tmpDb(), cryptoLib);
  assert.doesNotMatch(JSON.stringify(demo), /PRIVATE KEY/);
});

// --- Rotation drill -------------------------------------------------------------

test('rotation drill: new key re-signs the list, old lists still verify with the old key', () => {
  const drillDb = tmpDb();
  // A real revocation so the lists have content.
  drillDb.prepare(`INSERT INTO passports (id, passport_no, holder, role, attestor, anchor_type, anchor_detail,
    mandate_scope, mandate_detail, public_key, private_key, fingerprint, expires_at, created_at)
    VALUES ('p-drill', '900', 'Drill', '', 'a', 'email', '', 'travel', '', 'pk', 'sk', 'fp', '2099-01-01T00:00:00Z', '2026-01-01T00:00:00Z')`).run();
  recordRevocation(drillDb, 'p-drill');

  const oldKs = new EnvKeyStore({ keyPath: ISSUER_KEY_FILE });
  const cachedBefore = buildRevocationList(drillDb, cryptoLib, { keyStore: oldKs, now: Date.now() - 60000 });
  const outPath = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'unforkable-ks-rot-')), 'new-issuer.pem');
  const report = runRotationDrill({ db: drillDb, oldKeyStore: oldKs, outPath, oldLists: [{ label: 'cache', list: cachedBefore }] });

  assert.equal(report.ok, true, JSON.stringify(report.steps, null, 2));
  assert.notEqual(report.new_public_key_fingerprint, report.old_public_key_fingerprint);
  assert.equal(report.new_list.sequence, 1);
  assert.equal(report.new_list.entries[0].passport_id, 'p-drill');
  // Independent re-checks, not just trusting the report.
  assert.equal(sdk.checkRevocationList(cachedBefore, { issuerPublicKey: issuerPublicPem }).valid, true);
  assert.equal(sdk.checkRevocationList(report.old_list, { issuerPublicKey: issuerPublicPem }).valid, true);
  assert.equal(sdk.checkRevocationList(report.new_list, { issuerPublicKey: report.new_public_key }).valid, true);
  assert.equal(sdk.checkRevocationList(cachedBefore, { issuerPublicKey: report.new_public_key }).valid, false);
  assert.ok(verifyTransition(report.transition, issuerPublicPem));
  assert.ok(!verifyTransition({ ...report.transition, new_public_key: issuerPublicPem }, issuerPublicPem));
  assert.equal(fs.statSync(outPath).mode & 0o777, 0o600);
  assert.doesNotMatch(JSON.stringify(report), /PRIVATE KEY/);
  // Refuses to overwrite an existing key file.
  assert.throws(() => runRotationDrill({ db: drillDb, oldKeyStore: oldKs, outPath }), /EEXIST/);
});

test('rotation drill CLI passes against demo custody and prints no private key', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'unforkable-ks-cli-'));
  const out = path.join(dir, 'k', 'issuer.pem');
  const { stdout } = await execFileP(process.execPath, [
    path.join(ROOT, 'scripts', 'rotate-issuer-key.js'), '--db', path.join(dir, 'd.db'), '--out', out,
    '--save-lists', path.join(dir, 'lists'), '--json',
  ], { env: { PATH: process.env.PATH, DEMO_KEY_CUSTODY: '1' }, timeout: 15000 });
  const report = JSON.parse(stdout);
  assert.equal(report.ok, true);
  assert.equal(report.old_custody, 'file');
  assert.doesNotMatch(stdout, /PRIVATE KEY/);
  assert.ok(fs.existsSync(out));
  const savedOld = JSON.parse(fs.readFileSync(path.join(dir, 'lists', 'old-list.json'), 'utf8'));
  assert.equal(sdk.checkRevocationList(savedOld, { issuerPublicKey: report.old_public_key }).valid, true);

  // Second run with the saved old list as a pre-rotation cache, then the
  // same CLI refuses to clobber the key it just wrote.
  const again = await execFileP(process.execPath, [
    path.join(ROOT, 'scripts', 'rotate-issuer-key.js'), '--db', path.join(dir, 'd.db'),
    '--out', path.join(dir, 'k2.pem'), '--old-list', path.join(dir, 'lists', 'old-list.json'),
  ], { env: { PATH: process.env.PATH, DEMO_KEY_CUSTODY: '1' }, timeout: 15000 });
  assert.match(again.stdout, /PASSED/);
  assert.match(again.stdout, /old list old-list\.json still verifies with old public key/);
  const clobber = await execFileP(process.execPath, [
    path.join(ROOT, 'scripts', 'rotate-issuer-key.js'), '--db', path.join(dir, 'd.db'), '--out', out,
  ], { env: { PATH: process.env.PATH, DEMO_KEY_CUSTODY: '1' } }).catch((e) => e);
  assert.equal(clobber.code, 2);
  assert.match(clobber.stderr, /Refusing to overwrite/);
});

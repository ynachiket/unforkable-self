'use strict';
// PRODUCTION.md step 7 — compliance / data minimization.
//   - the data-minimization audit passes on a seeded DB (and fails when
//     it should: a PII column, a stored card number, a leaked key)
//   - no API response returns a private key or a card number
//   - the audit log holds nothing beyond passport id, receipt id, verdict
//     (+ reason code, timing, region, chain hashes) — no PII
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { execFileSync } = require('node:child_process');

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'unforkable-compliance-'));
process.env.DB_PATH = path.join(tmp, 'test.db');
process.env.DEMO_KEY_CUSTODY = '1'; // throwaway temp DB; issuer key lands in issuer_key — KI-2, and must still never leak
process.env.PER_PASSPORT_RATE_LIMIT_MAX = '1000';
process.env.RATE_LIMIT_MAX = '1000';
delete process.env.DEMO_SIGNING;
delete process.env.API_KEYS;
delete process.env.ISSUER_KEY_PATH;
delete process.env.ISSUER_PRIVATE_KEY;

const { app, db } = require('../src/server');
const cryptoLib = require('../src/crypto');
const { seedAlpha } = require('../src/alpha');
const { openDb } = require('../src/db');
const { detectPii, luhnValid } = require('../src/pii');
const audit = require('../scripts/data-minimization-audit');

const SCRIPT = path.join(__dirname, '..', 'scripts', 'data-minimization-audit.js');
// Well-known public TEST card numbers (Visa / Mastercard test PANs).
const TEST_CARDS = ['4111111111111111', '5555555555554444'];
const AUDIT_COLUMNS = Object.keys(audit.COLUMN_POLICY.verify_attempts);

let server, base;
const responses = []; // every API response body seen in this file
test.before(async () => {
  seedAlpha(db, cryptoLib);
  server = app.listen(0);
  await new Promise((r) => server.on('listening', r));
  base = `http://127.0.0.1:${server.address().port}`;
});
test.after(() => { server.close(); server.closeAllConnections(); });

async function call(method, p, body) {
  const res = await fetch(base + p, {
    method, headers: body ? { 'Content-Type': 'application/json' } : {}, body: body ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  responses.push({ label: `${method} ${p}`, text });
  let data;
  try { data = JSON.parse(text); } catch { data = text; }
  return { status: res.status, data, text };
}
const post = (p, body) => call('POST', p, body);
const get = (p) => call('GET', p);

function storedPrivateKeys() {
  const keys = db.prepare('SELECT private_key FROM passports').all().map((r) => r.private_key);
  try { keys.push(...db.prepare('SELECT private_key FROM issuer_key').all().map((r) => r.private_key)); } catch { /* no demo issuer key */ }
  return keys;
}
const pemBody = (pem) => pem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');

// --- detectors ---------------------------------------------------------------

test('PII detectors: card numbers need Luhn; hashes, timestamps, ids and decimals are not cards', () => {
  assert.ok(luhnValid('4111111111111111'));
  assert.ok(!luhnValid('4111111111111112'));
  for (const c of ['4111 1111 1111 1111', 'card 5555-5555-5555-4444.']) {
    assert.equal(detectPii(c)[0].type, 'card_number', c);
  }
  const notPii = [
    '2026-12-08T10:11:12.123Z', crypto.randomBytes(32).toString('hex'), crypto.randomBytes(64).toString('base64'),
    'RCP-002-MIF0ZX1Q-A1B2C3', '0.1234567890123456', '4111111111111112', '1765190000000', 'alpha-01', 'maya-002',
  ];
  for (const s of notPii) assert.deepEqual(detectPii(s), [], s);
  // Findings carry a masked hint, never the value.
  assert.ok(!JSON.stringify(detectPii('4111111111111111')).includes('4111111111111111'));
});

// --- the audit script ----------------------------------------------------------

test('data-minimization audit passes on a seeded DB (npm run audit:data, self-contained)', () => {
  const out = execFileSync(process.execPath, [SCRIPT, '--json'], {
    encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'],
    env: { ...process.env, DB_PATH: '', DEMO_KEY_CUSTODY: '' },
  });
  const report = JSON.parse(out);
  assert.equal(report.ok, true, JSON.stringify(report.findings, null, 2));
  assert.equal(report.summary.fail, 0);
  assert.ok(report.api_scanned.length >= 30, 'scans a meaningful set of API responses');
  assert.ok(report.ingest_probes.length >= 6);
  assert.ok(report.ingest_probes.every((p) => p.ok && p.status === 400), JSON.stringify(report.ingest_probes));
  // Known issues are reported every run, not hidden.
  const ki = report.known_issues.map((k) => k.id);
  assert.ok(ki.includes('KI-1') && ki.includes('KI-3'), ki.join(','));
  assert.ok(!out.includes('BEGIN PRIVATE KEY'), 'the report itself never contains key material');
});

test('data-minimization audit passes on this file\'s seeded DB (--db, read-only) and lists demo issuer custody as KI-2', async () => {
  // Make sure every table has rows (receipt, verify, rotation, revocation).
  const r = await post('/api/receipts', { passport_id: 'alpha-02', action: 'book', merchant: 'Nuitée Sandbox — Test Hotel 01', amount: 289, idempotency_key: crypto.randomUUID() });
  assert.equal(r.status, 201);
  await post('/api/verify', { passport_id: 'alpha-02', receipt_id: r.data.id });
  await get('/api/revocations');
  const schema = audit.auditSchema(db);
  const content = audit.auditContent(db);
  const report = audit.buildReport({ mode: 'db', schema, content });
  assert.equal(report.ok, true, JSON.stringify(report.findings, null, 2));
  assert.ok(report.known_issues.some((k) => k.id === 'KI-2' && k.columns.includes('issuer_key.private_key')));
});

test('data-minimization audit fails on a PII column, an unclassified column, a stored card number, and PII in the audit log', () => {
  const bad = openDb(path.join(tmp, 'bad.db'));
  bad.exec('ALTER TABLE receipts ADD COLUMN shipping_address TEXT');
  bad.exec('ALTER TABLE passports ADD COLUMN loyalty_tier TEXT');
  bad.prepare(`INSERT INTO passports (id, passport_no, holder, role, attestor, anchor_type, anchor_detail, mandate_scope, mandate_detail,
    public_key, private_key, fingerprint, expires_at, created_at) VALUES ('p-1','001','Zed Q','r','a','t','d','s','',?,?,?,?,?)`)
    .run('pub', 'priv', 'fp', new Date(Date.now() + 1e9).toISOString(), new Date().toISOString());
  bad.prepare(`INSERT INTO receipts (id, passport_id, action, instruction, merchant, amount, scope, payload, hash, signature, created_at)
    VALUES ('R1','p-1','pay','Pay with 4111 1111 1111 1111','Shop',10,'s','x','h','sig',?)`).run(new Date().toISOString());
  require('../src/audit').logAttempt(bad, { passport_id: 'p-1', receipt_id: 'R1', verdict: 'FAILED', reason: 'Zed Q tried to pay' });
  const schema = audit.auditSchema(bad);
  const content = audit.auditContent(bad);
  const checks = [...schema.findings, ...content.findings].map((f) => `${f.check}@${f.where}`);
  assert.ok(checks.includes('forbidden_pii_column@receipts.shipping_address'), checks.join('\n'));
  assert.ok(checks.includes('unclassified_column@passports.loyalty_tier'), checks.join('\n'));
  assert.ok(checks.includes('stored_card_number@receipts.instruction'), checks.join('\n'));
  assert.ok(checks.includes('audit_reason_free_text@verify_attempts.reason'), checks.join('\n'));
  assert.ok(checks.includes('audit_contains_holder_name@verify_attempts'), checks.join('\n'));
  assert.equal(audit.buildReport({ mode: 'db', schema, content }).ok, false);
  assert.ok(!JSON.stringify(content.findings).includes('4111 1111 1111 1111'), 'findings mask the value');
  bad.close();
});

test('API scan flags a leaked private key, card number, PII-named field, and echoed API key', () => {
  const pem = cryptoLib.generateKeypair().privateKeyPem;
  const leaky = { id: 'p-1', private_key: pem, note: 'card 4111111111111111', customer: { phone_number: 'x' }, echo: 'k-123' };
  const checks = audit.scanApiResponse('GET /leaky', leaky, { privateKeys: [pem], apiKey: 'k-123' }).map((f) => f.check);
  for (const c of ['response_private_key', 'response_private_key_material', 'response_card_number', 'response_field_secret', 'response_field_contact', 'response_echoes_api_key']) {
    assert.ok(checks.includes(c), `${c} in ${checks.join(',')}`);
  }
});

// --- API responses -------------------------------------------------------------

test('no API response returns a private key or a card number', async () => {
  // Exercise every route that returns passport / receipt / key data.
  const issued = await post('/api/passports', { holder: 'Compliance Holder', attestor: 'Agent', anchor_type: 'sandbox_test_account', mandate_scope: 'general', mandate_max_amount: 1000 });
  assert.equal(issued.status, 201);
  const pid = issued.data.id;
  const rc = await post('/api/receipts', { passport_id: pid, action: 'pay', merchant: 'Shop', amount: 25, instruction: 'Pay for one test night' });
  assert.equal(rc.status, 201);
  await post('/api/verify', { passport_id: pid, receipt_id: rc.data.id });
  await post('/api/verify', { passport_id: pid, receipt_id: rc.data.id, amount: 9999 }); // tamper → FAILED
  await post(`/api/passports/${pid}/rotate`, {});
  await post(`/api/passports/${pid}/renew`, { expires_days: 10 });
  await post('/api/passports/maya-002/sign', { payload: 'x' }); // demo signing off → 403
  for (const p of ['/api/health', '/api/ready', '/api/metrics', '/api/audit?limit=100', '/api/revocations', '/api/revocations/status',
    '/api/passports', '/api/passports?cohort=all', '/api/receipts', `/api/receipts?passport_id=${pid}`, `/api/receipts/${rc.data.id}`]) {
    assert.ok((await get(p)).status < 500, p);
  }
  for (const row of db.prepare('SELECT id FROM passports').all()) {
    await get(`/api/passports/${row.id}`);
    await get(`/api/passports/${row.id}/export`);
  }
  await post(`/api/passports/${pid}/revoke`, {});

  // Card numbers sent in stored fields are rejected — and not echoed back.
  for (const card of TEST_CARDS) {
    const spaced = card.replace(/(\d{4})(?=\d)/g, '$1 ');
    for (const body of [
      { passport_id: 'maya-002', action: 'pay', merchant: 'Shop', amount: 5, instruction: `card ${spaced}` },
      { passport_id: 'maya-002', action: 'pay', merchant: `Shop ${card}`, amount: 5 },
      { passport_id: 'maya-002', action: 'pay', merchant: 'Shop', amount: 5, booking_ref: card },
    ]) {
      const r = await post('/api/receipts', body);
      assert.equal(r.status, 400, JSON.stringify(body));
      assert.equal(r.data.error, 'sensitive_data_rejected');
      assert.ok(!r.text.includes(card) && !r.text.includes(spaced), 'rejection never echoes the value');
    }
    const p = await post('/api/passports', { holder: 'H', attestor: 'A', anchor_type: 'card', anchor_detail: `card ${card}`, mandate_scope: 's' });
    assert.equal(p.status, 400);
    assert.equal(p.data.field, 'anchor_detail');
  }

  const privateKeys = storedPrivateKeys();
  assert.ok(privateKeys.length >= 15, 'demo custody holds holder + issuer private keys (KI-1, KI-2)');
  assert.ok(responses.length >= 40);
  for (const { label, text } of responses) {
    assert.ok(!/PRIVATE KEY-----/.test(text), `${label} contains a PEM private key`);
    assert.ok(!/"private_?key"/i.test(text), `${label} has a private_key field`);
    for (const pk of privateKeys) assert.ok(!text.includes(pemBody(pk)), `${label} contains a stored private key`);
    for (const card of TEST_CARDS) assert.ok(!text.includes(card), `${label} contains a card number`);
    const cards = detectPii(text, { types: ['card_number'] });
    assert.deepEqual(cards, [], `${label} contains something card-shaped`);
  }
  // And nothing card-shaped made it into the DB.
  assert.ok(audit.auditContent(db).findings.every((f) => f.check !== 'stored_card_number'));
});

// --- audit log -------------------------------------------------------------------

test('audit log contains no PII beyond passport ID and verdict', async () => {
  const before = db.prepare('SELECT COUNT(*) AS n FROM verify_attempts').get().n;
  const r = await post('/api/receipts', { passport_id: 'jay-003', action: 'pay', merchant: 'Group Dinner Place', amount: 140, instruction: 'Dinner for 4, $35 each' });
  assert.equal(r.status, 201);
  await post('/api/verify', { passport_id: 'jay-003', receipt_id: r.data.id });
  await post('/api/verify', { passport_id: 'jay-003', receipt_id: r.data.id, amount: 1 });
  await post('/api/verify', { passport_id: 'no-such-passport', receipt_id: 'RCP-000-X' });
  // Caller-supplied PII as identifiers: rejected before the append-only log.
  for (const pid of [...TEST_CARDS, 'someone@example.test', 'Jay Smith', '-----BEGIN PRIVATE KEY-----']) {
    const v = await post('/api/verify', { passport_id: pid, receipt_id: 'RCP-1' });
    assert.equal(v.status, 400, pid);
  }
  const after = db.prepare('SELECT COUNT(*) AS n FROM verify_attempts').get().n;
  assert.equal(after - before, 3, 'only the three well-formed verifies were audited');
  // Nor did they become rate-limit buckets (the per-passport counters are persisted).
  const buckets = db.prepare('SELECT bucket FROM rate_limits').all().map((b) => b.bucket);
  for (const card of TEST_CARDS) assert.ok(!buckets.some((b) => b.includes(card)), 'card number stored as a rate-limit bucket');
  assert.ok(!buckets.some((b) => b.includes('@')), 'email stored as a rate-limit bucket');

  // Columns: the allowlist only.
  const cols = db.prepare('PRAGMA table_info(verify_attempts)').all().map((c) => c.name);
  assert.deepEqual(cols.filter((c) => !AUDIT_COLUMNS.includes(c)), []);

  // Values: ids, verdicts, reason codes — no holder names, merchants,
  // amounts, instructions, card numbers or emails.
  const holders = db.prepare('SELECT holder FROM passports').all().map((p) => p.holder);
  const merchants = db.prepare('SELECT DISTINCT merchant FROM receipts').all().map((m) => m.merchant);
  const instructions = db.prepare("SELECT DISTINCT instruction FROM receipts WHERE instruction != ''").all().map((m) => m.instruction);
  const rows = db.prepare('SELECT * FROM verify_attempts').all();
  assert.ok(rows.length >= 5);
  for (const row of rows) {
    assert.ok(['VERIFIED', 'FAILED'].includes(row.verdict));
    assert.ok(row.reason == null || /^[a-z0-9_]+$/.test(row.reason), `reason is a code: ${row.reason}`);
    assert.match(row.passport_id, /^[A-Za-z0-9][A-Za-z0-9._:-]*$/);
    const text = JSON.stringify(row);
    // Name / merchant matching on the caller-influenced fields (the
    // instance id is a hostname and the hashes are hex — not caller data).
    const callerText = JSON.stringify([row.passport_id, row.receipt_id, row.verdict, row.reason]);
    for (const h of holders) assert.ok(!callerText.includes(h), `audit row ${row.id} contains holder name`);
    for (const m of merchants) assert.ok(!callerText.includes(m), `audit row ${row.id} contains merchant`);
    for (const i of instructions) assert.ok(!callerText.includes(i), `audit row ${row.id} contains instruction`);
    assert.deepEqual(detectPii(text), [], `audit row ${row.id} contains PII`);
  }
  assert.deepEqual(audit.auditLogChecks(db), []);

  // Same over the API: GET /api/audit entries expose only allowlisted fields.
  const listed = await get('/api/audit?limit=100');
  for (const e of listed.data.attempts) {
    assert.deepEqual(Object.keys(e).filter((k) => !AUDIT_COLUMNS.includes(k)), [], `audit entry ${e.id} has extra fields`);
  }
  assert.ok(!holders.some((h) => listed.text.includes(h)));
  // The chain still verifies (nothing was edited to make this pass).
  assert.equal(require('../src/audit').verifyDbChain(db).ok, true);
});

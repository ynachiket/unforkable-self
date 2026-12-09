#!/usr/bin/env node
'use strict';
// Multi-instance smoke check (PRODUCTION.md step 5).
//
// Starts TWO real server processes (node src/server.js) on different
// ports, both pointed at the SAME SQLite file, with the same issuer key
// and API key but different REGION / INSTANCE_ID labels — the local
// stand-in for two active-active instances behind a balancer. Then:
//
//   1. both instances answer GET /api/ready with 200, and report their
//      own region / instance_id;
//   2. a receipt created on instance A verifies (VERIFIED) on instance B;
//   3. an Idempotency-Key replay sent to B returns A's original receipt;
//   4. a revocation made on B is in A's signed revocation list, and A
//      refuses a new receipt for that passport;
//   5. the per-passport rate limit is shared: hits split across A and B
//      trip ONE limit, not two;
//   6. the audit log has entries from both instance ids and the hash
//      chain still verifies end to end.
//
// Nothing external: no cloud regions, no load balancer. The issuer key
// is generated in memory for this run and passed via env — never written
// to disk. The DB lives in a fresh temp dir unless --db is given.
//
// Usage:
//   node scripts/multi-instance-check.js            # temp DB, exit 0 iff all pass
//   node scripts/multi-instance-check.js --db /tmp/x/shared.db --json
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { verifyChain } = require('../src/audit');
const { verifyRevocationList } = require('../src/revocations');
const cryptoLib = require('../src/crypto');

const SERVER = path.join(__dirname, '..', 'src', 'server.js');
const PER_PASSPORT_MAX = 5;

function startInstance({ name, env, timeoutMs = 15000 }) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [SERVER], { env, stdio: ['ignore', 'pipe', 'pipe'] });
    let output = '';
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new Error(`${name}: did not start within ${timeoutMs}ms\n${output}`));
    }, timeoutMs);
    const onData = (chunk) => {
      output += chunk;
      const m = output.match(/listening on http:\/\/localhost:(\d+)/);
      if (m) {
        clearTimeout(timer);
        child.stdout.off('data', onData);
        resolve({ name, child, base: `http://127.0.0.1:${m[1]}`, output: () => output });
      }
    };
    child.stdout.on('data', onData);
    child.stderr.on('data', (c) => { output += c; });
    child.on('exit', (code) => {
      clearTimeout(timer);
      reject(new Error(`${name}: exited with code ${code} before listening\n${output}`));
    });
  });
}

function stopInstance(inst) {
  return new Promise((resolve) => {
    if (!inst || inst.child.exitCode !== null) return resolve();
    inst.child.removeAllListeners('exit');
    inst.child.once('exit', () => resolve());
    inst.child.kill('SIGTERM');
    setTimeout(() => { inst.child.kill('SIGKILL'); resolve(); }, 3000).unref();
  });
}

// Runs the check. opts: { dbPath, log }. Returns
// { ok, dbPath, instances: [{ name, base, region, instance_id }], checks: [{ name, ok, detail }] }.
async function runMultiInstanceCheck({ dbPath, log = () => {} } = {}) {
  const db = dbPath || path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'unforkable-multi-')), 'shared.db');
  const { privateKey } = crypto.generateKeyPairSync('ed25519');
  const issuerPem = privateKey.export({ type: 'pkcs8', format: 'pem' });
  const apiKey = crypto.randomBytes(24).toString('hex');
  const baseEnv = { ...process.env };
  for (const k of ['PORT', 'DEMO_KEY_CUSTODY', 'ISSUER_KEY_PATH', 'DEMO_SIGNING', 'REGION', 'INSTANCE_ID']) delete baseEnv[k];
  Object.assign(baseEnv, {
    DB_PATH: db,
    PORT: '0',
    ISSUER_PRIVATE_KEY: issuerPem,
    API_KEYS: apiKey,
    RATE_LIMIT_MAX: '1000',
    PER_PASSPORT_RATE_LIMIT_MAX: String(PER_PASSPORT_MAX),
    PER_PASSPORT_RATE_LIMIT_WINDOW_MS: '60000',
  });
  const checks = [];
  const check = (name, ok, detail = '') => {
    checks.push({ name, ok: !!ok, detail });
    log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? ` — ${detail}` : ''}`);
    return !!ok;
  };
  const call = async (inst, method, p, body, headers = {}) => {
    const res = await fetch(inst.base + p, {
      method,
      headers: { 'Content-Type': 'application/json', 'X-API-Key': apiKey, ...headers },
      body: body ? JSON.stringify(body) : undefined,
    });
    let data = null;
    try { data = await res.json(); } catch { /* non-JSON */ }
    return { status: res.status, data };
  };

  let a;
  let b;
  const instances = [];
  try {
    // Start A first so it runs migrations + seed; B then attaches to the
    // existing file (concurrent first start is also safe — seed and the
    // migrations take the write lock — but sequential keeps output clean).
    a = await startInstance({ name: 'A', env: { ...baseEnv, REGION: 'region-a', INSTANCE_ID: 'instance-a' } });
    b = await startInstance({ name: 'B', env: { ...baseEnv, REGION: 'region-b', INSTANCE_ID: 'instance-b' } });
    log(`A ${a.base}  B ${b.base}  shared DB ${db}`);

    // 1. Readiness on both.
    for (const [inst, region, id] of [[a, 'region-a', 'instance-a'], [b, 'region-b', 'instance-b']]) {
      const r = await call(inst, 'GET', '/api/ready');
      instances.push({ name: inst.name, base: inst.base, region: r.data?.region, instance_id: r.data?.instance_id });
      check(`${inst.name} /api/ready is 200`, r.status === 200 && r.data?.ready === true,
        `status ${r.status}${r.data?.checks ? `, checks ${Object.entries(r.data.checks).map(([k, v]) => `${k}=${v.ok}`).join(' ')}` : ''}`);
      check(`${inst.name} reports its own region/instance`, r.data?.region === region && r.data?.instance_id === id,
        `${r.data?.region}/${r.data?.instance_id}`);
    }

    // 2. Receipt created on A verifies on B.
    const idemKey = `multi-${crypto.randomUUID()}`;
    const receiptBody = { passport_id: 'maya-002', action: 'book', merchant: 'Multi-instance smoke', amount: 42 };
    const created = await call(a, 'POST', '/api/receipts', receiptBody, { 'Idempotency-Key': idemKey });
    check('A creates a receipt', created.status === 201 && created.data?.id, `status ${created.status} ${created.data?.id || ''}`);
    const receiptId = created.data?.id;
    const onB = await call(b, 'GET', `/api/receipts/${encodeURIComponent(receiptId)}`);
    check('B reads the receipt A wrote', onB.status === 200 && onB.data?.signature === created.data?.signature, `status ${onB.status}`);
    const verified = await call(b, 'POST', '/api/verify', { passport_id: 'maya-002', receipt_id: receiptId });
    check('B verifies the receipt A created', verified.status === 200 && verified.data?.verdict === 'VERIFIED',
      `verdict ${verified.data?.verdict}`);

    // 3. Idempotency is shared: the same key replayed on B returns A's receipt.
    const replay = await call(b, 'POST', '/api/receipts', receiptBody, { 'Idempotency-Key': idemKey });
    check('Idempotency-Key replay on B returns the receipt A created', replay.status === 200 && replay.data?.id === receiptId,
      `status ${replay.status} id ${replay.data?.id}`);

    // 4. Revocation on B is seen by A.
    const fresh = await call(a, 'POST', '/api/passports', {
      holder: 'Smoke Test', attestor: 'smoke agent', anchor_type: 'test', mandate_scope: 'smoke', mandate_max_amount: 100,
    });
    check('A issues a passport', fresh.status === 201, `status ${fresh.status}`);
    const revoked = await call(b, 'POST', `/api/passports/${fresh.data?.id}/revoke`);
    check('B revokes it', revoked.status === 200 && revoked.data?.revoked === true, `status ${revoked.status} seq ${revoked.data?.revocation_sequence}`);
    const listA = await call(a, 'GET', '/api/revocations');
    const listValid = verifyRevocationList(listA.data, cryptoLib).valid;
    check('A serves a signed revocation list containing B\'s revocation',
      listValid && listA.data.entries.some((e) => e.passport_id === fresh.data?.id) && listA.data.sequence >= revoked.data?.revocation_sequence,
      `valid=${listValid} sequence=${listA.data?.sequence}`);
    const refused = await call(a, 'POST', '/api/receipts', { passport_id: fresh.data?.id, action: 'book', merchant: 'x', amount: 1 });
    check('A refuses a receipt for the passport B revoked', refused.status === 422 && refused.data?.error === 'revoked', `status ${refused.status}`);

    // 5. Per-passport limit is shared across instances.
    const statuses = [];
    for (let i = 0; i < PER_PASSPORT_MAX; i++) {
      const inst = i % 2 === 0 ? a : b;
      statuses.push((await call(inst, 'POST', '/api/verify', { passport_id: 'dario-005', receipt_id: 'RCP-none' })).status);
    }
    const over = await call(b, 'POST', '/api/verify', { passport_id: 'dario-005', receipt_id: 'RCP-none' });
    check(`per-passport limit is shared (${PER_PASSPORT_MAX} hits split A/B, next one is 429)`,
      statuses.every((s) => s !== 429) && over.status === 429 && over.data?.scope === 'per_passport',
      `statuses ${statuses.join(',')} then ${over.status}`);

    // 6. Audit log: entries from both instances, one intact chain.
    const entries = [];
    let after = 0;
    for (;;) {
      const page = await call(a, 'GET', `/api/audit?after_id=${after}&limit=100`);
      if (!page.data?.attempts?.length) break;
      entries.push(...page.data.attempts);
      after = page.data.attempts[page.data.attempts.length - 1].id;
    }
    const writers = new Set(entries.map((e) => e.instance_id));
    check('audit log has entries from both instances', writers.has('instance-a') && writers.has('instance-b'),
      `writers ${[...writers].join(',')}`);
    const chain = verifyChain(entries);
    check('audit hash chain verifies across both writers', chain.ok, chain.ok ? `${chain.length} entries` : JSON.stringify(chain.errors.slice(0, 3)));
  } catch (err) {
    check('run completed', false, err.message);
  } finally {
    await stopInstance(a);
    await stopInstance(b);
  }
  return { ok: checks.length > 0 && checks.every((c) => c.ok), dbPath: db, instances, checks };
}

if (require.main === module) {
  const args = process.argv.slice(2);
  const json = args.includes('--json');
  const dbIdx = args.indexOf('--db');
  const dbPath = dbIdx >= 0 ? path.resolve(args[dbIdx + 1]) : undefined;
  runMultiInstanceCheck({ dbPath, log: json ? () => {} : (l) => console.log(l) }).then((result) => {
    if (json) console.log(JSON.stringify(result, null, 2));
    else console.log(result.ok ? '\nOK — two instances share one state via the DB.' : '\nFAILED — see above.');
    process.exit(result.ok ? 0 : 1);
  });
}

module.exports = { runMultiInstanceCheck, startInstance, stopInstance };

'use strict';
// One-command demo: `npm run demo`
// Spins up the real server against a fresh temp DB, then walks the
// whole story for Maya (№002): seed → signed receipt → verify
// (VERIFIED) → tamper the amount → verify again (FAILED) → audit trail.
// Prints VERIFIED / FAILED lines and exits 0 only if the story holds.
// No real keys, no network beyond localhost.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

process.env.DB_PATH = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'unforkable-demo-')), 'demo.db');
delete process.env.API_KEYS; // demo mode: open, like a fresh local run
delete process.env.DEMO_SIGNING;

process.env.DEMO_KEY_CUSTODY = '1'; // demo issuer-key custody, throwaway temp DB (PRODUCTION.md step 3)
const { app } = require('../src/server');

const log = (label, value) => console.log(`  ${label}: ${value}`);
let failures = 0;
function check(label, ok, detail) {
  console.log(`${ok ? '✓' : '✗'} ${label}${detail ? ` — ${detail}` : ''}`);
  if (!ok) failures += 1;
}

async function main() {
  const server = app.listen(0);
  await new Promise((r) => server.on('listening', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  console.log('The Unforkable Self — demo');
  console.log(`Server: ${base} (fresh temp DB, 4 seeded personas)`);
  try {
    const post = async (p, body) => {
      const res = await fetch(base + p, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      return { status: res.status, data: await res.json() };
    };
    const get = async (p) => {
      const res = await fetch(base + p);
      return { status: res.status, data: await res.json() };
    };

    const health = await get('/api/health');
    check('Health ok, 4 seeded passports', health.status === 200 && health.data.passports === 4,
      `${health.data.passports} passports, ${health.data.receipts} receipts`);

    // 1. Maya books the drop — $189.99, inside her $220 mandate.
    const receipt = await post('/api/receipts', {
      passport_id: 'maya-002', action: 'book',
      instruction: 'Get me the limited drop — my size only',
      merchant: 'NikeAI demo merchant', amount: 189.99,
    });
    check('Signed receipt created', receipt.status === 201, receipt.data.id || receipt.data.error);
    if (receipt.status === 201) {
      log('Receipt', receipt.data.id);
      log('SHA-256', receipt.data.hash.slice(0, 32) + '…');
    }

    // 2. Verify it — should be VERIFIED.
    const ok = await post('/api/verify', { passport_id: 'maya-002', receipt_id: receipt.data.id });
    check('Verify original receipt → VERIFIED', ok.data.verdict === 'VERIFIED',
      `${ok.data.elapsed_ms?.toFixed(2)} ms`);

    // 3. Tamper: same receipt, amount changed to $999 — must FAIL.
    const tampered = await post('/api/verify', {
      passport_id: 'maya-002', receipt_id: receipt.data.id, amount: 999,
    });
    check('Verify tampered amount ($999) → FAILED / receipt_integrity',
      tampered.data.verdict === 'FAILED' && tampered.data.reason === 'receipt_integrity',
      tampered.data.reason);

    // 4. The receipt knows it was verified once (the tamper attempt doesn't count).
    const after = await get(`/api/receipts/${receipt.data.id}`);
    check('Receipt verified_count is 1', after.data.verified_count === 1,
      `verified_count=${after.data.verified_count}`);

    // 5. Audit trail recorded both attempts.
    const audit = await get('/api/audit?limit=10');
    check('Audit trail has both attempts', audit.data.total === 2 && audit.data.verified === 1 && audit.data.failed === 1,
      `${audit.data.verified} verified, ${audit.data.failed} failed`);

    // 6. Renewal works: Maya's passport gets a fresh expiry.
    // 720 days, so the new date is visibly later than the seeded one.
    const before = (await get('/api/passports/maya-002')).data;
    const renewed = await post('/api/passports/maya-002/renew', { expires_days: 720 });
    check('Renew passport 720 days', renewed.status === 200
      && new Date(renewed.data.expires_at) > new Date(before.expires_at),
      `was ${before.expires_at.slice(0, 10)}, now ${renewed.data.expires_at.slice(0, 10)}`);
  } finally {
    server.close();
  }
  console.log(failures === 0 ? '\nDEMO PASS — every check held.' : `\nDEMO FAIL — ${failures} check(s) failed.`);
  process.exit(failures === 0 ? 0 : 1);
}

main().catch((e) => { console.error('DEMO ERROR', e); process.exit(1); });

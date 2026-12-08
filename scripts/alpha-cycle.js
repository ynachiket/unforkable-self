'use strict';
// Nuitée Alpha booking cycle: `npm run alpha:cycle`
// Spins up the real server against a fresh temp DB, seeds the demo personas
// + the 10 alpha travellers, then walks one full test stay for
// Alpha Traveller 01 — book → pay → modify → cancel — each step producing
// an AP2-style signed receipt under one booking_ref (ALPHA-BKG-001), each
// verified through POST /api/verify, then a tamper test on the cancel
// receipt. Prints VERIFIED / FAILED lines and exits 0 only if the cycle
// holds. No real keys, no network beyond localhost.
// Note the per-passport rate limit (10/min shared across receipts + verify
// for one passport): this cycle makes 4 receipts + 5 verify attempts = 9,
// so it stays inside the cap by design.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

process.env.DB_PATH = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'unforkable-alpha-')), 'alpha.db');
delete process.env.API_KEYS; // demo mode: open, like a fresh local run
delete process.env.DEMO_SIGNING;

const cryptoLib = require('../src/crypto');
process.env.DEMO_KEY_CUSTODY = '1'; // demo issuer-key custody, throwaway temp DB (PRODUCTION.md step 3)
const { app, db } = require('../src/server');
const { ALPHA_BOOKING_REF, ALPHA_CYCLE, ALPHA_MERCHANT, seedAlpha } = require('../src/alpha');

const log = (label, value) => console.log(`  ${label}: ${value}`);
let failures = 0;
function check(label, ok, detail) {
  console.log(`${ok ? '✓' : '✗'} ${label}${detail ? ` — ${detail}` : ''}`);
  if (!ok) failures += 1;
}

async function main() {
  const seeded = seedAlpha(db, cryptoLib);
  const server = app.listen(0);
  await new Promise((r) => server.on('listening', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  console.log('The Unforkable Self — Nuitée Alpha booking cycle');
  console.log(`Server: ${base} (fresh temp DB, 4 demo personas + ${seeded.created.length} alpha travellers)`);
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
    check('Health ok, 14 passports (4 demo + 10 alpha)', health.status === 200 && health.data.passports === 14,
      `${health.data.passports} passports`);

    const list = await get('/api/passports');
    check('Default listing still shows only the 4 demo personas',
      list.data.length === 4 && list.data.every((p) => p.cohort === 'demo'),
      `${list.data.length} passports listed`);
    const alpha = await get('/api/passports?cohort=alpha');
    check('Alpha listing shows the 10 test travellers',
      alpha.data.length === 10 && alpha.data.every((p) => p.cohort === 'alpha'),
      `${alpha.data.length} alpha travellers`);

    // One test stay for Alpha Traveller 01, four signed receipts.
    const receipts = {};
    for (const step of ALPHA_CYCLE) {
      const r = await post('/api/receipts', {
        passport_id: 'alpha-01', action: step.action, instruction: step.instruction,
        merchant: ALPHA_MERCHANT, amount: step.amount, booking_ref: ALPHA_BOOKING_REF,
      });
      const ok = r.status === 201 && r.data.booking_ref === ALPHA_BOOKING_REF;
      check(`${step.action} receipt created ($${step.amount.toFixed(2)})`, ok, r.data.id || r.data.error);
      if (ok) {
        receipts[step.action] = r.data;
        log(`${step.action} receipt`, r.data.id);
      }
    }

    // Every receipt verifies, fast.
    for (const step of ALPHA_CYCLE) {
      const receipt = receipts[step.action];
      if (!receipt) continue;
      const v = await post('/api/verify', { passport_id: 'alpha-01', receipt_id: receipt.id });
      check(`Verify ${step.action} receipt → VERIFIED`, v.data.verdict === 'VERIFIED',
        `${v.data.elapsed_ms?.toFixed(2)} ms`);
      if (v.data.verdict === 'VERIFIED' && v.data.elapsed_ms >= 100) {
        check(`Verify ${step.action} under 100ms (Alpha bar: p95 < 100ms)`, false,
          `${v.data.elapsed_ms.toFixed(2)} ms`);
      }
    }

    // Tamper: the cancel receipt with a changed amount must FAIL.
    if (receipts.cancel) {
      const tampered = await post('/api/verify', {
        passport_id: 'alpha-01', receipt_id: receipts.cancel.id, amount: 999,
      });
      check('Verify tampered cancel receipt ($999) → FAILED / receipt_integrity',
        tampered.data.verdict === 'FAILED' && tampered.data.reason === 'receipt_integrity',
        tampered.data.reason);
    }

    // The book receipt was verified exactly once (tamper attempt doesn't count).
    if (receipts.book) {
      const after = await get(`/api/receipts/${receipts.book.id}`);
      check('Book receipt verified_count is 1', after.data.verified_count === 1,
        `verified_count=${after.data.verified_count}`);
    }

    // Audit trail: 4 good verifies + 1 tampered attempt.
    const audit = await get('/api/audit?limit=20');
    check('Audit trail has all 5 attempts', audit.data.total === 5 && audit.data.verified === 4 && audit.data.failed === 1,
      `${audit.data.verified} verified, ${audit.data.failed} failed`);
  } finally {
    server.close();
  }
  console.log(failures === 0 ? '\nALPHA CYCLE PASS — book → pay → modify → cancel all verified.' : `\nALPHA CYCLE FAIL — ${failures} check(s) failed.`);
  process.exit(failures === 0 ? 0 : 1);
}

main().catch((e) => { console.error('ALPHA CYCLE ERROR', e); process.exit(1); });

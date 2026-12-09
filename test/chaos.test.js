'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');
const { runChaosSuite, classifyResponse } = require('../scripts/chaos-test');

// Chaos suite (PRODUCTION.md step 6): scripts/chaos-test.js starts a real
// server on a temp DB, kills it mid-verify, overloads it, corrupts
// receipts and revokes mid-transaction. The client must always get a safe
// answer — never a false VERIFIED.

test('merchant client classification: only a 200 VERIFIED for the asked receipt is VERIFIED', () => {
  const body = { passport_id: 'p', receipt_id: 'R1' };
  assert.equal(classifyResponse(200, JSON.stringify({ verdict: 'VERIFIED' }), body).decision, 'VERIFIED');
  assert.equal(classifyResponse(200, JSON.stringify({ verdict: 'VERIFIED', receipt_id: 'R2' }), body).decision, 'FAIL_CLOSED');
  assert.equal(classifyResponse(200, '{"verdict":"VERI', body).decision, 'FAIL_CLOSED'); // truncated body
  assert.equal(classifyResponse(500, 'Internal Server Error', body).decision, 'FAIL_CLOSED');
  assert.equal(classifyResponse(503, JSON.stringify({ error: 'load_shedding' }), body).decision, 'RETRY');
  assert.equal(classifyResponse(200, JSON.stringify({ verdict: 'FAILED', reason: 'revoked' }), body).decision, 'FAILED');
});

test('chaos suite passes: kill -9 mid-verify, overload, corrupt receipt, revoke mid-transaction', { timeout: 120000 }, async () => {
  const report = await runChaosSuite();
  const failed = report.checks.filter((c) => !c.ok);
  assert.deepEqual(failed, [], JSON.stringify(failed, null, 2));
  const scenarios = new Set(report.checks.map((c) => c.scenario));
  for (const s of ['kill-mid-verify', 'overload', 'corrupt-receipt', 'revoke-mid-transaction']) assert.ok(scenarios.has(s), `scenario ${s} ran`);
  assert.ok(report.checks.length >= 30);
  // The headline property, checked explicitly.
  assert.ok(report.checks.find((c) => c.name === 'no false VERIFIED across the crash').ok);
});

test('npm run chaos CLI exits 0 with a JSON report', { timeout: 120000 }, async () => {
  const { stdout } = await promisify(execFile)(process.execPath, [path.join(__dirname, '..', 'scripts', 'chaos-test.js'), '--json'],
    { encoding: 'utf8', maxBuffer: 10 * 1024 * 1024 });
  const report = JSON.parse(stdout);
  assert.equal(report.ok, true);
});

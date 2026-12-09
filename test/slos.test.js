'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');

// SLO metrics + load shedding (PRODUCTION.md step 6, docs/SLOS.md):
// GET /api/metrics, verify outcome/latency accounting, 503 load_shedding
// above MAX_CONCURRENT_VERIFY, and the existing rate limits still intact.
process.env.DB_PATH = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'unforkable-slos-')), 'test.db');
process.env.PORT = '0';
process.env.DEMO_KEY_CUSTODY = '1'; // throwaway temp DB
process.env.MAX_CONCURRENT_VERIFY = '2';
process.env.LOAD_SHED_RETRY_AFTER_SECONDS = '3';
process.env.PER_PASSPORT_RATE_LIMIT_MAX = '5';
delete process.env.API_KEYS;
delete process.env.RATE_LIMIT_MAX;
const { app, metrics: serverMetrics } = require('../src/server');
const m = require('../src/metrics');
const { heldVerify } = require('../scripts/chaos-test');

let server, base, port;
test.before(async () => {
  server = app.listen(0);
  await new Promise((r) => server.on('listening', r));
  port = server.address().port;
  base = `http://127.0.0.1:${port}`;
});
test.after(() => server.close());

async function post(p, body) {
  const res = await fetch(base + p, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  return { status: res.status, headers: res.headers, data: await res.json() };
}
async function scrape() {
  const res = await fetch(`${base}/api/metrics`);
  assert.equal(res.status, 200);
  assert.match(res.headers.get('content-type'), /^text\/plain/);
  const text = await res.text();
  return { text, v: m.parseMetrics(text) };
}
const outcome = (v, o) => v[`unforkable_verify_requests_total{outcome="${o}"}`];
async function waitFor(pred, ms = 2000) {
  const end = Date.now() + ms;
  while (Date.now() < end) { if (await pred()) return true; await new Promise((r) => setTimeout(r, 5)); }
  return false;
}

// --- Unit: histogram + error-rate math -------------------------------------

test('histogram: cumulative buckets include SLO thresholds; quantiles interpolate', () => {
  assert.ok(m.LATENCY_BUCKETS_SECONDS.includes(0.1) && m.LATENCY_BUCKETS_SECONDS.includes(0.25));
  const h = m.createHistogram();
  assert.equal(h.quantile(0.95), null);
  for (let i = 0; i < 90; i++) h.observe(0.004);
  for (let i = 0; i < 9; i++) h.observe(0.2);
  h.observe(10);
  const cum = Object.fromEntries(h.cumulative().map((b) => [b.le, b.count]));
  assert.equal(cum[0.005], 90);
  assert.equal(cum[0.1], 90);
  assert.equal(cum[0.25], 99);
  assert.equal(cum[Infinity], 100);
  assert.equal(h.count, 100);
  assert.ok(h.quantile(0.5) <= 0.005);
  assert.ok(h.quantile(0.95) > 0.1 && h.quantile(0.95) <= 0.25);
  assert.equal(h.quantile(0.999), 5); // +Inf bucket → last finite bound
});

test('error rate: errors + shed over answered; FAILED verdicts and aborts are not errors', () => {
  const mm = m.createMetrics({ maxConcurrentVerify: 5 });
  assert.equal(mm.errorRate(), 0);
  mm.record('verified', 0.01);
  mm.record('failed', 0.01);
  mm.record('rejected', 0.001);
  mm.record('aborted', null);
  assert.equal(mm.errorRate(), 0);
  mm.record('error', 0.02);
  mm.record('shed', null);
  assert.equal(mm.errorRate(), 2 / 5);
  assert.equal(mm.latency.count, 4); // shed + aborted are not latency samples
});

test('MAX_CONCURRENT_VERIFY: default 50, garbage refused', () => {
  assert.equal(m.positiveIntFromEnv({}, 'MAX_CONCURRENT_VERIFY', 50), 50);
  assert.equal(m.positiveIntFromEnv({ MAX_CONCURRENT_VERIFY: '7' }, 'MAX_CONCURRENT_VERIFY', 50), 7);
  for (const bad of ['0', '-1', 'abc', '1.5']) {
    assert.throws(() => m.positiveIntFromEnv({ MAX_CONCURRENT_VERIFY: bad }, 'MAX_CONCURRENT_VERIFY', 50), /positive integer/);
  }
  assert.equal(serverMetrics.state.maxConcurrentVerify, 2); // env applied
});

// --- Integration: /api/metrics ---------------------------------------------

test('GET /api/metrics reports uptime, revocation lag, latency histogram and error rate', async () => {
  const { text, v } = await scrape();
  for (const name of ['unforkable_uptime_seconds', 'unforkable_verify_error_rate', 'unforkable_verify_shed_total',
    'unforkable_revocation_lag_seconds', 'unforkable_revocation_lag_bound_seconds', 'unforkable_verify_max_concurrent']) {
    assert.ok(name in v, `missing ${name}`);
  }
  assert.match(text, /# TYPE unforkable_verify_latency_seconds histogram/);
  assert.ok(v.unforkable_uptime_seconds > 0);
  assert.equal(v.unforkable_revocation_status_up, 1);
  assert.ok(v.unforkable_revocation_lag_seconds >= 0 && v.unforkable_revocation_lag_seconds < 15);
  assert.equal(v.unforkable_revocation_lag_bound_seconds, 15);
  assert.equal(v.unforkable_verify_max_concurrent, 2);
  assert.match(text, /unforkable_info\{region="local",instance_id="[^"]+"\} 1/);
  assert.doesNotMatch(text, /PRIVATE KEY/);
});

test('verify outcomes are counted, latency observed; FAILED verdicts do not raise the error rate', async () => {
  const before = (await scrape()).v;
  const r = await post('/api/receipts', { passport_id: 'jay-003', action: 'book', merchant: 'SLO test', amount: 10 });
  assert.equal(r.status, 201);
  assert.equal((await post('/api/verify', { passport_id: 'jay-003', receipt_id: r.data.id })).data.verdict, 'VERIFIED');
  assert.equal((await post('/api/verify', { passport_id: 'jay-003', receipt_id: r.data.id, amount: 99 })).data.verdict, 'FAILED');
  assert.equal((await post('/api/verify', { passport_id: 'nobody', receipt_id: 'x' })).status, 404); // FAILED verdict, 404
  assert.equal((await post('/api/verify', {})).status, 400); // rejected
  const { v, text } = await scrape();
  assert.equal(outcome(v, 'verified') - outcome(before, 'verified'), 1);
  assert.equal(outcome(v, 'failed') - outcome(before, 'failed'), 2);
  assert.equal(outcome(v, 'rejected') - outcome(before, 'rejected'), 1);
  assert.equal(v.unforkable_verify_latency_seconds_count - before.unforkable_verify_latency_seconds_count, 4);
  assert.equal(v.unforkable_verify_error_rate, 0);
  assert.equal(v.unforkable_verify_errors_total, 0);
  // Buckets are cumulative and end at _count.
  const buckets = [...text.matchAll(/unforkable_verify_latency_seconds_bucket\{le="([^"]+)"\} (\d+)/g)].map((x) => Number(x[2]));
  for (let i = 1; i < buckets.length; i++) assert.ok(buckets[i] >= buckets[i - 1]);
  assert.equal(buckets.at(-1), v.unforkable_verify_latency_seconds_count);
  const p95 = v['unforkable_verify_latency_estimate_seconds{quantile="0.95"}'];
  assert.ok(p95 > 0 && p95 < 0.25, `p95 ${p95}`);
});

// --- Integration: load shedding --------------------------------------------

test('load shedding: above MAX_CONCURRENT_VERIFY → 503 load_shedding + Retry-After, counted; admitted requests unaffected', async () => {
  const r = await post('/api/receipts', { passport_id: 'priya-004', action: 'book', merchant: 'Shed test', amount: 20 });
  const body = { passport_id: 'priya-004', receipt_id: r.data.id };
  const before = (await scrape()).v;
  const held = [heldVerify(port, body), heldVerify(port, body)];
  assert.ok(await waitFor(() => serverMetrics.state.inFlight === 2), 'two requests in flight');

  const shed = await post('/api/verify', body);
  assert.equal(shed.status, 503);
  assert.equal(shed.data.error, 'load_shedding');
  assert.equal(shed.data.verdict, undefined); // not a verdict
  assert.equal(shed.headers.get('retry-after'), '3');
  assert.equal(shed.data.retry_after_seconds, 3);

  const mid = (await scrape()).v;
  assert.equal(mid.unforkable_verify_shed_total - before.unforkable_verify_shed_total, 1);
  assert.equal(mid.unforkable_verify_in_flight, 2);
  assert.ok(mid.unforkable_verify_error_rate > 0);
  assert.ok(mid.unforkable_verify_in_flight_max >= 2);

  for (const h of held) h.release();
  const results = await Promise.all(held.map((h) => h.result));
  assert.deepEqual(results.map((x) => x.decision), ['VERIFIED', 'VERIFIED']);
  assert.ok(await waitFor(() => serverMetrics.state.inFlight === 0));
  assert.equal((await post('/api/verify', body)).data.verdict, 'VERIFIED'); // recovered
});

test('aborted in-flight requests release their slot and count as aborted, not errors', async () => {
  const before = (await scrape()).v;
  const held = [heldVerify(port, { passport_id: 'maya-002', receipt_id: 'x' }), heldVerify(port, { passport_id: 'maya-002', receipt_id: 'y' })];
  assert.ok(await waitFor(() => serverMetrics.state.inFlight === 2));
  // Abort both from the client side by destroying all sockets to the server.
  server.closeAllConnections();
  await Promise.all(held.map((h) => h.result));
  assert.ok(await waitFor(() => serverMetrics.state.inFlight === 0), 'slots released');
  const { v } = await scrape();
  assert.equal(outcome(v, 'aborted') - outcome(before, 'aborted'), 2);
  assert.equal(v.unforkable_verify_errors_total, before.unforkable_verify_errors_total);
});

test('shed requests consume no per-passport budget; per-passport and per-IP limits still apply', async () => {
  // Fresh passport so its per-passport window (limit 5) starts clean.
  const p = (await post('/api/passports', { holder: 'Limit Check', attestor: 'a', anchor_type: 'test', mandate_scope: 's', mandate_max_amount: 100 })).data;
  const body = { passport_id: p.id, receipt_id: 'RCP-none' };
  const held = [heldVerify(port, { passport_id: 'maya-002', receipt_id: 'h1' }), heldVerify(port, { passport_id: 'maya-002', receipt_id: 'h2' })];
  assert.ok(await waitFor(() => serverMetrics.state.inFlight === 2));
  for (let i = 0; i < 10; i++) assert.equal((await post('/api/verify', body)).status, 503);
  for (const h of held) h.release();
  await Promise.all(held.map((h) => h.result));
  assert.ok(await waitFor(() => serverMetrics.state.inFlight === 0));
  // 10 shed requests later, the passport still has its full budget of 5.
  const statuses = [];
  for (let i = 0; i < 5; i++) statuses.push((await post('/api/verify', body)).status);
  assert.ok(statuses.every((s) => s === 404), statuses.join(','));
  const limited = await post('/api/verify', body);
  assert.equal(limited.status, 429);
  assert.equal(limited.data.scope, 'per_passport');
  const { v } = await scrape();
  assert.ok(outcome(v, 'rejected') >= 1); // 429 is the caller's fault, not ours
});

test('non-verify routes are never shed', async () => {
  const held = [heldVerify(port, { passport_id: 'maya-002', receipt_id: 'a' }), heldVerify(port, { passport_id: 'maya-002', receipt_id: 'b' })];
  assert.ok(await waitFor(() => serverMetrics.state.inFlight === 2));
  assert.equal((await fetch(`${base}/api/health`)).status, 200);
  assert.equal((await fetch(`${base}/api/revocations`)).status, 200);
  assert.equal((await fetch(`${base}/api/metrics`)).status, 200);
  for (const h of held) h.release();
  await Promise.all(held.map((h) => h.result));
});

test('server refuses to start with a malformed MAX_CONCURRENT_VERIFY', () => {
  const { spawnSync } = require('node:child_process');
  const r = spawnSync(process.execPath, [path.join(__dirname, '..', 'src', 'server.js')], {
    env: { ...process.env, MAX_CONCURRENT_VERIFY: 'lots', PORT: '0' }, encoding: 'utf8', timeout: 10000,
  });
  assert.equal(r.status, 1);
  assert.match(r.stderr, /MAX_CONCURRENT_VERIFY must be a positive integer/);
});

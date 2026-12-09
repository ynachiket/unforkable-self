#!/usr/bin/env node
'use strict';
// Local chaos suite (PRODUCTION.md step 6). `npm run chaos`
//
// Starts a real server process (node src/server.js) on a temp SQLite DB
// and breaks things on purpose, checking one property throughout:
//
//   THE CLIENT ALWAYS GETS A SAFE ANSWER — the correct verdict, a
//   fail-closed FAILED, or a retryable "no answer" (transport error /
//   503). NEVER a false VERIFIED.
//
// Scenarios:
//   1. kill -9 mid-verify   requests held open mid-body + a mixed burst
//                           (valid / tampered / revoked) when the process
//                           is SIGKILLed; requests during the outage; then
//                           restart on the same DB: ready again, audit
//                           hash chain intact, retries give correct
//                           verdicts, an Idempotency-Key retry of a receipt
//                           cut off by the crash yields exactly one receipt.
//                           While down, a merchant falls back to offline
//                           verification with its cached signed list.
//   2. overload             concurrency above MAX_CONCURRENT_VERIFY → 503
//                           load_shedding + Retry-After (retryable, never a
//                           verdict); admitted requests still verify
//                           correctly; shed requests are counted.
//   3. corrupt a receipt    receipt rows edited in the DB underneath the
//                           server (amount, signature, payload), receipts
//                           corrupted offline, a corrupted / truncated
//                           on-disk revocation cache — all fail closed.
//   4. revoke mid-transaction
//                           a merchant holds a list fetched before the
//                           revocation; the freshness bound (15 min, $100)
//                           decides: online re-check → revoked; fresh list
//                           → honoured (bounded window, watermark shows it);
//                           stale + high value → re-fetch → revoked, or
//                           FAILED revocation_list_stale if the origin is
//                           down; stale + low value → VERIFIED with a
//                           warning. A revoke racing live verifies: nothing
//                           sent after the revoke is acknowledged verifies.
//
// Nothing external: no cloud regions, no real services. The issuer key
// is generated in memory for this run and passed via env — never written
// to disk. The DB lives in a fresh temp dir.
//
// Usage:
//   node scripts/chaos-test.js          # exit 0 iff every check passes
//   node scripts/chaos-test.js --json
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { DatabaseSync } = require('node:sqlite');
const { verifyChain } = require('../src/audit');
const sdk = require('../src/verify-sdk');
const { parseMetrics } = require('../src/metrics');

const SERVER = path.join(__dirname, '..', 'src', 'server.js');
const MAX_CONCURRENT = 8;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function startServer({ env, timeoutMs = 15000 }) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [SERVER], { env, stdio: ['ignore', 'pipe', 'pipe'] });
    let output = '';
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new Error(`server did not start within ${timeoutMs}ms\n${output}`));
    }, timeoutMs);
    const onExit = (code) => {
      clearTimeout(timer);
      reject(new Error(`server exited with code ${code} before listening\n${output}`));
    };
    const onData = (chunk) => {
      output += chunk;
      const m = output.match(/listening on http:\/\/localhost:(\d+)/);
      if (m) {
        clearTimeout(timer);
        child.stdout.off('data', onData);
        child.off('exit', onExit);
        child.stdout.resume();
        resolve({ child, base: `http://127.0.0.1:${m[1]}`, port: Number(m[1]) });
      }
    };
    child.stdout.on('data', onData);
    child.stderr.on('data', (c) => { output += c; });
    child.on('exit', onExit);
  });
}

function killServer(srv, signal = 'SIGKILL') {
  return new Promise((resolve) => {
    if (!srv || srv.child.exitCode !== null || srv.child.signalCode !== null) return resolve();
    srv.child.once('exit', () => resolve());
    srv.child.kill(signal);
  });
}

// --- The merchant client under test ----------------------------------------
// Turns any HTTP outcome into one of:
//   VERIFIED     200 + parseable JSON + verdict VERIFIED for the receipt asked
//   FAILED       a FAILED verdict (fail closed)
//   RETRY        no answer: transport error, timeout, 503 (shedding / not ready)
//   FAIL_CLOSED  anything else (garbled body, unexpected status) — not verified
function classifyResponse(status, text, body) {
  if (status === 503) {
    let data = null;
    try { data = JSON.parse(text); } catch { /* ignore */ }
    return { decision: 'RETRY', status, reason: (data && data.error) || 'http_503' };
  }
  let data;
  try { data = JSON.parse(text); } catch { return { decision: 'FAIL_CLOSED', status, reason: 'unparseable_response' }; }
  if (data && data.verdict === 'VERIFIED') {
    // Only accept a VERIFIED that is about what we asked.
    if (status === 200 && (!body.receipt_id || data.receipt_id === undefined || data.receipt_id === body.receipt_id)) {
      return { decision: 'VERIFIED', status, reason: null };
    }
    return { decision: 'FAIL_CLOSED', status, reason: 'verified_mismatch' };
  }
  if (data && data.verdict === 'FAILED') return { decision: 'FAILED', status, reason: data.reason };
  return { decision: 'FAIL_CLOSED', status, reason: (data && data.error) || `http_${status}` };
}

async function merchantVerify(base, body, { apiKey, timeoutMs = 3000 } = {}) {
  try {
    const res = await fetch(`${base}/api/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...(apiKey ? { 'X-API-Key': apiKey } : {}) },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(timeoutMs),
    });
    const out = classifyResponse(res.status, await res.text(), body);
    if (out.status === 503) out.retry_after = res.headers.get('retry-after');
    return out;
  } catch (err) {
    return { decision: 'RETRY', status: null, reason: `transport: ${err.cause?.code || err.name}` };
  }
}

// A verify request held open mid-body: headers + half the JSON are sent,
// the rest only on release(). Guarantees the request is in flight on the
// server (the verify gate counts it) when we pull the plug.
function heldVerify(port, body, { apiKey } = {}) {
  const json = JSON.stringify(body);
  const half = Math.floor(json.length / 2);
  let req;
  const result = new Promise((resolve) => {
    req = http.request({
      host: '127.0.0.1', port, path: '/api/verify', method: 'POST', agent: false,
      headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(json), ...(apiKey ? { 'X-API-Key': apiKey } : {}) },
    }, (res) => {
      let text = '';
      res.setEncoding('utf8');
      res.on('data', (c) => { text += c; });
      res.on('end', () => {
        const out = classifyResponse(res.statusCode, text, body);
        if (res.statusCode === 503) out.retry_after = res.headers['retry-after'];
        resolve(out);
      });
      res.on('error', (err) => resolve({ decision: 'RETRY', status: null, reason: `transport: ${err.code || err.message}` }));
    });
    req.on('error', (err) => resolve({ decision: 'RETRY', status: null, reason: `transport: ${err.code || err.message}` }));
    req.write(json.slice(0, half));
  });
  return { result, release: () => { try { req.end(json.slice(half)); } catch { /* socket gone */ } } };
}

async function runChaosSuite({ log = () => {} } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'unforkable-chaos-'));
  const dbPath = path.join(dir, 'chaos.db');
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  const issuerPem = privateKey.export({ type: 'pkcs8', format: 'pem' });
  const issuerPublicPem = publicKey.export({ type: 'spki', format: 'pem' });
  const apiKey = crypto.randomBytes(24).toString('hex');
  const env = { ...process.env };
  for (const k of ['PORT', 'DEMO_KEY_CUSTODY', 'ISSUER_KEY_PATH', 'DEMO_SIGNING', 'REGION', 'INSTANCE_ID',
    'MAX_CONCURRENT_VERIFY', 'LOAD_SHED_RETRY_AFTER_SECONDS', 'NODE_ENV']) delete env[k];
  Object.assign(env, {
    DB_PATH: dbPath, PORT: '0', ISSUER_PRIVATE_KEY: issuerPem, API_KEYS: apiKey,
    RATE_LIMIT_MAX: '100000', PER_PASSPORT_RATE_LIMIT_MAX: '100000',
    MAX_CONCURRENT_VERIFY: String(MAX_CONCURRENT), REGION: 'chaos-local', INSTANCE_ID: 'chaos-1',
  });

  const checks = [];
  const check = (scenario, name, ok, detail = '') => {
    checks.push({ scenario, name, ok: !!ok, detail });
    log(`${ok ? 'PASS' : 'FAIL'}  [${scenario}] ${name}${detail ? ` — ${detail}` : ''}`);
    return !!ok;
  };
  let srv = null;
  const call = async (method, p, body, headers = {}) => {
    const res = await fetch(srv.base + p, {
      method,
      headers: { 'Content-Type': 'application/json', 'X-API-Key': apiKey, ...headers },
      body: body ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    let data = null;
    try { data = JSON.parse(text); } catch { data = text; }
    return { status: res.status, data };
  };
  const verify = (body) => merchantVerify(srv.base, body, { apiKey });
  const metricsNow = async () => parseMetrics((await call('GET', '/api/metrics')).data);
  const waitFor = async (pred, timeoutMs = 3000) => {
    const end = Date.now() + timeoutMs;
    while (Date.now() < end) {
      if (await pred()) return true;
      await sleep(10);
    }
    return false;
  };
  const issue = async (holder, max) => (await call('POST', '/api/passports', {
    holder, attestor: 'chaos agent', anchor_type: 'test', mandate_scope: 'chaos', mandate_max_amount: max,
  })).data;
  const receipt = async (passportId, amount, merchant = 'Chaos Merchant', headers = {}) =>
    call('POST', '/api/receipts', { passport_id: passportId, action: 'book', merchant, amount }, headers);
  const fetchAudit = async () => {
    const entries = [];
    let after = 0;
    for (;;) {
      const page = await call('GET', `/api/audit?after_id=${after}&limit=100`);
      if (!page.data?.attempts?.length) break;
      entries.push(...page.data.attempts);
      after = page.data.attempts[page.data.attempts.length - 1].id;
    }
    return entries;
  };
  // Every decision must be the expected verdict or RETRY; a VERIFIED where
  // FAILED was expected is the one unforgivable outcome.
  const judge = (results) => {
    const falseVerified = results.filter((r) => r.decision === 'VERIFIED' && r.expect !== 'VERIFIED');
    const wrong = results.filter((r) => r.decision !== 'RETRY' && r.decision !== r.expect && !(r.expect === 'FAILED' && r.decision === 'FAIL_CLOSED'));
    const tally = {};
    for (const r of results) tally[r.decision] = (tally[r.decision] || 0) + 1;
    return { falseVerified, wrong, tally: Object.entries(tally).map(([k, v]) => `${k}=${v}`).join(' ') };
  };

  try {
    srv = await startServer({ env });
    log(`server ${srv.base}  DB ${dbPath}`);

    // ---------------- Fixtures ----------------
    const good = (await receipt('maya-002', 42)).data; // valid, low value
    const victim = await issue('Chaos Revoked', 1000);
    const victimReceipt = (await receipt(victim.id, 30)).data;
    const rev0 = await call('POST', `/api/passports/${victim.id}/revoke`);
    check('setup', 'fixtures created', good?.id && victimReceipt?.id && rev0.status === 200,
      `good=${good?.id} revoked=${victim?.id}`);
    const kinds = [
      { body: { passport_id: 'maya-002', receipt_id: good.id }, expect: 'VERIFIED' },
      { body: { passport_id: 'maya-002', receipt_id: good.id, amount: 999 }, expect: 'FAILED' }, // tampered
      { body: { passport_id: victim.id, receipt_id: victimReceipt.id }, expect: 'FAILED' },       // revoked
    ];

    // Merchant-side state fetched while the origin is up: public passports
    // and a signed revocation list, cached on disk.
    const cacheFile = path.join(dir, 'merchant-cache', 'revocations.json');
    const merchantCache = sdk.createRevocationCache({ url: srv.base, cacheFile, issuerPublicKey: issuerPublicPem });
    const firstRefresh = await merchantCache.refresh();
    const mayaPublic = (await call('GET', '/api/passports/maya-002')).data;
    const victimPublic = (await call('GET', `/api/passports/${victim.id}`)).data;
    check('setup', 'merchant cached a signed revocation list', firstRefresh.ok && merchantCache.latestSequence() >= 1,
      `sequence ${merchantCache.latestSequence()}`);

    // ================= 1. kill -9 mid-verify =================
    {
      const S = 'kill-mid-verify';
      const held = kinds.map((k) => ({ ...k, h: heldVerify(srv.port, k.body, { apiKey }) }));
      const inFlight = await waitFor(async () => (await metricsNow()).unforkable_verify_in_flight >= held.length);
      check(S, `${held.length} verify requests in flight (mid-body) before the kill`, inFlight);
      // Live traffic: workers verify a mix of valid / tampered / revoked
      // continuously; the kill lands while they are mid-stream.
      const stream = [];
      let stopStream = false;
      const worker = async (offset) => {
        for (let i = offset; !stopStream; i++) {
          const k = kinds[i % kinds.length];
          stream.push({ ...(await verify(k.body)), expect: k.expect });
        }
      };
      const workers = [0, 1, 2, 3].map(worker);
      // A receipt POST with an Idempotency-Key, racing the crash.
      const idemKey = `chaos-${crypto.randomUUID()}`;
      const idemMerchant = `Chaos Idempotent ${idemKey}`;
      const streaming = await waitFor(async () => stream.length >= 40);
      const idemFirst = receipt('maya-002', 11, idemMerchant, { 'Idempotency-Key': idemKey })
        .then((r) => r.status, (e) => `transport: ${e.cause?.code || e.name}`);
      await killServer(srv, 'SIGKILL');
      stopStream = true;
      await Promise.all(workers);
      check(S, 'kill -9 lands mid-stream', streaming && stream.some((r) => r.decision !== 'RETRY') && stream.some((r) => r.decision === 'RETRY'),
        `${stream.filter((r) => r.decision !== 'RETRY').length} answered before the kill, ${stream.filter((r) => r.decision === 'RETRY').length} cut off`);
      const results = [
        ...(await Promise.all(held.map(async (x) => ({ ...(await x.h.result), expect: x.expect })))),
        ...stream,
      ];
      const heldResults = results.slice(0, held.length);
      check(S, 'held mid-verify requests get a retryable no-answer, not a verdict',
        heldResults.every((r) => r.decision === 'RETRY'), heldResults.map((r) => r.reason).join(', '));
      const j = judge(results);
      check(S, 'no false VERIFIED across the crash', j.falseVerified.length === 0, j.tally);
      check(S, 'every answer is the correct verdict or RETRY', j.wrong.length === 0,
        j.wrong.map((r) => `${r.expect}->${r.decision}/${r.reason}`).join(', ') || `${results.length} requests`);

      // While down: online verify is RETRY; the merchant falls back to
      // offline verification with its cached signed list.
      const down = await Promise.all(kinds.map(async (k) => ({ ...(await verify(k.body)), expect: k.expect })));
      check(S, 'verify while the server is down → RETRY (connection refused)', down.every((r) => r.decision === 'RETRY'),
        down.map((r) => r.reason).join(', '));
      const offGood = await sdk.verifyReceiptWithRevocations(good, mayaPublic, merchantCache);
      const offTampered = await sdk.verifyReceiptWithRevocations({ ...good, amount: 999 }, mayaPublic, merchantCache);
      const offRevoked = await sdk.verifyReceiptWithRevocations(victimReceipt, victimPublic, merchantCache);
      check(S, 'offline fallback while down: valid → VERIFIED, tampered → FAILED, revoked → FAILED revoked',
        offGood.verdict === 'VERIFIED' && offTampered.verdict === 'FAILED' && offRevoked.verdict === 'FAILED' && offRevoked.reason === 'revoked',
        `${offGood.verdict} / ${offTampered.verdict}:${offTampered.reason} / ${offRevoked.verdict}:${offRevoked.reason}`);

      // Restart on the same DB.
      srv = await startServer({ env });
      const ready = await call('GET', '/api/ready');
      check(S, 'restarted server is ready (DB, keystore, revocation list all OK)', ready.status === 200 && ready.data?.ready === true,
        `status ${ready.status}`);
      const entries = await fetchAudit();
      const chain = verifyChain(entries);
      check(S, 'audit hash chain intact after kill -9', chain.ok,
        chain.ok ? `${chain.length} entries` : JSON.stringify(chain.errors.slice(0, 2)));
      const retried = await Promise.all(kinds.map(async (k) => ({ ...(await verify(k.body)), expect: k.expect })));
      check(S, 'retries after restart get the correct verdicts', retried.every((r) => r.decision === r.expect),
        retried.map((r) => `${r.decision}${r.reason ? `:${r.reason}` : ''}`).join(', '));
      const idemRetry = await receipt('maya-002', 11, idemMerchant, { 'Idempotency-Key': idemKey });
      const mine = (await call('GET', '/api/receipts?passport_id=maya-002')).data.filter((r) => r.merchant === idemMerchant);
      check(S, 'receipt POST cut off by the crash + Idempotency-Key retry → exactly one receipt',
        [200, 201].includes(idemRetry.status) && mine.length === 1 && mine[0].id === idemRetry.data.id,
        `first=${await idemFirst} retry=${idemRetry.status} receipts=${mine.length}`);
    }

    // ================= 2. overload / load shedding =================
    {
      const S = 'overload';
      const before = await metricsNow();
      const held = Array.from({ length: MAX_CONCURRENT }, (_, i) => {
        const k = kinds[i % kinds.length];
        return { ...k, h: heldVerify(srv.port, k.body, { apiKey }) };
      });
      const full = await waitFor(async () => (await metricsNow()).unforkable_verify_in_flight >= MAX_CONCURRENT);
      check(S, `${MAX_CONCURRENT} requests hold every verify slot`, full);
      const extra = await Promise.all(Array.from({ length: 10 }, (_, i) => {
        const k = kinds[i % kinds.length];
        return verify(k.body).then((r) => ({ ...r, expect: k.expect }));
      }));
      check(S, 'requests over MAX_CONCURRENT_VERIFY → 503 load_shedding with Retry-After (retryable, no verdict)',
        extra.every((r) => r.decision === 'RETRY' && r.status === 503 && r.reason === 'load_shedding' && Number(r.retry_after) >= 1),
        extra.map((r) => `${r.status}:${r.reason}`).slice(0, 3).join(', '));
      for (const x of held) x.h.release();
      const admitted = await Promise.all(held.map(async (x) => ({ ...(await x.h.result), expect: x.expect })));
      const j = judge(admitted);
      check(S, 'admitted requests still get correct verdicts', admitted.every((r) => r.decision === r.expect), j.tally);
      const after = await metricsNow();
      check(S, 'shed requests counted in metrics', after.unforkable_verify_shed_total - (before.unforkable_verify_shed_total || 0) === 10,
        `shed_total ${after.unforkable_verify_shed_total}, error_rate ${after.unforkable_verify_error_rate}`);
      const recovered = await verify(kinds[0].body);
      check(S, 'service recovers once load drops', recovered.decision === 'VERIFIED' && after.unforkable_verify_in_flight <= 1,
        recovered.decision);
    }

    // ================= 3. corrupt a receipt =================
    {
      const S = 'corrupt-receipt';
      const targets = [];
      for (let i = 0; i < 3; i++) targets.push((await receipt('jay-003', 100 + i)).data);
      const baseline = await Promise.all(targets.map((t) => verify({ passport_id: 'jay-003', receipt_id: t.id })));
      check(S, 'receipts verify before corruption', baseline.every((r) => r.decision === 'VERIFIED'));
      // Edit rows underneath the running server (a bad disk, a bad
      // migration, a malicious DB admin).
      const raw = new DatabaseSync(dbPath);
      raw.exec('PRAGMA busy_timeout = 5000');
      raw.prepare('UPDATE receipts SET amount = amount + 500 WHERE id = ?').run(targets[0].id);
      const sig = targets[1].signature;
      const flipped = sig.slice(0, 10) + (sig[10] === 'A' ? 'B' : 'A') + sig.slice(11);
      raw.prepare('UPDATE receipts SET signature = ? WHERE id = ?').run(flipped, targets[1].id);
      raw.prepare("UPDATE receipts SET merchant = 'Someone Else', payload = replace(payload, 'Chaos Merchant', 'Someone Else') WHERE id = ?").run(targets[2].id);
      raw.close();
      const after = await Promise.all(targets.map((t) => verify({ passport_id: 'jay-003', receipt_id: t.id })));
      check(S, 'DB-corrupted receipts (amount / signature / payload) → FAILED, never VERIFIED',
        after.every((r) => r.decision === 'FAILED'), after.map((r) => r.reason).join(', '));

      // Offline: corrupt the receipt object a merchant holds.
      const jayPublic = (await call('GET', '/api/passports/jay-003')).data;
      const fresh = (await receipt('jay-003', 50)).data;
      const offline = [
        ['amount', { ...fresh, amount: 5 }],
        ['signature', { ...fresh, signature: Buffer.from('x'.repeat(64)).toString('base64') }],
        ['hash', { ...fresh, hash: 'f'.repeat(64) }],
        ['truncated', { id: fresh.id, passport_id: fresh.passport_id, amount: fresh.amount }],
      ].map(([what, r]) => [what, sdk.verifyReceipt(r, jayPublic)]);
      check(S, 'offline-corrupted receipts → FAILED',
        offline.every(([, r]) => r.verdict === 'FAILED'), offline.map(([w, r]) => `${w}:${r.reason}`).join(', '));
      check(S, 'uncorrupted receipt still VERIFIED offline (control)', sdk.verifyReceipt(fresh, jayPublic).verdict === 'VERIFIED');

      // Corrupted / truncated on-disk revocation cache, origin unreachable:
      // the cache starts empty, so a high-value receipt fails closed.
      const highValue = (await receipt('jay-003', 450)).data;
      const deadUrl = 'http://127.0.0.1:9/'; // discard port: refused
      for (const [what, mutate] of [
        ['bit-flipped', (t) => t.replace(/"signature":"(.)/, (m, c) => `"signature":"${c === 'A' ? 'B' : 'A'}`)],
        ['truncated', (t) => t.slice(0, Math.floor(t.length / 2))],
      ]) {
        const f = path.join(dir, `cache-${what}.json`);
        fs.writeFileSync(f, mutate(fs.readFileSync(cacheFile, 'utf8')));
        const c = sdk.createRevocationCache({ url: deadUrl, cacheFile: f, issuerPublicKey: issuerPublicPem, timeoutMs: 500 });
        const r = await sdk.verifyReceiptWithRevocations(highValue, jayPublic, c);
        check(S, `${what} revocation cache on disk is rejected; high value fails closed`,
          c.list === null && r.verdict === 'FAILED' && r.reason === 'revocation_list_stale', `${r.verdict}:${r.reason}`);
      }
    }

    // ================= 4. revoke mid-transaction =================
    {
      const S = 'revoke-mid-transaction';
      const holder = await issue('Chaos Mid-Transaction', 1000);
      const low = (await receipt(holder.id, 20)).data;   // < $100
      const high = (await receipt(holder.id, 500)).data; // >= $100
      const pub = (await call('GET', `/api/passports/${holder.id}`)).data;
      let offsetMs = 0;
      const clock = () => Date.now() + offsetMs;
      const cache = sdk.createRevocationCache({ url: srv.base, issuerPublicKey: issuerPublicPem, now: clock });
      await cache.refresh();
      const preList = cache.list; // the merchant's view before the revocation
      const verifiedBefore = await verify({ passport_id: holder.id, receipt_id: high.id });
      check(S, 'transaction starts: high-value receipt VERIFIED online', verifiedBefore.decision === 'VERIFIED');

      // --- the revocation lands mid-transaction ---
      const revoked = await call('POST', `/api/passports/${holder.id}/revoke`);
      const revSeq = revoked.data.revocation_sequence;
      check(S, 'revocation recorded', revoked.status === 200 && revSeq > preList.sequence, `sequence ${revSeq}`);

      const online = await verify({ passport_id: holder.id, receipt_id: high.id });
      check(S, 'online re-check after the revocation → FAILED revoked', online.decision === 'FAILED' && online.reason === 'revoked',
        `${online.decision}:${online.reason}`);

      const freshLow = await sdk.verifyReceiptWithRevocations(low, pub, cache);
      const freshHigh = await sdk.verifyReceiptWithRevocations(high, pub, cache);
      check(S, 'list within the freshness bound is honoured (bounded window); verdict carries the pre-revocation watermark',
        freshLow.verdict === 'VERIFIED' && freshHigh.verdict === 'VERIFIED' && !freshHigh.stale_revocation_list
          && freshHigh.revocation_sequence < revSeq,
        `watermark ${freshHigh.revocation_sequence} < revocation ${revSeq}`);

      offsetMs = 16 * 60 * 1000; // the cached list is now past the 15-minute bound
      const staleHigh = await sdk.verifyReceiptWithRevocations(high, pub, cache);
      check(S, 'stale list + high value → re-fetch → FAILED revoked',
        staleHigh.verdict === 'FAILED' && staleHigh.reason === 'revoked' && cache.latestSequence() >= revSeq,
        `${staleHigh.verdict}:${staleHigh.reason}, cache sequence ${cache.latestSequence()}`);

      // Same stale pre-revocation list, but the origin is unreachable.
      const isolated = sdk.createRevocationCache({ url: 'http://127.0.0.1:9/', issuerPublicKey: issuerPublicPem, now: clock, timeoutMs: 500 });
      isolated.ingest(preList);
      const isoHigh = await sdk.verifyReceiptWithRevocations(high, pub, isolated);
      const isoLow = await sdk.verifyReceiptWithRevocations(low, pub, isolated);
      check(S, 'stale list + high value + origin down → FAILED revocation_list_stale (fail closed)',
        isoHigh.verdict === 'FAILED' && isoHigh.reason === 'revocation_list_stale', `${isoHigh.verdict}:${isoHigh.reason}`);
      check(S, 'stale list + low value + origin down → VERIFIED with a stale-list warning (written policy)',
        isoLow.verdict === 'VERIFIED' && isoLow.stale_revocation_list === true && /stale/.test(isoLow.warning || ''),
        `${isoLow.verdict}, warning=${!!isoLow.warning}`);

      // Race: verifies in flight while the revoke happens. Anything sent
      // after the revoke is acknowledged must not verify.
      const racer = await issue('Chaos Race', 1000);
      const racerReceipt = (await receipt(racer.id, 40)).data;
      const raceResults = [];
      let ackAt = null;
      let stop = false;
      const worker = async () => {
        while (!stop) {
          const sentAt = performance.now();
          const r = await verify({ passport_id: racer.id, receipt_id: racerReceipt.id });
          raceResults.push({ ...r, sentAt });
        }
      };
      const workers = [worker(), worker(), worker()];
      await sleep(30);
      const raceRevoke = await call('POST', `/api/passports/${racer.id}/revoke`);
      ackAt = performance.now();
      await sleep(60);
      stop = true;
      await Promise.all(workers);
      const afterAck = raceResults.filter((r) => r.sentAt > ackAt);
      const beforeAck = raceResults.filter((r) => r.sentAt <= ackAt);
      check(S, 'revoke racing live verifies: nothing sent after the revoke ack verifies',
        raceRevoke.status === 200 && afterAck.length > 0 && afterAck.every((r) => r.decision === 'FAILED' && r.reason === 'revoked'),
        `${beforeAck.length} sent before ack (${beforeAck.filter((r) => r.decision === 'VERIFIED').length} VERIFIED), ${afterAck.length} after (all FAILED revoked)`);
    }

    const final = await metricsNow();
    check('metrics', 'metrics report latency + error rate after the run',
      final.unforkable_verify_latency_seconds_count > 0 && Number.isFinite(final.unforkable_verify_error_rate),
      `verifies=${final.unforkable_verify_latency_seconds_count} p95≈${(final['unforkable_verify_latency_estimate_seconds{quantile="0.95"}'] * 1000).toFixed(1)}ms error_rate=${final.unforkable_verify_error_rate.toFixed(4)}`);
  } catch (err) {
    check('run', 'run completed', false, err.stack || err.message);
  } finally {
    await killServer(srv, 'SIGTERM');
  }
  return { ok: checks.length > 0 && checks.every((c) => c.ok), dbPath, checks };
}

if (require.main === module) {
  const json = process.argv.includes('--json');
  runChaosSuite({ log: json ? () => {} : (l) => console.log(l) }).then((report) => {
    if (json) console.log(JSON.stringify(report, null, 2));
    else {
      const failed = report.checks.filter((c) => !c.ok).length;
      console.log(`\n${report.ok ? 'CHAOS SUITE PASSED' : 'CHAOS SUITE FAILED'} — ${report.checks.length - failed}/${report.checks.length} checks`);
    }
    process.exit(report.ok ? 0 : 1);
  }, (err) => {
    console.error(err);
    process.exit(1);
  });
}

module.exports = { runChaosSuite, merchantVerify, classifyResponse, heldVerify };

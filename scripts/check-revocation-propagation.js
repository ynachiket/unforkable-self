'use strict';
// Revocation propagation check — `npm run check:revocations`
//
// PRODUCTION.md step 2: revocation propagates in seconds, with lag
// measured and alerted on. This is the measurement: fetch the signed
// revocation list the way a verifier would (from the origin, an edge /
// CDN URL, or a cached file), verify its signature, and report
//
//   lag_seconds = now - issued_at   (the list's *signed* issued_at)
//
// A list is complete as of its issued_at, so lag is the window in which a
// revocation could exist that this copy does not know about. Fails (exit
// 1) when lag exceeds the threshold, when the signature does not verify,
// or when the list cannot be fetched — run it from cron / CI / a probe in
// each region and alert on a non-zero exit.
//
// Options:
//   --url <base or list URL>   default $REVOCATION_URL or http://localhost:3000
//                              (/api/revocations is appended if missing)
//   --file <path>              check a list on disk instead (an edge snapshot,
//                              an SDK cache file { list }, or an export bundle)
//   --max-lag <seconds>        default $REVOCATION_MAX_LAG_SECONDS or 15
//   --issuer-public-key <pem|file>  pin the signer (recommended in production)
//   --min-sequence <n>         also fail if the list's sequence watermark is
//                              below n (e.g. the origin's latest_sequence)
//   --json                     machine-readable output
//
// Exit: 0 within bound, 1 lag exceeded / integrity / fetch failure, 2 usage.
const fs = require('node:fs');
const sdk = require('../src/verify-sdk');

const DEFAULT_URL = 'http://localhost:3000';
const DEFAULT_MAX_LAG_SECONDS = 15;

const USAGE = `Usage:
  node scripts/check-revocation-propagation.js [--url <url> | --file <path>]
       [--max-lag <seconds>] [--issuer-public-key <pem|file>] [--min-sequence <n>] [--json]
Env: REVOCATION_URL, REVOCATION_MAX_LAG_SECONDS (default 15).
Exit: 0 within bound, 1 lag exceeded / integrity / fetch failure, 2 usage error.`;

function usageError(message) {
  const err = new Error(message);
  err.usage = true;
  return err;
}

function parseArgs(argv) {
  const opts = { json: false };
  const valueFlags = ['--url', '--file', '--max-lag', '--issuer-public-key', '--min-sequence'];
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--json') { opts.json = true; continue; }
    if (arg === '--help' || arg === '-h') { opts.help = true; continue; }
    if (!valueFlags.includes(arg)) throw usageError(`unknown argument: ${arg}`);
    const value = argv[i + 1];
    if (value == null || value.startsWith('--')) throw usageError(`${arg} needs a value`);
    opts[arg.slice(2)] = value;
    i += 1;
  }
  return opts;
}

function nonNegative(value, label) {
  const n = Number(value);
  if (value === '' || !Number.isFinite(n) || n < 0) throw usageError(`${label} must be a non-negative number`);
  return n;
}

function listUrl(url) {
  return /\/api\/revocations\/?$/.test(url) ? url : `${url.replace(/\/+$/, '')}/api/revocations`;
}

// Accept a bare list, an SDK cache file ({ fetched_at, list }), or an
// export bundle ({ revocations }).
function unwrapList(data) {
  if (data && data.list && data.list.format) return data.list;
  if (data && data.revocations && data.revocations.format) return data.revocations;
  return data;
}

async function loadList(opts, fetchImpl) {
  if (opts.file) {
    let raw;
    try { raw = fs.readFileSync(opts.file, 'utf8'); } catch { throw usageError(`cannot read --file ${opts.file}`); }
    try { return { source: opts.file, list: unwrapList(JSON.parse(raw)) }; } catch {
      return { source: opts.file, error: { reason: 'revocation_list_integrity', detail: `${opts.file} is not valid JSON` } };
    }
  }
  const url = listUrl(opts.url || process.env.REVOCATION_URL || DEFAULT_URL);
  try {
    const res = await fetchImpl(url, { signal: AbortSignal.timeout(5000) });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return { source: url, list: await res.json() };
  } catch (err) {
    return { source: url, error: { reason: 'revocation_list_unavailable', detail: `Fetching ${url} failed: ${err.message}` } };
  }
}

function readPin(value) {
  if (!value) return null;
  if (fs.existsSync(value)) return fs.readFileSync(value, 'utf8');
  return value;
}

// Returns a report object; `ok` decides the exit code. Never throws for
// network / integrity problems (those are failures, not usage errors).
async function checkPropagation(opts = {}, { fetch: fetchImpl = globalThis.fetch, now = Date.now() } = {}) {
  const envLag = process.env.REVOCATION_MAX_LAG_SECONDS;
  const maxLag = opts['max-lag'] != null
    ? nonNegative(opts['max-lag'], '--max-lag')
    : (envLag != null && envLag !== '' ? nonNegative(envLag, 'REVOCATION_MAX_LAG_SECONDS') : DEFAULT_MAX_LAG_SECONDS);
  const minSequence = opts['min-sequence'] != null ? nonNegative(opts['min-sequence'], '--min-sequence') : null;

  const loaded = await loadList(opts, fetchImpl);
  const report = {
    ok: false, source: loaded.source, checked_at: new Date(now).toISOString(), max_lag_seconds: maxLag,
    issued_at: null, sequence: null, count: null, lag_seconds: null, signature_valid: false, reason: null, detail: null,
  };
  if (loaded.error) return { ...report, ...loaded.error };

  const list = loaded.list;
  const check = sdk.checkRevocationList(list, { issuerPublicKey: readPin(opts['issuer-public-key']), now });
  if (!check.valid) return { ...report, reason: check.reason, detail: check.detail };

  const lag = Math.max(0, (now - check.issued_ms) / 1000);
  Object.assign(report, {
    signature_valid: true,
    issued_at: list.issued_at,
    sequence: sdk.revocationSequence(list),
    count: list.entries.length,
    lag_seconds: Math.round(lag * 1000) / 1000,
  });
  if (lag > maxLag) {
    return {
      ...report, reason: 'revocation_lag_exceeded',
      detail: `Revocation list issued ${list.issued_at} is ${report.lag_seconds}s old — over the ${maxLag}s bound.`,
    };
  }
  if (minSequence != null && (report.sequence == null || report.sequence < minSequence)) {
    return {
      ...report, reason: 'revocation_sequence_behind',
      detail: `Revocation list sequence ${report.sequence} is behind the required ${minSequence}.`,
    };
  }
  return { ...report, ok: true, detail: `Revocation list fresh: lag ${report.lag_seconds}s <= ${maxLag}s, sequence ${report.sequence}.` };
}

async function main() {
  let opts;
  let report;
  try {
    opts = parseArgs(process.argv.slice(2));
    if (opts.help) { console.log(USAGE); process.exit(0); }
    if (opts.url && opts.file) throw usageError('pass --url or --file, not both');
    report = await checkPropagation(opts);
  } catch (err) {
    if (!err.usage) throw err;
    console.error(`Error: ${err.message}\n\n${USAGE}`);
    process.exit(2);
  }
  if (opts.json) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(`${report.ok ? 'OK' : 'FAIL'} revocation propagation — ${report.source}`);
    if (report.signature_valid) {
      console.log(`  issued_at: ${report.issued_at}`);
      console.log(`  sequence:  ${report.sequence}  (${report.count} revocation${report.count === 1 ? '' : 's'})`);
      console.log(`  lag:       ${report.lag_seconds}s (bound ${report.max_lag_seconds}s)`);
    }
    console.log(`  ${report.ok ? '' : `${report.reason}: `}${report.detail}`);
  }
  process.exit(report.ok ? 0 : 1);
}

if (require.main === module) main();
module.exports = { checkPropagation, parseArgs, DEFAULT_MAX_LAG_SECONDS };

'use strict';
// SLO metrics + verify load shedding (PRODUCTION.md step 6). No new
// dependencies: counters live in memory, GET /api/metrics renders them in
// the Prometheus text exposition format (plain text, scrapeable by any
// Prometheus-compatible agent, readable with curl).
//
// What is measured — the SLIs behind docs/SLOS.md:
//
//   latency       POST /api/verify wall time, from the moment the request
//                 reaches the process (before body parsing) to the last
//                 byte of the response. Histogram with buckets that
//                 include the SLO thresholds exactly (0.1s, 0.25s), so
//                 "fraction of requests under 100ms" is a bucket ratio,
//                 not an estimate.
//   outcomes      every verify request ends in exactly one outcome:
//                   verified  200, verdict VERIFIED
//                   failed    verdict FAILED (tampered, revoked, not found…)
//                             — a correct answer, NOT an error
//                   rejected  4xx with no verdict (validation 400, auth
//                             401/403, rate limit 429) — the caller's fault
//                   error     5xx from the handler — our fault
//                   shed      503 load_shedding — refused for capacity
//                   aborted   client hung up before the response
//   error rate    (error + shed) / (verified + failed + rejected + error + shed).
//                 Shedding counts against availability on purpose: to the
//                 caller it is still a request we did not answer. Aborted
//                 requests are excluded (no answer was wanted).
//
// Latency is observed for admitted, answered requests (everything but
// shed and aborted) — a shed 503 takes microseconds and would flatter p95.
//
// Load shedding: at most `maxConcurrent` verify requests in flight per
// process (env MAX_CONCURRENT_VERIFY, default 50). Over that, the request
// is refused immediately with 503 { error: 'load_shedding' } and a
// Retry-After header — before body parsing, auth, or the rate limiters,
// so a shed request costs almost nothing and does not consume anyone's
// per-IP or per-passport budget. "In flight" starts when the request
// arrives, so slow uploads hold a slot too (slowloris-style pressure is
// shed, not queued).
//
// Everything here is PER PROCESS by design: shedding protects this
// process's event loop and DB handle, and a shared counter would put a DB
// write on the hot path it exists to protect. Metrics are per instance;
// aggregate across instances at the scraper (sum counters / buckets).

const LATENCY_BUCKETS_SECONDS = [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5];
const OUTCOMES = ['verified', 'failed', 'rejected', 'error', 'shed', 'aborted'];
const DEFAULT_MAX_CONCURRENT_VERIFY = 50;
const DEFAULT_RETRY_AFTER_SECONDS = 1;

// Positive integer from env, default when unset/empty; throws on garbage
// so a typo'd limit fails startup instead of silently becoming the default.
function positiveIntFromEnv(env, name, fallback) {
  const raw = env[name];
  if (raw == null || raw === '') return fallback;
  const n = Number(raw);
  if (!Number.isSafeInteger(n) || n < 1) throw new Error(`${name} must be a positive integer (got ${JSON.stringify(raw)})`);
  return n;
}

function createHistogram(buckets = LATENCY_BUCKETS_SECONDS) {
  const counts = new Array(buckets.length).fill(0); // non-cumulative per bucket
  let overflow = 0; // > last bucket
  let sum = 0;
  let count = 0;
  return {
    buckets,
    observe(seconds) {
      const i = buckets.findIndex((b) => seconds <= b);
      if (i === -1) overflow += 1; else counts[i] += 1;
      sum += seconds;
      count += 1;
    },
    // Cumulative counts per `le`, Prometheus style, ending with +Inf.
    cumulative() {
      let acc = 0;
      const out = buckets.map((le, i) => { acc += counts[i]; return { le, count: acc }; });
      out.push({ le: Infinity, count: acc + overflow });
      return out;
    },
    // Quantile estimate by linear interpolation inside the bucket that
    // holds the q-th observation (what histogram_quantile() does). null
    // with no data; the last finite bound if it falls in +Inf.
    quantile(q) {
      if (!count) return null;
      const rank = q * count;
      let prevLe = 0;
      let prevCount = 0;
      for (const { le, count: c } of this.cumulative()) {
        if (c >= rank) {
          if (le === Infinity) return buckets[buckets.length - 1];
          const inBucket = c - prevCount;
          return inBucket ? prevLe + (le - prevLe) * ((rank - prevCount) / inBucket) : le;
        }
        prevLe = le;
        prevCount = c;
      }
      return buckets[buckets.length - 1];
    },
    get sum() { return sum; },
    get count() { return count; },
  };
}

function createMetrics({ maxConcurrentVerify = DEFAULT_MAX_CONCURRENT_VERIFY } = {}) {
  const latency = createHistogram();
  const outcomes = Object.fromEntries(OUTCOMES.map((o) => [o, 0]));
  const state = { inFlight: 0, maxInFlightSeen: 0, maxConcurrentVerify };

  function record(outcome, seconds) {
    outcomes[outcome] += 1;
    if (seconds != null) latency.observe(seconds);
  }

  function answered() {
    return outcomes.verified + outcomes.failed + outcomes.rejected + outcomes.error + outcomes.shed;
  }

  function errorRate() {
    const total = answered();
    return total ? (outcomes.error + outcomes.shed) / total : 0;
  }

  return { latency, outcomes, state, record, answered, errorRate };
}

// Classify a finished verify response. The handler sets
// res.locals.verifyVerdict whenever it produced a verdict.
function classify(res) {
  const verdict = res.locals && res.locals.verifyVerdict;
  if (verdict === 'VERIFIED') return 'verified';
  if (verdict === 'FAILED') return 'failed';
  if (res.statusCode >= 500) return 'error';
  return 'rejected';
}

// Express middleware for POST /api/verify: load shedding + measurement.
// Mount it BEFORE express.json() so in-flight counting starts at arrival.
function createVerifyGate({ metrics, retryAfterSeconds = DEFAULT_RETRY_AFTER_SECONDS }) {
  return function verifyGate(req, res, next) {
    if (req.method !== 'POST' || req.path.replace(/\/+$/, '') !== '/api/verify') return next();
    const { state } = metrics;
    if (state.inFlight >= state.maxConcurrentVerify) {
      metrics.record('shed', null);
      res.set('Retry-After', String(retryAfterSeconds));
      res.set('Cache-Control', 'no-store');
      return res.status(503).json({
        error: 'load_shedding',
        detail: `Too many concurrent verify requests on this instance (limit ${state.maxConcurrentVerify}). Retry after ${retryAfterSeconds}s, with jitter. Nothing was verified — this is not a verdict.`,
        retry_after_seconds: retryAfterSeconds,
      });
    }
    state.inFlight += 1;
    if (state.inFlight > state.maxInFlightSeen) state.maxInFlightSeen = state.inFlight;
    const start = process.hrtime.bigint();
    let done = false;
    // Aborted = the client hung up: either before the body fully arrived
    // (req.complete false — Express then "answers" a dead socket with a
    // 400, which must not count as rejected) or before the response was
    // written.
    const finish = (unfinished) => {
      if (done) return;
      done = true;
      state.inFlight -= 1;
      if (unfinished || !req.complete) return metrics.record('aborted', null);
      metrics.record(classify(res), Number(process.hrtime.bigint() - start) / 1e9);
    };
    res.on('finish', () => finish(false));
    res.on('close', () => finish(!res.writableFinished));
    return next();
  };
}

// --- Prometheus text rendering ---------------------------------------------

const esc = (v) => String(v).replace(/\\/g, '\\\\').replace(/\n/g, '\\n').replace(/"/g, '\\"');
const num = (v) => (v === Infinity ? '+Inf' : Number.isFinite(v) ? String(v) : 'NaN');

// extra: { region, instance_id, uptimeSeconds, revocation: revocationStatus() result or { error } }
function renderMetrics(metrics, { region, instanceId, uptimeSeconds, revocation, maxLagSeconds } = {}) {
  const lines = [];
  const metric = (name, type, help, samples) => {
    lines.push(`# HELP ${name} ${help}`, `# TYPE ${name} ${type}`);
    for (const [labels, value] of samples) {
      const l = labels && Object.keys(labels).length
        ? `{${Object.entries(labels).map(([k, v]) => `${k}="${esc(v)}"`).join(',')}}` : '';
      lines.push(`${name}${l} ${num(value)}`);
    }
  };
  const { latency, outcomes, state } = metrics;

  metric('unforkable_info', 'gauge', 'Instance identity (always 1).', [[{ region, instance_id: instanceId }, 1]]);
  metric('unforkable_uptime_seconds', 'gauge', 'Seconds since this process started.', [[null, uptimeSeconds]]);

  lines.push('# HELP unforkable_verify_latency_seconds POST /api/verify latency, arrival to last byte (admitted requests only).',
    '# TYPE unforkable_verify_latency_seconds histogram');
  for (const { le, count } of latency.cumulative()) {
    lines.push(`unforkable_verify_latency_seconds_bucket{le="${num(le)}"} ${count}`);
  }
  lines.push(`unforkable_verify_latency_seconds_sum ${num(latency.sum)}`, `unforkable_verify_latency_seconds_count ${latency.count}`);

  metric('unforkable_verify_latency_estimate_seconds', 'gauge',
    'Quantile estimate from the histogram since process start (interpolated; for dashboards, not billing). NaN with no data.',
    [0.5, 0.95, 0.99].map((q) => [{ quantile: String(q) }, latency.quantile(q) ?? NaN]));

  metric('unforkable_verify_requests_total', 'counter',
    'POST /api/verify requests by outcome: verified, failed (a correct FAILED verdict), rejected (4xx, caller error), error (5xx), shed (503 load_shedding), aborted (client hung up).',
    OUTCOMES.map((o) => [{ outcome: o }, outcomes[o]]));
  metric('unforkable_verify_errors_total', 'counter', 'Verify requests that count against availability: error + shed.',
    [[null, outcomes.error + outcomes.shed]]);
  metric('unforkable_verify_error_rate', 'gauge',
    '(error + shed) / answered verify requests since process start. FAILED verdicts are correct answers, not errors.',
    [[null, metrics.errorRate()]]);
  metric('unforkable_verify_shed_total', 'counter', 'Verify requests refused with 503 load_shedding.', [[null, outcomes.shed]]);
  metric('unforkable_verify_in_flight', 'gauge', 'Verify requests currently in flight on this instance.', [[null, state.inFlight]]);
  metric('unforkable_verify_in_flight_max', 'gauge', 'Highest verify concurrency seen since process start.', [[null, state.maxInFlightSeen]]);
  metric('unforkable_verify_max_concurrent', 'gauge', 'Load-shedding limit (MAX_CONCURRENT_VERIFY).', [[null, state.maxConcurrentVerify]]);

  const revOk = revocation && !revocation.error;
  metric('unforkable_revocation_status_up', 'gauge', '1 if the revocation list could be built and signed for this scrape, else 0.', [[null, revOk ? 1 : 0]]);
  if (revOk) {
    metric('unforkable_revocation_lag_seconds', 'gauge',
      'Propagation lag of the list this instance serves: now - signed issued_at. ~0 at the origin (built per request); edges/caches are probed with npm run check:revocations.',
      [[null, revocation.propagation_lag_seconds]]);
    metric('unforkable_revocation_latest_age_seconds', 'gauge', 'Seconds since the newest revocation was recorded (NaN if none).',
      [[null, revocation.age_seconds ?? NaN]]);
    metric('unforkable_revocation_sequence', 'gauge', 'Highest revocation sequence in the signed list.', [[null, revocation.list_sequence]]);
  }
  if (maxLagSeconds != null) {
    metric('unforkable_revocation_lag_bound_seconds', 'gauge', 'Revocation propagation SLO bound (REVOCATION_MAX_LAG_SECONDS).', [[null, maxLagSeconds]]);
  }
  return `${lines.join('\n')}\n`;
}

// Parse the text format back into { 'name{labels}': value } — used by the
// tests and the chaos script; tolerant of HELP/TYPE lines.
function parseMetrics(text) {
  const out = {};
  for (const line of String(text).split('\n')) {
    if (!line || line.startsWith('#')) continue;
    const i = line.lastIndexOf(' ');
    const v = line.slice(i + 1);
    out[line.slice(0, i)] = v === '+Inf' ? Infinity : Number(v);
  }
  return out;
}

module.exports = {
  LATENCY_BUCKETS_SECONDS, OUTCOMES, DEFAULT_MAX_CONCURRENT_VERIFY, DEFAULT_RETRY_AFTER_SECONDS,
  positiveIntFromEnv, createHistogram, createMetrics, createVerifyGate, renderMetrics, parseMetrics, classify,
};

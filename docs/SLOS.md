# Service Level Objectives

Written Dec 8, 2026 — PRODUCTION.md step 6. These are the promises the verification service makes, the signals that measure them, and what happens when they are at risk. They are written down *before* an incident, not during one.

## The SLOs

| SLO | Target | Window | SLI (how it is measured) |
|---|---|---|---|
| Verification latency, p95 | **< 100 ms** | rolling 28 days | `POST /api/verify` time from arrival at the process to the last byte of the response. Good = request in the `le="0.1"` bucket of `unforkable_verify_latency_seconds`. Target met when ≥ 95% of admitted requests are good. |
| Verification latency, p99 | **< 250 ms** | rolling 28 days | Same histogram, `le="0.25"` bucket; ≥ 99% of admitted requests. |
| Verification availability | **99.99%** | rolling 28 days | `1 - (error + shed) / answered` from `unforkable_verify_requests_total`. Error budget: ~4 min 23 s of total unavailability per 30 days, or 1 failed request in 10,000. |
| Revocation propagation | **< 15 s** | continuous | Age of the signed revocation list every verifier can reach: `npm run check:revocations` against each edge/cache (exits 1 when lag > `REVOCATION_MAX_LAG_SECONDS`, default 15). At the origin, `unforkable_revocation_lag_seconds` is ~0 because the list is built per request — the origin number is a floor, the edge probe is the SLI. |

Issuance availability (99.9%) and the 10x-peak capacity test are in PRODUCTION.md; they are not instrumented yet.

### What counts — decided in advance

- **A FAILED verdict is a correct answer, not an error.** A tampered receipt, a revoked passport, an unknown receipt — the service did its job. Counted as `outcome="failed"`; does not spend error budget.
- **4xx with no verdict is the caller's fault.** Validation 400s, auth 401/403, and rate-limit 429s are `outcome="rejected"` and do not spend error budget. (A sudden spike in rejected is still worth a look — it is often a broken client release.)
- **5xx is our fault** (`outcome="error"`) and spends error budget.
- **Load shedding spends error budget** (`outcome="shed"`). A 503 is a controlled, safe refusal, but to the merchant it is still a request we did not answer. Counting it keeps us honest: shedding is the right response to overload, not a way to hide it.
- **Client aborts are excluded** (`outcome="aborted"`): nobody was waiting for the answer.
- **Latency is measured for admitted requests only.** A shed 503 takes microseconds and would flatter the percentiles.
- **Offline verification is not in these numbers.** Merchants verifying with `src/verify-sdk.js` do not call us at all — which is the point (PRODUCTION.md: *verification must not depend on us being up*). These SLOs cover the API verify path, the convenience path.

## Where the numbers come from — `GET /api/metrics`

Plain text, Prometheus exposition format, no new dependency. Per instance: sum counters and histogram buckets across instances at the scraper.

| Metric | Type | Meaning |
|---|---|---|
| `unforkable_verify_latency_seconds_bucket{le}` / `_sum` / `_count` | histogram | Verify latency. Buckets: 5, 10, 25, 50, **100**, **250**, 500 ms, 1, 2.5, 5 s, +Inf — the SLO thresholds are exact bucket bounds, so compliance is a ratio of counts, not an estimate. |
| `unforkable_verify_latency_estimate_seconds{quantile="0.5"\|"0.95"\|"0.99"}` | gauge | Interpolated quantiles since process start — for dashboards and the chaos report, not for SLO accounting. |
| `unforkable_verify_requests_total{outcome}` | counter | `verified`, `failed`, `rejected`, `error`, `shed`, `aborted`. |
| `unforkable_verify_errors_total` | counter | `error + shed`. |
| `unforkable_verify_error_rate` | gauge | `(error + shed) / answered` since process start. |
| `unforkable_verify_shed_total` | counter | Requests refused with `503 load_shedding`. |
| `unforkable_verify_in_flight` / `_in_flight_max` / `_max_concurrent` | gauge | Current concurrency, the high-water mark, and the shedding limit. |
| `unforkable_revocation_lag_seconds` | gauge | Lag of the list this instance serves. |
| `unforkable_revocation_latest_age_seconds`, `unforkable_revocation_sequence` | gauge | Newest revocation's age and the list's sequence watermark. |
| `unforkable_revocation_lag_bound_seconds` | gauge | The propagation SLO bound (`REVOCATION_MAX_LAG_SECONDS`). |
| `unforkable_revocation_status_up` | gauge | 0 if the list could not be built/signed for this scrape. |
| `unforkable_uptime_seconds`, `unforkable_info{region,instance_id}` | gauge | Process uptime and identity. |

The endpoint is public, like `/api/health`: counts and timings only, no passport IDs, no keys.

## Alerting — the four signals

Multi-window burn-rate alerts on the error budget (page on fast burn, ticket on slow burn), plus direct thresholds:

| Signal | Page when | Ticket when |
|---|---|---|
| Verification error rate | budget burning 14.4x over 1 h (and 5 min) | 3x over 6 h |
| Verification latency | < 95% under 100 ms, or < 99% under 250 ms, over 1 h | trend over 24 h |
| Revocation propagation lag | any edge > 15 s (`check:revocations` exits 1) for 2 consecutive probes | `unforkable_revocation_status_up == 0` on any instance |
| Shedding | `unforkable_verify_shed_total` rising for > 5 min (sustained overload — add capacity) | any shedding at all in a day |

Key rotation failures and audit-chain gaps (`npm run verify:audit`) are alerted separately — see PRODUCTION.md.

## Load shedding — the overload policy

- Each instance admits at most `MAX_CONCURRENT_VERIFY` (default **50**) verify requests at once. Above that: **`503 { error: "load_shedding" }` with `Retry-After`** (`LOAD_SHED_RETRY_AFTER_SECONDS`, default 1). No verdict is given — a shed request is never a FAILED and never a VERIFIED.
- Shedding runs first — before body parsing, auth and rate limits — so a shed request costs almost nothing and consumes no per-IP or per-passport budget. In-flight counting starts at arrival, so slow uploads hold a slot too: slowloris-style pressure is shed, not queued.
- Per-IP (default 60/min) and per-passport (default 10/min) rate limits are unchanged and still apply to admitted requests: one bad actor gets 429s; overall overload gets 503s.
- The limit is per process by design: it protects this process's event loop and DB handle, and a shared counter would put a DB write on the hot path it exists to protect.
- Clients: treat 503 as retryable — wait at least `Retry-After`, add jitter, cap retries — and fall back to offline verification (`src/verify-sdk.js`) with the cached signed revocation list. Never treat a 503 as a verdict.

## Chaos testing — proving the safe answer

`npm run chaos` (`scripts/chaos-test.js`) runs locally against a real server process on a temp DB and asserts one property throughout: **the client always gets the correct verdict, a fail-closed FAILED, or a retryable no-answer — never a false VERIFIED.**

- **kill -9 mid-verify** — requests held open mid-body and a live mixed stream (valid / tampered / revoked) when the process is SIGKILLed; requests during the outage get `ECONNREFUSED` (retry), and the merchant's offline fallback still verifies correctly; after restart on the same DB the instance is ready, the audit hash chain is intact, retries are correct, and an `Idempotency-Key` retry of a receipt cut off by the crash yields exactly one receipt.
- **overload** — concurrency above the limit is shed with 503 + `Retry-After`, admitted requests still verify correctly, shed requests are counted.
- **corrupt a receipt** — rows edited in the DB underneath the server (amount, signature, payload), receipts corrupted offline, a bit-flipped or truncated on-disk revocation cache: all fail closed.
- **revoke mid-transaction** — the freshness bound decides: online re-check → `revoked`; list within 15 min → honoured, and the verdict carries the pre-revocation watermark; stale + ≥ $100 → re-fetch → `revoked`, or `revocation_list_stale` if the origin is down; stale + < $100 → VERIFIED with a stale-list warning. A revoke racing live verifies: nothing sent after the revoke is acknowledged verifies.

It runs in `npm test` (`test/chaos.test.js`), so every CI run is a chaos run.

## Not yet covered

- The 10x-peak load test and region-kill drills need real multi-region infrastructure; locally, `npm run check:multi-instance` and the chaos suite are the stand-ins. No cloud regions are assumed here.
- SLO windows (28 days) and burn rates are computed by the metrics backend from the counters; this service only exposes the counters.
- Metrics reset on restart (counters are in memory) — standard for Prometheus counters, handled by `rate()`/`increase()`.

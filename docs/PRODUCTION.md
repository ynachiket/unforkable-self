# Production at $100B scale — what would need to be true

Written Dec 8, 2026, after the question: *if potentially hundreds of billions of dollars in transactions depend on this service, what would need to be true to provide highly reliable and fault-tolerant service?*

This is the roadmap from where the product is today — a working single-server backend that proves the cryptography — to a service that stays correct when the network is down, a region is down, a key is compromised, and a million travellers are shopping at once.

## The one principle

**Verification must not depend on us being up.** If a merchant can't reach our server, a traveller's order can't just fail. Everything else follows from that.

- Receipts are self-contained and signed. A merchant verifies offline with the passport's public key — no API call to us.
- Revocation is a signed list, refreshed regularly and cached locally. A stale list is a warning, not a block, with a freshness bound written down in advance (e.g. list older than 15 minutes: high-value checks must re-check, low-value may proceed).
- The critical path — verify a receipt — works with zero network calls to us. Our API is for issuance, revocation, and audit. Verification is local.

Already built: `scripts/verify-receipt.js` verifies a receipt offline with no server (`npm run verify:receipt`); `GET /api/revocations` serves an Ed25519-signed revocation list, and receipt export v2 bundles it, so an offline verifier can also know a passport was revoked after a bundle was exported. Tampered revocation lists fail integrity instead of silently passing.

## Where we are vs. where production is

| Area | Today (local head `4a4a33b`, tests 74/74) | Production |
|---|---|---|
| Verification | `POST /api/verify`, <100ms in demo; offline script exists | Offline verification is the default path for merchants; API verify is a convenience, not a dependency |
| Revocation | Signed list, `GET /api/revocations` | List propagates globally in seconds; freshness bound enforced per value tier |
| Keys | Ed25519, rotation built (`POST /api/passports/:id/rotate`, old receipts still verify via key history); issuer key behind a `KeyStore`, loaded from env/file in production (demo SQLite custody refused), 2-of-3 threshold stub, rotation drill (`npm run rotate:issuer-key`) | Private keys never in our DB; holder device / secure enclave, or HSM/KMS; issuer key in HSM with threshold signing — no single person or machine can sign alone |
| Storage | Single SQLite file | Distributed DB with consensus (Raft/Paxos style), continuous backups, point-in-time recovery, tested restore — RPO minutes, RTO under an hour |
| Deployment | One Node server, Dockerfile, Render/Fly one-click deploy | Active-active across at least 3 regions, traffic shifting automatically in seconds; stateless verifiers, no session, no local state |
| Concurrency | Receipt creation idempotent (`Idempotency-Key`, 24h, 409 on conflict); duplicate receipt IDs rejected | Every receipt idempotent — retrying a payment can't double-charge; duplicate receipt ID rejected |
| Audit | SHA-256 hash-chained, trigger-enforced append-only audit trail (`GET /api/audit`, `npm run verify:audit`) | Immutable, append-only log; history can't be edited, only corrected by appending; full tracing by receipt ID across merchant, agent, and verifier |
| Money | Amounts in the API today | Integer cents everywhere, no floating-point money; all clocks synchronized |
| Abuse | Per-IP (60/min) and per-passport (10/min) rate limits | Load shedding and per-passport / per-merchant limits, so one bad actor can't take down a merchant's checkout; public keys and revocation lists cached at the edge with signed freshness |
| Observability | Auth failures logged by fingerprint, never the key | Alerting on verification error rate, revocation propagation lag, key rotation failures, audit-log gaps — not just "server is up" |
| Trust | Demo signing gated off by default (`DEMO_SIGNING=0`) | SOC 2 Type II, regular pen tests, public incident process; data minimization — we store public keys and verdicts, not card numbers, addresses, or shopping history; separation of duties, so no single engineer can issue a passport for themselves and spend |

## SLOs, in writing

- Verification: p95 < 100ms, p99 < 250ms
- Verification availability: 99.99%
- Issuance availability: 99.9%
- Revocation propagation: globally in seconds
- Capacity: tested at 10x expected peak — Black Friday, a viral drop — before it happens

## Failure modes, decided in advance

| Failure | Answer |
|---|---|
| Our API is unreachable | Verify offline from the signed receipt + cached revocation list; proceed per freshness bound |
| A region is down | Traffic shifts in seconds; any node can verify any receipt |
| A key is compromised | Pre-written plan, drilled: rotate, revoke, re-issue, notify — not invented during an incident |
| A receipt is corrupted / tampered | Verification fails closed (`receipt_integrity`); see `npm run demo` |
| A payment is retried | Idempotent receipt ID — second attempt returns the original, never a second charge |
| A revocation lands mid-transaction | Freshness bound decides: high value re-checks, low value proceeds with a warning, policy written down first |
| One merchant / passport misbehaves | Per-merchant and per-passport rate limits isolate it; others unaffected |

Fail closed for high value, fail open with a warning only for low value — and that policy is written down before the incident, not during it.

Chaos testing is part of the routine, not a one-off: regularly kill regions, kill databases, corrupt a receipt, revoke mid-transaction — and prove the system still gives a safe answer.

## Build order

1. **Offline-first verification as the default** — merchant SDK / verifier library around `scripts/verify-receipt.js`, with signed revocation-list caching and the freshness bound. *(Built: `src/verify-sdk.js` — `verifyReceipt`, `verifyReceiptWithRevocations`, `createRevocationCache` with signature-checked, disk-cached, rollback-protected lists, optional issuer-key pinning, and the 15-minute / $100 freshness policy; `scripts/verify-receipt.js` is now a thin CLI over it. Tests: `test/verify-sdk.test.js`.)*
2. **Revocation propagation** — seconds, globally, with lag measured and alerted on. *(Foundation built: every revocation has a monotonic sequence + `issued_at` in a `revocations` log, signed into the list (format `/2`) as a watermark; `GET /api/revocations/status` reports latest sequence, age and lag; `npm run check:revocations` verifies a list from any origin/edge/file and exits 1 when lag > `REVOCATION_MAX_LAG_SECONDS` (default 15s) — the alert hook; the SDK exposes `latestSequence()`, refuses sequence rollback, and stamps `revocation_sequence` on every verdict. Tests: `test/revocation-propagation.test.js`. Still to do for "globally": edge distribution with push invalidation, per-region probes wired to paging, and probes comparing edge sequence to origin (`--min-sequence`).)*
3. **Key custody** — HSM/KMS for the issuer key, threshold signing, routine rotation drills. Holder keys stay on the holder's device. *(Foundation built: the issuer key sits behind a `KeyStore` interface (`src/keystore.js` — `publicKey()`, `fingerprint()`, `sign()`, `describe()`, deliberately no way to read the private key), so a KMS/HSM backend is one new class. `EnvKeyStore` loads it from `ISSUER_KEY_PATH` / `ISSUER_PRIVATE_KEY`, never writes it to the DB, never returns it from any API; a configured-but-unreadable key fails startup loudly. The old SQLite custody is `FileKeyStore`, demo-only: it needs `DEMO_KEY_CUSTODY=1`, logs a warning, and is refused when `NODE_ENV=production`. `GET /api/health` reports `key_custody` (kind, demo flag, public-key fingerprint). `src/threshold.js` documents the production 2-of-3 FROST (RFC 9591) design and ships a local 2-of-3 Shamir split of the demo issuer key with a `ThresholdKeyStore` — no single share can sign or reveals anything about the key. `npm run rotate:issuer-key` is the rotation drill: new keypair (0600 file), re-signed list, old lists still verify under the old pinned key, and an old-key-signed transition statement for the new key. Tests: `test/keystore.test.js`, `test/threshold.test.js`. Still to do: a real KMS/HSM `KeyStore`, FROST signers on separate machines (Shamir reconstructs the key in memory to sign — the gap FROST closes), drills on a schedule with alerting, and moving passport private keys off the server (holder devices).)*
4. **Idempotency + immutable audit** — duplicate receipt IDs rejected, audit log tamper-evident. *(Foundation built: `POST /api/receipts` accepts an `Idempotency-Key` header / `idempotency_key` field — same key + same request returns the original receipt (same ID, nothing re-signed or re-charged, `Idempotent-Replayed: true`), same key + different request is `409 idempotency_key_conflict`. Keys sit in `idempotency_keys` (per-caller scope, request SHA-256, receipt ID, 24h TTL), committed in the same transaction as the receipt; receipt IDs get a random suffix and a duplicate ID is `409`, never overwritten. The audit log is a SHA-256 hash chain (`entry_hash = SHA-256(prev_hash + entry)`), append-only triggers refuse UPDATE/DELETE, `GET /api/audit` returns the hashes and the chain head, and `npm run verify:audit` replays it from the DB or over HTTP and fails on any edited, deleted, reordered or truncated entry. Tests: `test/idempotency.test.js`, `test/audit-chain.test.js`. Still to do: anchor the chain head externally on a schedule (a transparency log / another party), so a full rewrite by a DB admin is detectable without `--expect-head`; chain receipt issuance/revocation events into the same log for end-to-end tracing by receipt ID; idempotency keys in the replicated store once step 5 lands.)*
5. **Multi-region active-active** — stateless verifiers, replicated registry (strong consistency for revocation, eventual for the rest). *(Foundation built: **statelessness** — every piece of state two instances must agree on lives in the DB: passports, receipts, revocations, idempotency keys, the audit chain, and now the per-passport rate-limit counters (`rate_limits` table, one atomic UPSERT per hit, so N instances enforce one limit, not N). There is no server-side revocation cache — the signed list is built from the DB per request; caching is the client SDK's job. Deliberately per-process, documented: the per-IP flood limiter (up to N x `RATE_LIMIT_MAX` across N instances — per-IP limiting belongs at the edge), and fire-and-forget webhooks (a webhook in flight is lost if its instance dies; a durable outbox is still to do). The DB opens in WAL mode with a busy timeout, and first-start races (demo seed, demo issuer key, column migrations) are safe for two instances on one file. Startup fails if `DEMO_SIGNING=1` with `NODE_ENV=production`. **Liveness vs readiness** — `GET /api/health` is liveness (200 while the process answers; DB counts best-effort), `GET /api/ready` is readiness: 200 only when the DB answers, the issuer KeyStore signs a probe that verifies, and the revocation list builds + signs + verifies; 503 otherwise, with a per-check breakdown. fly.toml / render.yaml health checks now point at `/api/ready`. **Region awareness** — `REGION` (default `local`) / `INSTANCE_ID` (default `<hostname>-<pid>`) are reported by both probes and stamped on every audit entry, inside the hash (entries written before step 5 hash exactly as before, so old chains still verify). `npm run check:multi-instance` starts two real server processes on one DB file and checks: both ready, a receipt created on A verifies on B, an idempotent replay on B returns A's receipt, a revocation on B is in A's signed list, the per-passport limit is shared, and the audit chain written by both verifies. Tests: `test/multi-region.test.js`. Still to do: the replicated registry itself — one SQLite file is shared storage, not multi-region; the next step is a replicated store (e.g. a Postgres primary with read replicas, or LiteFS/rqlite-style SQLite replication) with revocations and idempotency keys on the strongly-consistent write path and reads allowed to lag, plus region-pinned writes and a readiness check that includes replication lag.)*
6. **SLOs, load shedding, chaos testing** — 10x peak load tests, region-kill drills, alerting on the four signals above.
7. **Compliance** — SOC 2 Type II, pen tests, incident process, data-minimization review.

## Why this matters for Nuitée

Nuitée's VP, Agentic AI role (still open Dec 8, 2026 — remote Europe/US or hybrid Barcelona/Dublin/London/Palma, reports to the CEO) names almost word-for-word the problems this roadmap solves: agent-native APIs to search, book, and manage stays; reliable payments without traditional checkout; safe modify/cancel, handling failures, keeping travellers informed. This document is the answer to "how would you run that in production" — for the Alpha, and for the role.

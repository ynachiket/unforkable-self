# The Unforkable Self

Proof that an AI agent acted for you — signed, verifiable by anyone, copyable by no one.

When an agent shops, books, pays, modifies, or cancels for you, The Unforkable Self proves which agent acted, for whom, and under what mandate — and leaves a signed receipt anyone can verify later, offline.

**Status: working sandbox, not production.** The server is live at https://api.nachitek.com, tests are 157/157, and the production roadmap (offline verification, revocation, key custody, SLOs, chaos testing, compliance) is done. No paying customer yet, no SOC 2 certification, no production deployment — the sandbox runs on a single Mac mini and goes down if it is off. See [`docs/PRODUCTION.md`](docs/PRODUCTION.md) and [`docs/COMPLIANCE.md`](docs/COMPLIANCE.md) for what is done and what is honestly marked Not started.

**Try it in 2 minutes:** `npm install && npm start`, then `npm run demo` — receipt → VERIFIED → tamper the amount → FAILED. Or verify a receipt offline with `scripts/verify-receipt.js`, no server needed.

**What it is:** a verification layer for agent commerce, built on open protocols (UCP, Poppy, AP2). Agent Passports, a verification API, signed receipts, a signed revocation list.

**What it is not:** a new agent platform, a blockchain, a token, or a login system. We verify agents — we do not replace them.

**Licence:** Apache 2.0. The code is open. The hosted verification service, the "verified by Unforkable Self" trust mark, and the operational trust record are the business.

## What it does

- **Issue passports** with a real Ed25519 keypair, holder, attestor, anchor, mandate (max amount + scope), expiry, and revocation
- **Verify in <100ms** via `POST /api/verify` — signature, mandate, expiry, revocation, receipt integrity
- **Signed receipts** via `POST /api/receipts` — AP2-style, SHA-256, Ed25519 signature, downloadable as JSON. Edit the amount and verification fails.
- **Audit trail** via `GET /api/audit` — every verification attempt is recorded (verdict, reason, elapsed_ms) with totals; receipts carry a `verified_count` that only successful verifications bump.
- **Renewal** via `POST /api/passports/:id/renew` — extend a passport's expiry by days or to a new date. Expired (not revoked) passports can be renewed back to life; revoked ones cannot.
- **One-command demo** — `npm run demo` spins up a fresh temp DB and walks the whole story: receipt → VERIFIED → tampered amount → FAILED → audit → renew.
- **Nuitée Alpha prep** — `npm run alpha:seed` creates 10 fictional test travellers (cohort `alpha`, own Ed25519 passports, $1,500 hotel-stay mandate), kept out of the default demo listing; `npm run alpha:cycle` walks one full test stay — book → pay → modify → cancel — each step a signed receipt under one `booking_ref`, each verified through `POST /api/verify`. Runbook: [`docs/ALPHA.md`](docs/ALPHA.md).
- **Four illustrative personas** seeded on first run — Maya №002, Jay №003, Priya №004, Dario №005. No real person's passport is included.
- **Receipt webhooks** — pass `callback_url` when creating a receipt and the signed receipt is POSTed to your server (`receipt.created`, Ed25519 signature in `X-Unforkable-Signature`, verifiable against the passport public key in the payload). Fire-and-forget: a slow/down callback never fails receipt creation.
- **One-click deploy** — `render.yaml` (Deploy to Render button below) and `fly.toml` included; both run the Dockerfile with `DEMO_SIGNING=0` and a persistent volume for SQLite.

## Quick start

```bash
npm install
npm start
# open http://localhost:3000
```

Port: `3000` by default, or `PORT=8080 npm start`.

Data is stored in SQLite at `data/unforkable.db` (created on first run, gitignored). Delete that file to re-seed the four personas with fresh keys.

## Demo

```bash
npm run demo
```

Runs the whole story against a fresh temp DB and prints each step: health → signed receipt for Maya ($189.99) → verify → **VERIFIED** → tamper the amount to $999 → verify → **FAILED / receipt_integrity** → receipt `verified_count` → audit trail → renew. Exits 0 only if every check holds.

## Nuitée Alpha (sandbox prep)

```bash
npm run alpha:seed    # 10 fictional test travellers (alpha-01…alpha-10), idempotent
npm run alpha:cycle   # one test stay: book → pay → modify → cancel, each verified
```

The seed adds the travellers to the server's DB (`data/unforkable.db` by default,
or `DB_PATH`) in cohort `alpha` — separate from the four demo personas, excluded
from the default `GET /api/passports` listing unless `?cohort=alpha` or
`?cohort=all` is passed. The cycle runs against a fresh temp DB and prints each
step: 14 passports → default listing still 4 demo personas → four signed
receipts under booking `ALPHA-BKG-001` → each **VERIFIED** in <100ms → tampered
cancel receipt → **FAILED / receipt_integrity** → audit trail. Full runbook,
success measures, and what's not included: [`docs/ALPHA.md`](docs/ALPHA.md).

## Deploy

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/ynachiket/unforkable-self)

One-click deploy is via [`render.yaml`](render.yaml) — Render prompts for `API_KEYS` and `ISSUER_PRIVATE_KEY` (never committed; the server refuses to start in production without an issuer key). For Fly.io, [`fly.toml`](fly.toml) is included; set the key as a secret instead:

```bash
fly launch --no-deploy   # pick the Dockerfile, do not add a Postgres DB
fly volumes create unforkable_data --size 1
fly secrets set API_KEYS="replace-with-a-long-random-key"
npm run rotate:issuer-key -- --out /tmp/issuer.pem   # outside the repo
fly secrets set ISSUER_PRIVATE_KEY="$(cat /tmp/issuer.pem)" && rm /tmp/issuer.pem
fly deploy
```

The image is Node 24 slim, `npm ci --omit=dev`, no dev dependencies, and runs as the `node` user. SQLite lives in `/app/data` — mount a volume there, or the seeded personas are re-created with fresh keys on every restart.

**Production env — set these explicitly:**

| Variable | Production value | Why |
|---|---|---|
| `DEMO_SIGNING` | `0` (default) | Demo signing must stay off in production — keys must live on the holder's device |
| `RATE_LIMIT_MAX` | `60` (default, per IP per minute) | Limits `/api/verify` and `/api/receipts`; raise only if a trusted partner needs more |
| `PER_PASSPORT_RATE_LIMIT_MAX` | `10` (default, per passport per minute) | Shared cap on receipt creation + verify attempts for one passport, across endpoints; a busy passport never blocks the others |
| `API_KEYS` | **set in production** (comma-separated) | When set, every `POST /api/*` route requires a matching `X-API-Key` header; unset = local/demo mode, open. See Auth below |
| `ISSUER_PRIVATE_KEY` or `ISSUER_KEY_PATH` | **required in production** (exactly one) | Ed25519 PEM (or path to it) that signs the revocation list. Never stored in the DB, never returned by any API; unreadable → startup fails. Generate with `npm run rotate:issuer-key -- --out <path outside the repo>` |
| `DEMO_KEY_CUSTODY` | unset | `1` = demo custody: issuer key generated and stored in SQLite, with a warning. Refused when `NODE_ENV=production`. `npm run dev` sets it |
| `PORT` | set by the platform, or `3000` | The server listens on `PORT` |
| `DB_PATH` | `/app/data/unforkable.db` | Inside Docker; locally it defaults to `data/unforkable.db` |

### Docker

```bash
docker build -t unforkable-self .
docker run -d --name unforkable-self \
  -p 3000:3000 \
  -v unforkable-data:/app/data \
  -e DEMO_SIGNING=0 \
  -e RATE_LIMIT_MAX=60 \
  -e API_KEYS="replace-with-a-long-random-key" \
  -e ISSUER_PRIVATE_KEY="$(cat /path/outside/repo/issuer.pem)" \
  unforkable-self
# open http://localhost:3000/api/health
```

Without `-v`, the container still runs, but passports and receipts are lost when it is removed.

### Render

Use the Deploy to Render button above, or the `render.yaml` blueprint in this repo. Render detects the `Dockerfile` automatically:

1. New → Web Service → connect `ynachiket/unforkable-self`
2. Runtime: **Docker**
3. Add a persistent disk, mount path `/app/data` (requires a paid instance type; without it, data is ephemeral)
4. Environment variables: `DEMO_SIGNING=0`, `RATE_LIMIT_MAX=60`, `API_KEYS="replace-with-a-long-random-key"` (Render sets `PORT` for you)

### Fly.io

`fly.toml` is included — see the commands at the top of the Deploy section. Set `API_KEYS` with `fly secrets set` (never in `fly.toml`). Fly sets `PORT` automatically; the server listens on it.

> **Before any public deploy:** set `API_KEYS` (see Auth below). Without it the API is open — fine locally, not in public.

## Auth

Optional API-key auth, no new dependencies. Set `API_KEYS` to a comma-separated list of long random keys (one per partner works well):

```bash
API_KEYS="key-for-nuitee,key-for-partner-two" npm start
# or copy .env.example to .env and fill it in (.env is gitignored)
```

- **When `API_KEYS` is set:** every `POST /api/*` route (issue, revoke, sign, receipts, verify) requires a matching `X-API-Key` header. Missing key → `401 missing_api_key`; wrong key → `403 invalid_api_key`. `GET` routes stay public.
- **When unset/empty:** local/demo mode stays open, and the server logs a warning on startup. `GET /api/health` reports `auth_enabled`.
- **Frontend:** if the server requires a key, an API-key box appears — enter it once, it is kept in that tab's `sessionStorage` only and sent as `X-API-Key` on POSTs.
- **Rotate a key** by replacing it in `API_KEYS` and restarting the server. Never commit a real key — use `.env.example` as the template.

## API

Full docs: [`docs/API.md`](docs/API.md)

| Method | Route | What it does |
|---|---|---|
| `GET` | `/api/health` | Liveness + counts, region, instance_id (always 200 while the process is up) |
| `GET` | `/api/ready` | Readiness: 200 only if DB, issuer keystore and signed revocation list all check out, else 503 with a per-check breakdown |
| `GET` | `/api/passports` | List passports (public keys only) |
| `GET` | `/api/passports/:id` | One passport |
| `POST` | `/api/passports` | Issue a passport (generates Ed25519 keypair) |
| `POST` | `/api/passports/:id/revoke` | Revoke a passport |
| `POST` | `/api/passports/:id/renew` | Renew a passport — body `{ "expires_days": 365 }` or `{ "expires_at": "<ISO date>" }`. Revoked passports return `422 revoked` |
| `POST` | `/api/passports/:id/rotate` | Rotate a passport's keypair — new Ed25519 key, old public key kept in history. Old receipts stay valid; revoked passports return `409 revoked` |
| `POST` | `/api/passports/:id/sign` | **Demo only, gated:** sign a payload — only when `DEMO_SIGNING=1`, otherwise 403 |
| `POST` | `/api/receipts` | Create an AP2-style signed receipt — rate-limited, validated, idempotent with an `Idempotency-Key` header (retry → original receipt, reused key for a different request → `409`); optional `callback_url` posts the signed receipt to your server |
| `GET` | `/api/receipts/:id` | One receipt — includes `verified_count` |
| `GET` | `/api/receipts?passport_id=…` | Receipts for a passport |
| `GET` | `/api/passports/:id/export` | Export bundle v2 for a verifier — public passport + all receipts + their verification status + the signed revocation list, read-only |
| `GET` | `/api/revocations` | Signed revocation list — Ed25519-signed by the server issuer key, so offline verifiers can check revocation without calling the server; every revocation has a monotonic `sequence` + `issued_at` |
| `GET` | `/api/revocations/status` | Propagation monitoring — latest sequence, its `issued_at` and age, propagation lag, `within_bound` vs `REVOCATION_MAX_LAG_SECONDS` (default 15) |
| `GET` | `/api/audit?limit=20` | Recent verification attempts with `{ total, verified, failed }` — no keys or payloads stored |
| `POST` | `/api/verify` | Verify a passport / receipt — `VERIFIED` or `FAILED` with a reason — rate-limited, validated, and recorded in the audit trail |

**Key rotation:** lost device or suspected compromise? `POST /api/passports/:id/rotate` gives the passport a fresh Ed25519 keypair and retires the old public key into `previous_public_keys` (visible on `GET /api/passports/:id`, list views, and export bundles). **Old receipts stay valid** — verification tries the current key, then each previous key, and reports which one verified the receipt (`verified_with_key`: `"current"` or the retired key's fingerprint). New receipts are signed with the new key only. The new private key is never returned. An expired passport can rotate; a revoked one can't (`409 revoked`). The offline verifier accepts the same history — a passport file or export bundle already carries it, or pass `--previous-keys <file.json>` / `--key-history '<json array>'` with a bare public key. Full docs: [docs/API.md](docs/API.md).

**Offline verification:** `npm run verify:receipt -- --receipt receipt.json --passport passport.json` (or `--receipt bundle.json` for a whole export bundle, or `--public-key <key>` with a bare key) checks a signed receipt with no server, no DB and no private key — same `verifyReceipt()` code as `POST /api/verify`, so offline and online verdicts agree. Exit 0 `VERIFIED`, exit 1 `FAILED` with a reason (`receipt_integrity`, `bad_signature`, `mandate_exceeded`, `expired`, `revoked`). Pass `--revocations <file>` (or use a v2 export bundle, which carries the signed list) and a passport revoked after the bundle was exported still fails as `revoked`; a tampered list fails as `revocation_list_integrity`. `GET /api/revocations` returns the signed list. See [docs/API.md](docs/API.md#offline-verification--npm-run-verifyreceipt).

Rate limiting: `/api/verify`, `/api/receipts` and `/api/passports/:id/rotate` are limited twice — 60 requests/minute per IP per endpoint by default (`RATE_LIMIT_MAX` / `RATE_LIMIT_WINDOW_MS` env), plus 10 receipt-creation + verify attempts + rotations per minute per passport by default (`PER_PASSPORT_RATE_LIMIT_MAX` / `PER_PASSPORT_RATE_LIMIT_WINDOW_MS`), shared across those endpoints. Over either limit returns `429 rate_limited` with a `scope` of `global` or `per_passport` and a `Retry-After` header. Invalid input returns `400 invalid_input` with a clear detail message.

Auth: when `API_KEYS` is set, every `POST /api/*` route requires a matching `X-API-Key` header — missing → `401 missing_api_key`, wrong → `403 invalid_api_key`. `GET` routes stay public. See the Auth section in the README.

### Verify — example

```bash
# 1. List passports, pick one (e.g. maya-002)
curl -s http://localhost:3000/api/passports | python3 -m json.tool

# 2. Create a signed receipt ($189.99, within Maya's $220 mandate)
curl -s -X POST http://localhost:3000/api/receipts \
  -H 'Content-Type: application/json' \
  -d '{"passport_id":"maya-002","action":"book","merchant":"NikeAI demo merchant","amount":189.99,"instruction":"Get me the limited drop — my size only"}'

# 3. Verify that receipt (copy its id from step 2)
curl -s -X POST http://localhost:3000/api/verify \
  -H 'Content-Type: application/json' \
  -d '{"passport_id":"maya-002","receipt_id":"<receipt-id>"}'
# → {"verdict":"VERIFIED","checks":{...},"elapsed_ms":...}

# 4. Tamper test — verify the same receipt with a changed amount
curl -s -X POST http://localhost:3000/api/verify \
  -H 'Content-Type: application/json' \
  -d '{"passport_id":"maya-002","receipt_id":"<receipt-id>","amount":999}'
# → {"verdict":"FAILED","reason":"receipt_integrity","detail":"...hash no longer matches..."}
```

## Pricing — planned, not yet charged

No one is billed yet — the Alpha is free for the first partner. The planned model, from the roadmap:

| Plan | Price | What it covers |
|---|---|---|
| Sandbox / Alpha | Free | 1 partner, 10 test travellers, book → pay → modify → cancel, all signed |
| Verification API | $0.02–$0.10 per check | `POST /api/verify` and offline verification, per-check billing |
| Enterprise Agent Passport | $25–$50 per agent / month | Passports, key rotation, signed revocation list, webhooks, priority support |
| Consumer Pro | $9 / month | Personal passport, mandate controls, receipt history |

## Personas (seeded, illustrative — not real people)

| Passport | Holder | Anchor | Mandate |
|---|---|---|---|
| №002 `maya-002` | Maya, the drop hunter | Work email + bank card | $220, 1 pair per drop |
| №003 `jay-003` | Jay, pays for the group | Bank + 3 friends vouch | $600 total, $150/person |
| №004 `priya-004` | Priya, guards her ID | University + ID checked once | $300, write-only ID |
| №005 `dario-005` | Dario, the indie seller | Business + sales history | Verified buyers only |

## Tests

```bash
npm test
```

Covers: Ed25519 sign/verify, verify pass, verify fail on tampered amount, mandate over-limit, expired passport, revoked passport, a full API integration test (issue → receipt → verify → tamper → revoke), security (demo signing off by default, no private-key leaks, mandate remaining), validation + rate limiting (400 on bad input, 429 after the limit), auth (open when `API_KEYS` is unset, `401 missing_api_key` / `403 invalid_api_key` when set, correct key works, GETs stay public), audit trail (attempts recorded, `verified_count` only on success, failed lookups logged), renewal (extend by days or date, expired passports revived, revoked passports rejected), the Nuitée Alpha seed + booking cycle (10 alpha travellers, idempotent seed, demo personas untouched, alpha excluded from the default listing, book → pay → modify → cancel all verify, tampering one fails, legacy receipts without `booking_ref` still verify), offline verification (a real server receipt verifies with no server, from receipt + passport or from the export bundle or a bare public key in PEM/base64-DER/hex-DER, tampered amount → `receipt_integrity`, wrong key → `bad_signature`, over-mandate → `mandate_exceeded`, expired → `expired`, offline and `POST /api/verify` agree, private keys refused), signed revocation list (empty → signed, revoke → listed with signature that verifies, tampered list fails, offline verifier honours a fresh list even with a stale passport JSON), key rotation (old receipts stay valid via key history, offline verifier accepts previous keys, revoked passports can't rotate), receipt webhooks (callback URL validation, signed payload delivered with no private keys, 500/unreachable never throws, receipt creation with a bad URL is 400), issuer key custody (demo custody refused in production, env key loads and signs, unreadable key fails startup, no API returns a private key, rotation drill succeeds and old lists still verify), threshold signing (any 2 of 3 shares sign, no single share can sign or reveals the key), and the demo script (`npm run demo` prints VERIFIED then FAILED and exits 0), SLO metrics + load shedding (`GET /api/metrics` reports the verify latency histogram, outcomes, error rate, revocation lag and uptime; above `MAX_CONCURRENT_VERIFY` verify returns `503 load_shedding` with `Retry-After`, counted, consuming no rate-limit budget), and the chaos suite (`npm run chaos`: kill -9 mid-verify, overload, corrupted receipts, revoke mid-transaction — never a false VERIFIED; see [docs/SLOS.md](docs/SLOS.md)), and compliance (`npm run audit:data` passes on a seeded DB and fails on PII columns / stored card numbers / leaked keys; no API response returns a private key or card number; card numbers and other sensitive values are rejected before any write; the audit log holds nothing beyond passport id, receipt id and verdict — see [docs/COMPLIANCE.md](docs/COMPLIANCE.md)).

## Project layout

```
render.yaml     One-click deploy to Render (Docker, persistent disk, API_KEYS prompted)
fly.toml        Fly.io deploy config (Dockerfile, volume at /app/data, API_KEYS via secrets)
Dockerfile      Node 24 slim image, data volume at /app/data, DEMO_SIGNING=0
.dockerignore   Keeps node_modules, data, .git, tests out of the image
.env.example    Env template — API_KEYS, DEMO_SIGNING, RATE_LIMIT_MAX (no real keys)
scripts/
  demo.js       One-command demo: receipt → VERIFIED → tamper → FAILED → audit → renew
  verify-receipt.js Offline verifier: check a receipt/bundle with no server, DB or private key
  check-revocation-propagation.js  Propagation probe: fetch + verify the signed list, fail if lag > bound
  chaos-test.js     Chaos suite (npm run chaos): kill -9 mid-verify, overload, corrupt receipt, revoke mid-transaction
  verify-audit.js   Audit chain replay: fail if any entry was edited, deleted, reordered or truncated
  rotate-issuer-key.js  Issuer key rotation drill: new key, re-signed list, old lists still verify
  data-minimization-audit.js  Data-minimization audit (npm run audit:data): schema, stored values, API responses, ingest probes
  seed-alpha.js Nuitée Alpha seed: 10 fictional test travellers (cohort 'alpha'), idempotent
  alpha-cycle.js Nuitée Alpha booking cycle: book → pay → modify → cancel, each verified
src/
  server.js     Express app, static frontend, API routes
  alpha.js      Nuitée Alpha travellers + idempotent seed + the test-stay cycle definition
  metrics.js    SLO metrics (GET /api/metrics, Prometheus text) + verify load shedding (MAX_CONCURRENT_VERIFY)
  pii.js        PII / secret detectors (card numbers w/ Luhn, private keys, SSN, IBAN, email, phone, address)
  auth.js       Optional API-key auth (API_KEYS env, X-API-Key header); failures logged without the key
  audit.js      Audit trail: SHA-256 hash-chained verification attempts, chain replay/verify
  idempotency.js Idempotency keys for receipt creation (per-caller scope, request hash, 24h TTL)
  revocations.js Signed revocation list: canonical payload, build + verify (signs via a KeyStore)
  keystore.js   Issuer key custody: KeyStore interface, EnvKeyStore, FileKeyStore (demo only)
  threshold.js  Threshold signing stub: 2-of-3 Shamir split of the demo issuer key, FROST design notes
  webhooks.js   Receipt webhooks: callback URL validation, signed payload, fire-and-forget delivery
  db.js         SQLite (node:sqlite) — passports, receipts, verify_attempts (append-only), idempotency_keys
  crypto.js     Ed25519 keys, canonical payload, SHA-256, sign/verify
  seed.js       The four illustrative personas
  verify.js     Verification logic (signature, mandate, expiry, revocation, receipt)
public/
  index.html    Frontend — persona switcher, passport card, verification, receipts, recent activity
  app.js        Frontend logic — talks to /api/*, API-key box in sessionStorage, renew + audit refresh
  styles.css    Reused from the Phase 0 prototype
test/
  crypto.test.js
  verify.test.js
  api.test.js
  auth.test.js
  audit-renew.test.js
  per-passport-rate-limit.test.js
  export.test.js
  offline-verify.test.js
  revocations.test.js
  revocation-propagation.test.js
  keystore.test.js
  threshold.test.js
  alpha.test.js
  demo.test.js
  slos.test.js
  chaos.test.js
docs/
  API.md
  COMPLIANCE.md SOC 2 Type II readiness checklist (honest status, no certification claimed) + data-minimization policy + known issues
  INCIDENT.md   Incident runbook: severities, first 30 minutes, key compromise, revocation, notification template, review
  SLOS.md       Written SLOs, SLIs, metrics, alerting, load-shedding policy, chaos suite
  ALPHA.md      Nuitée Alpha runbook — sandbox setup, the booking cycle, success measures
  PRODUCTION.md Production at $100B scale — what would need to be true for highly reliable, fault-tolerant service: offline-first verification, revocation propagation, key custody, SLOs, failure modes, build order
```

## Security notes — read before production

- **Private keys are never returned by any API response**, including at issuance. The server is the demo custodian; in production, keys live in the holder's device / secure enclave / KMS, and the server only ever sees public keys.
- `/api/passports/:id/sign` is gated behind `DEMO_SIGNING=1` (default off). With the flag off it returns `403 demo_signing_disabled`. Remove it in production.
- Receipts are signed server-side with the stored key in this build for the same reason. Production: sign client-side.
- **API-key auth (optional, off by default):** set `API_KEYS` (comma-separated) and every `POST /api/*` route requires a matching `X-API-Key` header — missing → `401 missing_api_key`, wrong → `403 invalid_api_key`. `GET` routes stay public. If `API_KEYS` is unset the API stays open (local/demo mode) and the server logs a warning on startup — set it before any public deploy. Keys are compared in constant time (SHA-256 + `timingSafeEqual`). The frontend offers a key box that keeps the key in that tab's `sessionStorage` only.
- `/api/verify`, `/api/receipts` and `/api/passports/:id/rotate` are rate-limited twice — 60/min/IP per endpoint by default, plus 10/min per passport across those endpoints — and validate all input, returning clear `400 invalid_input` / `429 rate_limited` errors (`scope: global | per_passport`).
- Key rotation retires public keys only — the private keys of retired keys stay in server custody alongside the current one (demo custody, same caveat as issuance). A retired key can never sign new receipts; it exists only so old receipts stay verifiable.
- **Data minimization:** card numbers, private keys, SSNs and IBANs are rejected (`400 sensitive_data_rejected`) in every stored field; `npm run audit:data` checks the schema, stored values and API responses. Known gaps (public GET reads, server-held holder keys, no retention policy) are listed in [docs/COMPLIANCE.md](docs/COMPLIANCE.md#known-issues). Incident runbook: [docs/INCIDENT.md](docs/INCIDENT.md). There is no SOC 2 report and no pen test yet.
- CI: GitHub Actions runs `npm test` on push / PR to `main`, Node 24 (`.github/workflows/ci.yml`).

## Roadmap

Phase 0 prototype → Phase 1 Alpha (Nuitée Connect sandbox, Jan 2027) → Phase 2 Beta → Launch. See the roadmap in the original pitch docs.

## License

Apache License 2.0 — see [`LICENSE`](LICENSE). Copyright 2026 Nachiket Torwekar.

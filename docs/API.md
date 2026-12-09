# API Docs — The Unforkable Self

Base URL: `http://localhost:3000` (or `$PORT`). All JSON unless noted.

## Auth

Optional API-key auth, configured with the `API_KEYS` env var (comma-separated keys, e.g. `API_KEYS="key-for-nuitee,key-for-partner-two"`).

- **When `API_KEYS` is set:** every `POST /api/*` route requires a matching `X-API-Key` header. Missing key → `401 { error: "missing_api_key" }`; wrong key → `403 { error: "invalid_api_key" }`. `GET` routes stay public.
- **When unset/empty:** local/demo mode — POST routes stay open, and the server logs a warning on startup. `GET /api/health` reports `auth_enabled: true/false`.
- Keys are compared in constant time. Rotate by replacing the key in `API_KEYS` and restarting. Never commit a real key — see `.env.example`. Failed auth attempts are logged server-side with IP + path only (wrong keys are logged by a 12-char SHA-256 fingerprint, never the key value).

```bash
curl -X POST http://localhost:3000/api/verify \
  -H 'Content-Type: application/json' \
  -H 'X-API-Key: <your-key>' \
  -d '{"passport_id":"maya-002","receipt_id":"RCP-002-XXXX"}'
```

## Health

`GET /api/health` — **liveness**. Always `200` while the process answers → `{ ok, status: 'live', service, region, instance_id, db, passports, receipts, audit_attempts, demo_signing, auth_enabled, key_custody, uptime_seconds, time }` — `key_custody` is `{ kind: 'env' | 'file', demo, public_key_fingerprint, ... }`; it never contains key material. DB counts are best-effort: if the DB is down, `db` is `'unavailable'` and the counts are `null` (still `200`, so a DB outage doesn't get a healthy process restarted).

`GET /api/ready` — **readiness**. `200` only when every check passes, `503` otherwise → `{ ready, status: 'ready' | 'not_ready', service, region, instance_id, checks: { db, keystore, revocation_list }, time }`. Each check is `{ ok, elapsed_ms, ... }`, with `error` (code) + `detail` when it fails:
- `db` — the DB answers a read against the schema.
- `keystore` — the issuer KeyStore returns its public key and a probe signature verifies against it.
- `revocation_list` — the signed revocation list can be built from the DB, signed, and verified offline.

`GET /api/metrics` — **SLO metrics**, plain text (Prometheus exposition format), per instance. Verify latency histogram (`unforkable_verify_latency_seconds`, buckets include the 100 ms / 250 ms SLO thresholds exactly), verify outcomes (`unforkable_verify_requests_total{outcome="verified|failed|rejected|error|shed|aborted"}`), `unforkable_verify_error_rate` (`(error + shed) / answered` — FAILED verdicts are correct answers, not errors), `unforkable_verify_shed_total`, in-flight concurrency, `unforkable_revocation_lag_seconds` + the 15 s bound, and `unforkable_uptime_seconds`. Public, no identifiers or keys. Definitions and targets: [SLOS.md](SLOS.md).

Route load-balancer / platform health checks on `/api/ready` (fly.toml and render.yaml do). `region` / `instance_id` come from `REGION` (default `local`) and `INSTANCE_ID` (default `<hostname>-<pid>`); both must match `[A-Za-z0-9._-]{1,64}`.

## Passports

### List — `GET /api/passports`
Returns public passports (no private keys), ordered by passport number.
Default is the demo cohort only — the four personas. Alpha travellers are
excluded unless requested: `GET /api/passports?cohort=alpha` (the 10 test
travellers) or `?cohort=all` (everything). See [`ALPHA.md`](ALPHA.md).

```json
[{ "id": "maya-002", "passport_no": "002", "holder": "Maya", "role": "The drop hunter",
   "attestor": "Maya's personal agent", "anchor_type": "work_email_bank_card",
   "anchor_detail": "…", "mandate_max_amount": 220, "mandate_scope": "trainers-only<=220-1pair",
   "mandate_detail": "$220 · 1 pair per drop", "public_key": "-----BEGIN PUBLIC KEY-----\n…",
   "fingerprint": "<sha256 of public key>", "expires_at": "…", "revoked_at": null, "created_at": "…" }]
```

### Get one — `GET /api/passports/:id`

### Issue — `POST /api/passports`
Body:
```json
{ "holder": "Alex", "role": "Shopper", "attestor": "Alex's personal agent",
  "anchor_type": "work_email", "anchor_detail": "…",
  "mandate_max_amount": 250, "mandate_scope": "groceries-only<=250",
  "mandate_detail": "$250 · groceries only", "expires_days": 365 }
```
Required: `holder`, `attestor`, `anchor_type`, `mandate_scope`.
Returns `201` with the public passport only — **private keys are never returned**, including at issuance.

### Revoke — `POST /api/passports/:id/revoke`
Sets `revoked_at`. Verification after this fails with `revoked`.

### Renew — `POST /api/passports/:id/renew`
Extends the passport's expiry from now. Body: `{ "expires_days": 365 }` (1–1825) or `{ "expires_at": "<ISO date in the future>" }`. Returns the enriched passport. An expired (but not revoked) passport can be renewed back to life; a revoked passport returns `422 revoked`.

### Rotate key — `POST /api/passports/:id/rotate`
Replaces the passport's Ed25519 keypair with a fresh one — the recovery path for a **lost device or a suspected key compromise**. The retired public key is kept in key history, so **old receipts stay valid**: verification tries the current key first, then each previous key, and reports which one verified the receipt (`verified_with_key`: `"current"`, or the previous key's fingerprint). New receipts are signed with the new key only — a retired key can never sign again. Returns the enriched public passport: new `public_key` / `fingerprint`, `previous_public_keys` (in rotation order), `key_rotation_count`, `key_rotated_at`. The new private key is **never returned**, same as at issuance. An expired passport can rotate (renewal is separate); a revoked passport returns `409 revoked` — revocation is final. Rotate again and history accumulates: two rotations keep both retired keys. `GET /api/passports/:id` and list views carry the same history fields, and export bundles carry them too, so an offline verifier has everything it needs.

### Export — `GET /api/passports/:id/export`
Everything a verifier (e.g. Nuitée) needs to check a passport without calling back: the public passport view (no private key), every receipt with its signature + hash + payload, and each receipt's verification status recomputed at export time. Read-only — exporting never bumps `verified_count` and never writes to the audit trail. A revoked passport's receipts export with `verification.verdict: "FAILED"` / `reason: "revoked"`.

```json
{ "format": "unforkable-self-export/2", "exported_at": "…",
  "passport": { "id": "maya-002", "holder": "Maya", "mandate_remaining": 30.01, "revoked": false, "…" },
  "revocations": { "format": "unforkable-self-revocations/1", "issued_at": "…",
    "entries": [], "count": 0, "public_key": "-----BEGIN PUBLIC KEY-----\n…", "signature": "…" },
  "receipts": [{ "id": "RCP-002-…", "hash": "…", "signature": "…", "verified_count": 1,
                 "verification": { "verdict": "VERIFIED", "reason": null, "checks": { "…" }, "elapsed_ms": 0.4 } }],
  "summary": { "receipt_count": 1, "verified": 1, "failed": 0, "total_verified_count": 1 } }
```

`GET /api/passports/:id/export` for an unknown passport → `404 passport_not_found`.

## Offline verification — `npm run verify:receipt`

A verifier (e.g. Nuitée) can check a signed receipt **without calling this server at all** — so it never has to trust the issuer's server to tell the truth about its own receipts. `scripts/verify-receipt.js` is a standalone CLI: no server, no DB, no network, no private key. It runs the same `verifyReceipt()` code as `POST /api/verify` (same canonical payload, same SHA-256, same Ed25519 check), so offline and online verdicts agree on the same receipt.

```bash
# 1. Create a receipt (Maya, $189.99 — inside her $220 mandate) and save it
curl -s -X POST http://localhost:3000/api/receipts \
  -H 'Content-Type: application/json' \
  -d '{"passport_id":"maya-002","action":"book","merchant":"NikeAI demo merchant","amount":189.99,"instruction":"Get me the limited drop — my size only"}' \
  > receipt.json
# 2. Save the public passport (or the whole export bundle)
curl -s http://localhost:3000/api/passports/maya-002 > passport.json
#    — or: curl -s http://localhost:3000/api/passports/maya-002/export > bundle.json

# 3. Verify offline — exit 0, prints VERIFIED
npm run verify:receipt -- --receipt receipt.json --passport passport.json
# → VERIFIED  RCP-002-… — Passport maya-002 (Maya) is genuine, …
# A whole bundle verifies every receipt in it:
npm run verify:receipt -- --receipt bundle.json
# A bare public key works too (PEM, or base64/hex of the PEM or DER form):
npm run verify:receipt -- --receipt receipt.json --public-key "$(python3 -c "import json;print(json.load(open('passport.json'))['public_key'])")"
# → VERIFIED … (expiry is reported skipped, not passed — no passport was supplied)
```

Tamper with the receipt (e.g. change `amount` to `999` in `receipt.json`) and the same command exits 1 with `FAILED (receipt_integrity)`. Other failure reasons: `bad_signature` (wrong public key), `mandate_exceeded` (amount over the mandate — pass `--mandate <amount>` to check against a different cap), `expired`, `revoked`. With a bundle, `--receipt-id <id>` verifies one receipt; `--json` prints machine-readable output. A private key is never accepted — passing one exits 2.

**After a key rotation** (`POST /api/passports/:id/rotate`), a receipt signed with the retired key still verifies offline: a passport file or export bundle already carries `previous_public_keys`, so the same command above works unchanged and prints `verified with key: <fingerprint of the retired key>`. If you only have the new bare public key, pass the retired keys explicitly — `--previous-keys <file.json>` or `--previous-keys '["-----BEGIN PUBLIC KEY-----\\n…"]'` (`--key-history` is an alias). Without the retired key, an old receipt fails as `bad_signature` — the verifier tells you it tried the supplied key only.

## Signed revocation list

### `GET /api/revocations`
```json
{ "format": "unforkable-self-revocations/2", "issued_at": "…", "sequence": 1,
  "entries": [{ "sequence": 1, "passport_id": "maya-002", "revoked_at": "…", "issued_at": "…" }], "count": 1,
  "public_key": "-----BEGIN PUBLIC KEY-----\n…", "signature": "…" }
```
Every revoked passport, signed Ed25519 by the server issuer key (generated on first use, stored in SQLite — demo custody; in production the issuer key lives in a KMS/HSM). Each revocation has a monotonic `sequence` (never reused) and the `issued_at` it was recorded; the list's top-level `sequence` is the highest entry (0 when empty) — a watermark: a verifier holding sequence N has every revocation up to N. A verifier checks the signature against the embedded public key over the canonical payload `revocations/2|<JSON [issued_at, sequence, [[seq, passport_id, revoked_at, issued_at], …]]>` (format `/1` lists — no sequences, payload `revocations|<issued_at>|<passport_id>:<revoked_at>|…` — still verify), so a tampered list fails as `revocation_list_integrity` instead of silently passing. The list is a snapshot — only as fresh as `issued_at`, so fetch a fresh list for high-value checks. Export bundles (format `/2`) carry this list at export time.

Offline: `npm run verify:receipt -- --receipt receipt.json --passport passport.json --revocations revocations.json` (or just `--receipt bundle.json` — v2 bundles carry the list). A passport on the list fails as `revoked`, even if the passport JSON itself is stale (revoked after export).

`POST /api/passports/:id/revoke` returns the passport plus `revocation_sequence`. Revoking is idempotent: a repeat keeps the original `revoked_at` and sequence.

### `GET /api/revocations/status`
```json
{ "latest_sequence": 3, "latest_passport_id": "dario-005", "issued_at": "…", "age_seconds": 42.1,
  "list_issued_at": "…", "list_sequence": 3, "propagation_lag_seconds": 0.001, "count": 3,
  "now": "…", "max_lag_seconds": 15, "within_bound": true }
```
Propagation monitoring, unsigned (for dashboards and alerts, not verification decisions). `age_seconds` = now − the latest revocation's `issued_at`. `propagation_lag_seconds` = now − `issued_at` of the signed list the origin serves; the origin signs on demand, so this is ~0 here — downstream copies (edge caches, SDK caches) are measured with the same formula by the check script. `within_bound` compares lag to `REVOCATION_MAX_LAG_SECONDS` (default 15).

### Propagation check — `npm run check:revocations`
```
npm run check:revocations -- --url https://edge.example.com [--max-lag 15] [--issuer-public-key issuer.pem] [--min-sequence 3] [--json]
npm run check:revocations -- --file cached-revocations.json
```
Fetches the list (origin, edge URL, or a file: bare list, SDK cache file, or export bundle), verifies its signature (and pin), and reports `lag_seconds` = now − signed `issued_at`. Exit 1 when lag exceeds `--max-lag` / `REVOCATION_MAX_LAG_SECONDS` (default 15s) — `revocation_lag_exceeded` — or on `revocation_list_integrity`, `revocation_list_unavailable`, or `revocation_sequence_behind` (with `--min-sequence`, e.g. the origin's `latest_sequence`). Exit 2 on usage errors. Run it per region from cron / a probe and alert on non-zero.

SDK: `RevocationCache#latestSequence()` is the highest sequence it has seen; the cache never replaces a held list with one of lower sequence (`sequence_regressed`); every `verifyReceiptWithRevocations` verdict carries `revocation_sequence` (null without a list or with a `/1` list).

## Audit trail

### `GET /api/audit?limit=20` / `GET /api/audit?after_id=N&limit=100`
Every `POST /api/verify` outcome is recorded — including failed lookups (`passport_not_found`, `receipt_not_found`) — with verdict, reason, and `elapsed_ms`. No keys or payloads are stored. Response: `{ attempts: [{ id, passport_id, receipt_id, verdict, reason, elapsed_ms, created_at, region, instance_id, prev_hash, entry_hash }], total, verified, failed, chain: { algorithm, genesis_hash, head_id, head_hash, last_issued_id } }`, most recent first. With `after_id`, entries come oldest-first starting after that id (replay / pagination). `limit` defaults to 20, max 100. `GET /api/health` also reports `audit_attempts`.

**Tamper-evident (hash chain, `sha256-chain/1`).** `entry_hash = SHA-256(prev_hash + payload)`, where `payload` is the JSON array `[id, passport_id, receipt_id, verdict, reason, elapsed_ms, created_at]` and the first entry's `prev_hash` is 64 zeros. Editing an entry breaks its hash; deleting or reordering breaks the next link and the id sequence; dropping the newest entries is caught against the highest id ever issued (`last_issued_id`). SQLite triggers refuse `UPDATE`/`DELETE` on the log. Corrections are made by appending, never by editing.

`npm run verify:audit` replays the chain — from the local DB (`--db <file>`, opened read-only) or over HTTP (`--url <base>`) — and exits `1` on any break (`entry_hash_mismatch`, `prev_hash_mismatch`, `id_gap`, `id_out_of_order`, `tail_truncated`, `missing_hash`), `2` on usage errors. A chain rewritten end-to-end by someone with write access stays internally consistent, so record `chain.head_id:head_hash` somewhere they can't edit and check it with `--expect-head <id>:<hash>`.

Receipts carry `verified_count`, bumped only when a verification **succeeds** — a tampered (failed) attempt does not count.

### Sign (demo only, gated) — `POST /api/passports/:id/sign`
Only when `DEMO_SIGNING=1` is set. Default (off) returns `403 demo_signing_disabled`.
Body: `{ "payload": "string to sign" }` → `{ passport_id, payload, signature }`
Remove in production — keys must live on the holder's device.

## Receipts — AP2-style

### Create — `POST /api/receipts`
Body:
```json
{ "passport_id": "maya-002", "action": "book", "instruction": "Get me the limited drop — my size only",
  "merchant": "NikeAI demo merchant", "amount": 189.99, "currency": "USD" }
```
Required: `passport_id`, `action`, `merchant`, `amount`.
Optional: `booking_ref` (string, max 100 chars) — ties the receipts of one
booking together (e.g. the Alpha's book → pay → modify → cancel cycle, all
under `ALPHA-BKG-001`). It is sealed into the payload when present.
Server checks mandate / expiry / revocation **before** signing, then:
- canonical payload = `receipt_id|passport_id|holder|agent|instruction|action|merchant|amount|currency|scope` plus `|booking_ref` when one is supplied (receipts issued without a `booking_ref` keep the exact old payload and still verify)
- `hash` = SHA-256 of that payload
- `signature` = Ed25519 signature of the payload with the passport private key

Returns `201` with the receipt. `422 mandate_exceeded` if amount > mandate max.

**Idempotency.** Send an `Idempotency-Key` header (or an `idempotency_key` body field — same value if you send both; 1–255 printable ASCII, no spaces) to make retries safe:
- same key + same request → `200` with the **original** receipt (same `id`, same signature) and an `Idempotent-Replayed: true` header — nothing is re-signed, no second receipt, no second charge against the mandate, no second webhook;
- same key + a different request → `409 { error: "idempotency_key_conflict", receipt_id }` (the receipt the key already belongs to);
- no key → every request creates a new receipt.

"Same request" means the same `passport_id, action, instruction, merchant, amount, currency, scope, booking_ref, callback_url` (canonical JSON, SHA-256 — key order and whitespace don't matter; absent = `null`). Keys are scoped per caller (a fingerprint of the `X-API-Key`, never the key itself), stored in `idempotency_keys` with the request hash and receipt ID, and expire after 24h (`IDEMPOTENCY_TTL_MS`); after that the key is free again. Only successful creations are recorded — a request rejected with `4xx` stores nothing, so it can be fixed and retried under the same key. Receipt IDs carry a random suffix, and a duplicate receipt ID is rejected (`409 duplicate_receipt_id`), never overwritten.

### Receipt webhooks — optional `callback_url`

Pass `callback_url` when creating a receipt and the signed receipt is POSTed to your server as soon as it is created:

```json
{ "passport_id": "maya-002", "action": "book", "merchant": "Shop", "amount": 50,
  "callback_url": "https://partner.example.com/hooks/receipts" }
```

- `callback_url` must be `http` or `https`, no embedded credentials, max 2048 chars — anything else is `400 invalid_input`. Production partners should use `https`.
- Delivery is fire-and-forget (5s timeout): a slow or down callback never fails or delays receipt creation. A non-2xx response or a network error is logged server-side and the receipt still returns `201`.
- Payload: `{ event: "receipt.created", issued_at, receipt, passport: { id, passport_no, holder, public_key, fingerprint }, verification: { verdict, … } }` — no private keys, no API keys.
- Authenticity is the receipt's own Ed25519 signature, sent as the `X-Unforkable-Signature` header and in `receipt.signature` — verify it against `passport.public_key` in the payload. `X-Unforkable-Event: receipt.created` names the event.

### Get one — `GET /api/receipts/:id`
### List — `GET /api/receipts?passport_id=maya-002`

## Verify

### `POST /api/verify`

**Verify a stored receipt** (tamper test: pass a different `amount`):
```json
{ "passport_id": "maya-002", "receipt_id": "RCP-002-XXXX", "amount": 999 }
```

**Verify a raw signed payload:**
```json
{ "passport_id": "maya-002", "payload": "…|…", "signature": "<base64>", "amount": 189.99 }
```

Response — verified:
```json
{ "verdict": "VERIFIED", "reason": null, "detail": "…",
  "checks": { "passport_exists": true, "key_registration": true, "signature": true,
              "live_attestation": true, "mandate": true, "expiry": true,
              "revocation": true, "receipt_integrity": true },
  "verified_with_key": "current",
  "elapsed_ms": 0.42 }
```
`verified_with_key` is `"current"` when the passport's current key signed the receipt, or the fingerprint of the previous key that did (after a key rotation — see Rotate key above). For a raw payload verified without a signature it is `"current"`.

Response — failed (examples):
- `passport_not_found`, `receipt_not_found`
- `revoked` — passport was revoked
- `expired` — passport past `expires_at`
- `mandate_exceeded` — amount > mandate max
- `bad_signature` — signature does not verify
- `receipt_integrity` — recomputed SHA-256 does not match the sealed hash (tampered amount/action)

All checks run server-side; `elapsed_ms` is measured in the verify function.

## Rate limiting & validation

`POST /api/verify`, `POST /api/receipts` and `POST /api/passports/:id/rotate` are rate-limited twice: a global cap of 60 requests/minute per IP per endpoint by default (`RATE_LIMIT_MAX` / `RATE_LIMIT_WINDOW_MS`), plus a per-passport cap of 10 receipt-creation + verify attempts + rotations per minute per passport by default (`PER_PASSPORT_RATE_LIMIT_MAX` / `PER_PASSPORT_RATE_LIMIT_WINDOW_MS`). The per-passport budget is shared across those endpoints, so one passport can't dodge it by switching between them, and a busy passport never blocks the others. Over either limit: `429 { error: "rate_limited", scope: "global" | "per_passport", retry_after_seconds }` with a `Retry-After` header; the per-passport 429 also names the `passport_id`.

**Load shedding:** each instance admits at most `MAX_CONCURRENT_VERIFY` (default 50) `POST /api/verify` requests at once. Above that: `503 { error: "load_shedding", detail, retry_after_seconds }` with a `Retry-After` header (`LOAD_SHED_RETRY_AFTER_SECONDS`, default 1). It is not a verdict — retry with jitter, or verify offline with the SDK. Shedding runs before auth and the rate limits, so a shed request consumes no per-IP or per-passport budget; the 429 limits above are unchanged for admitted requests. Shed requests are counted in `GET /api/metrics`.

Invalid input: `400 { error: "invalid_input", detail: "…" }`.
Sensitive data (data minimization, [COMPLIANCE.md](COMPLIANCE.md#8-data-minimization)): a card number (Luhn-valid), PEM private key, US SSN or IBAN in any stored text field — receipt `passport_id` / `merchant` / `instruction` / `scope` / `booking_ref`, passport `holder` / `role` / `attestor` / `anchor_type` / `anchor_detail` / `mandate_scope` / `mandate_detail`, verify `passport_id` / `receipt_id`, or an `Idempotency-Key` — is `400 { error: "sensitive_data_rejected", field, type, detail }`, rejected before anything is written; the value is never echoed. Verify `passport_id` / `receipt_id` must also match `^[A-Za-z0-9][A-Za-z0-9._:-]{0,99}$` (they are written to the append-only audit log), else `400 invalid_input`.
Receipts: `action` must be one of `book, pay, modify, cancel, verify, sell`; `amount` must be a finite number > 0 and <= 1000000; `currency` must be a 3-letter uppercase code; `merchant` max 200 chars; `booking_ref` max 100 chars when supplied; `callback_url` must be http/https with no credentials when supplied.
Verify: `amount` must be a finite number if supplied; `receipt_id` / `payload` / `signature` must be strings.

Passports returned by `GET /api/passports` and `GET /api/passports/:id` include `mandate_spent`, `mandate_remaining` (null if no amount cap), `revoked` (boolean), and key-rotation history — `previous_public_keys` (retired public keys, in rotation order), `key_rotation_count`, `key_rotated_at` (null if never rotated) — in addition to the public key fields. No endpoint returns a private key.

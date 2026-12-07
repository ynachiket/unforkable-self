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

`GET /api/health` → `{ ok, service, passports, receipts, audit_attempts, demo_signing, auth_enabled, time }`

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

### Export — `GET /api/passports/:id/export`
Everything a verifier (e.g. Nuitée) needs to check a passport without calling back: the public passport view (no private key), every receipt with its signature + hash + payload, and each receipt's verification status recomputed at export time. Read-only — exporting never bumps `verified_count` and never writes to the audit trail. A revoked passport's receipts export with `verification.verdict: "FAILED"` / `reason: "revoked"`.

```json
{ "format": "unforkable-self-export/1", "exported_at": "…",
  "passport": { "id": "maya-002", "holder": "Maya", "mandate_remaining": 30.01, "revoked": false, "…" },
  "receipts": [{ "id": "RCP-002-…", "hash": "…", "signature": "…", "verified_count": 1,
                 "verification": { "verdict": "VERIFIED", "reason": null, "checks": { "…" }, "elapsed_ms": 0.4 } }],
  "summary": { "receipt_count": 1, "verified": 1, "failed": 0, "total_verified_count": 1 } }
```

`GET /api/passports/:id/export` for an unknown passport → `404 passport_not_found`.

## Audit trail

### `GET /api/audit?limit=20`
Every `POST /api/verify` outcome is recorded — including failed lookups (`passport_not_found`, `receipt_not_found`) — with verdict, reason, and `elapsed_ms`. No keys or payloads are stored. Response: `{ attempts: [{ id, passport_id, receipt_id, verdict, reason, elapsed_ms, created_at }], total, verified, failed }`, most recent first. `limit` defaults to 20, max 100. `GET /api/health` also reports `audit_attempts`.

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
  "elapsed_ms": 0.42 }
```

Response — failed (examples):
- `passport_not_found`, `receipt_not_found`
- `revoked` — passport was revoked
- `expired` — passport past `expires_at`
- `mandate_exceeded` — amount > mandate max
- `bad_signature` — signature does not verify
- `receipt_integrity` — recomputed SHA-256 does not match the sealed hash (tampered amount/action)

All checks run server-side; `elapsed_ms` is measured in the verify function.

## Rate limiting & validation

`POST /api/verify` and `POST /api/receipts` are rate-limited twice: a global cap of 60 requests/minute per IP per endpoint by default (`RATE_LIMIT_MAX` / `RATE_LIMIT_WINDOW_MS`), plus a per-passport cap of 10 receipt-creation + verify attempts per minute per passport by default (`PER_PASSPORT_RATE_LIMIT_MAX` / `PER_PASSPORT_RATE_LIMIT_WINDOW_MS`). The per-passport budget is shared across both endpoints, so one passport can't dodge it by switching between them, and a busy passport never blocks the others. Over either limit: `429 { error: "rate_limited", scope: "global" | "per_passport", retry_after_seconds }` with a `Retry-After` header; the per-passport 429 also names the `passport_id`.

Invalid input: `400 { error: "invalid_input", detail: "…" }`.
Receipts: `action` must be one of `book, pay, modify, cancel, verify, sell`; `amount` must be a finite number > 0 and <= 1000000; `currency` must be a 3-letter uppercase code; `merchant` max 200 chars; `booking_ref` max 100 chars when supplied.
Verify: `amount` must be a finite number if supplied; `receipt_id` / `payload` / `signature` must be strings.

Passports returned by `GET /api/passports` and `GET /api/passports/:id` include `mandate_spent`, `mandate_remaining` (null if no amount cap), and `revoked` (boolean), in addition to the public key fields. No endpoint returns a private key.

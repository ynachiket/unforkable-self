# API Docs — The Unforkable Self

Base URL: `http://localhost:3000` (or `$PORT`). All JSON unless noted.

## Health

`GET /api/health` → `{ ok, service, passports, receipts, time }`

## Passports

### List — `GET /api/passports`
Returns public passports (no private keys), ordered by passport number.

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
Returns `201` with the public passport **plus `private_key` — shown only at issuance**. Save it; it is never returned again.

### Revoke — `POST /api/passports/:id/revoke`
Sets `revoked_at`. Verification after this fails with `revoked`.

### Sign (demo only) — `POST /api/passports/:id/sign`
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
Server checks mandate / expiry / revocation **before** signing, then:
- canonical payload = `receipt_id|passport_id|holder|agent|instruction|action|merchant|amount|currency|scope`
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

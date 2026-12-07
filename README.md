# The Unforkable Self

Agent Passport verification layer — a fully working backend + frontend, not just a demo page.

One person. One agent. One passport that proves — cryptographically — that an agent acted **for you, with your permission**, and leaves a signed receipt anyone can check and no one can copy.

## What it does

- **Issue passports** with a real Ed25519 keypair, holder, attestor, anchor, mandate (max amount + scope), expiry, and revocation
- **Verify in <100ms** via `POST /api/verify` — signature, mandate, expiry, revocation, receipt integrity
- **Signed receipts** via `POST /api/receipts` — AP2-style, SHA-256, Ed25519 signature, downloadable as JSON. Edit the amount and verification fails.
- **Four illustrative personas** seeded on first run — Maya №002, Jay №003, Priya №004, Dario №005. No real person's passport is included.

## Quick start

```bash
npm install
npm start
# open http://localhost:3000
```

Port: `3000` by default, or `PORT=8080 npm start`.

Data is stored in SQLite at `data/unforkable.db` (created on first run, gitignored). Delete that file to re-seed the four personas with fresh keys.

## Deploy

The image is Node 24 slim, `npm ci --omit=dev`, no dev dependencies, and runs as the `node` user. SQLite lives in `/app/data` — mount a volume there, or the seeded personas are re-created with fresh keys on every restart.

**Production env — set these explicitly:**

| Variable | Production value | Why |
|---|---|---|
| `DEMO_SIGNING` | `0` (default) | Demo signing must stay off in production — keys must live on the holder's device |
| `RATE_LIMIT_MAX` | `60` (default, per IP per minute) | Limits `/api/verify` and `/api/receipts`; raise only if a trusted partner needs more |
| `API_KEYS` | **set in production** (comma-separated) | When set, every `POST /api/*` route requires a matching `X-API-Key` header; unset = local/demo mode, open. See Auth below |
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
  unforkable-self
# open http://localhost:3000/api/health
```

Without `-v`, the container still runs, but passports and receipts are lost when it is removed.

### Render

Render detects the `Dockerfile` automatically:

1. New → Web Service → connect `ynachiket/unforkable-self`
2. Runtime: **Docker**
3. Add a persistent disk, mount path `/app/data`
4. Environment variables: `DEMO_SIGNING=0`, `RATE_LIMIT_MAX=60`, `API_KEYS="replace-with-a-long-random-key"` (Render sets `PORT` for you)

### Fly.io

```bash
fly launch --no-deploy   # pick the Dockerfile, do not add a Postgres DB
fly volumes create unforkable_data --size 1   # 1 GB is plenty for SQLite
fly deploy
```

In `fly.toml`, mount the volume at `/app/data` and set:

```toml
[env]
  DEMO_SIGNING = "0"
  RATE_LIMIT_MAX = "60"
  API_KEYS = "replace-with-a-long-random-key"

[[mounts]]
  source = "unforkable_data"
  destination = "/app/data"
```

Fly sets `PORT` automatically; the server listens on it.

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
| `GET` | `/api/health` | Health + counts |
| `GET` | `/api/passports` | List passports (public keys only) |
| `GET` | `/api/passports/:id` | One passport |
| `POST` | `/api/passports` | Issue a passport (generates Ed25519 keypair) |
| `POST` | `/api/passports/:id/revoke` | Revoke a passport |
| `POST` | `/api/passports/:id/sign` | **Demo only, gated:** sign a payload — only when `DEMO_SIGNING=1`, otherwise 403 |
| `POST` | `/api/receipts` | Create an AP2-style signed receipt — rate-limited, validated |
| `GET` | `/api/receipts/:id` | One receipt |
| `GET` | `/api/receipts?passport_id=…` | Receipts for a passport |
| `POST` | `/api/verify` | Verify a passport / receipt — `VERIFIED` or `FAILED` with a reason — rate-limited, validated |

Rate limiting: `/api/verify` and `/api/receipts` are limited to 60 requests/minute per IP by default (`RATE_LIMIT_MAX` / `RATE_LIMIT_WINDOW_MS` env). Over the limit returns `429 rate_limited` with a `Retry-After` header. Invalid input returns `400 invalid_input` with a clear detail message.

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

Covers: Ed25519 sign/verify, verify pass, verify fail on tampered amount, mandate over-limit, expired passport, revoked passport, a full API integration test (issue → receipt → verify → tamper → revoke), security (demo signing off by default, no private-key leaks, mandate remaining), validation + rate limiting (400 on bad input, 429 after the limit), and auth (open when `API_KEYS` is unset, `401 missing_api_key` / `403 invalid_api_key` when set, correct key works, GETs stay public).

## Project layout

```
Dockerfile      Node 24 slim image, data volume at /app/data, DEMO_SIGNING=0
.dockerignore   Keeps node_modules, data, .git, tests out of the image
.env.example    Env template — API_KEYS, DEMO_SIGNING, RATE_LIMIT_MAX (no real keys)
src/
  server.js     Express app, static frontend, API routes
  auth.js       Optional API-key auth (API_KEYS env, X-API-Key header)
  db.js         SQLite (node:sqlite) — passports, receipts
  crypto.js     Ed25519 keys, canonical payload, SHA-256, sign/verify
  seed.js       The four illustrative personas
  verify.js     Verification logic (signature, mandate, expiry, revocation, receipt)
public/
  index.html    Frontend — persona switcher, passport card, verification, receipts
  app.js        Frontend logic — talks to /api/*, API-key box in sessionStorage
  styles.css    Reused from the Phase 0 prototype
test/
  crypto.test.js
  verify.test.js
  api.test.js
  auth.test.js
docs/
  API.md
```

## Security notes — read before production

- **Private keys are never returned by any API response**, including at issuance. The server is the demo custodian; in production, keys live in the holder's device / secure enclave / KMS, and the server only ever sees public keys.
- `/api/passports/:id/sign` is gated behind `DEMO_SIGNING=1` (default off). With the flag off it returns `403 demo_signing_disabled`. Remove it in production.
- Receipts are signed server-side with the stored key in this build for the same reason. Production: sign client-side.
- **API-key auth (optional, off by default):** set `API_KEYS` (comma-separated) and every `POST /api/*` route requires a matching `X-API-Key` header — missing → `401 missing_api_key`, wrong → `403 invalid_api_key`. `GET` routes stay public. If `API_KEYS` is unset the API stays open (local/demo mode) and the server logs a warning on startup — set it before any public deploy. Keys are compared in constant time (SHA-256 + `timingSafeEqual`). The frontend offers a key box that keeps the key in that tab's `sessionStorage` only.
- `/api/verify` and `/api/receipts` are rate-limited (60/min/IP by default) and validate all input, returning clear `400 invalid_input` / `429 rate_limited` errors.
- CI: GitHub Actions runs `npm test` on push / PR to `main`, Node 24 (`.github/workflows/ci.yml`).

## Roadmap

Phase 0 prototype → Phase 1 Alpha (Nuitée Connect sandbox, Jan 2027) → Phase 2 Beta → Launch. See the roadmap in the original pitch docs.

## License

MIT

# Nuitée Alpha Runbook — The Unforkable Self

**Scope:** 1 hotel (sandbox test property), 10 test travellers, 2 weeks.
**Status:** prep complete in this repo; the Alpha has not started — it starts
when Nuitée points its sandbox at a running instance and the seed below is run
against that instance's DB. Local head `bbcdb67`, tests 59/59, demo + alpha
cycle pass. GitHub lags behind local (partial push in progress) — do not
share the repo link as the Alpha source until the push clears.

Everything here is test data. The 10 travellers are fictional
("Alpha Traveller 01 (test)" … "Alpha Traveller 10 (test)"), the hotel is a
sandbox test property ("Nuitée Sandbox — Test Hotel 01"), and no real person,
real hotel, real credential, or real money is involved.

## Setup (sandbox)

```bash
npm install
npm start          # or PORT=8080 npm start; data lives in data/unforkable.db
```

On first start the server seeds the 4 demo personas (Maya №002, Jay №003,
Priya №004, Dario №005). Then seed the Alpha travellers:

```bash
npm run alpha:seed
# Nuitée Alpha seed — 10 test travellers (cohort 'alpha')
#   created: alpha-01, …, alpha-10
```

The seed is idempotent — re-running it skips travellers that already exist
and never duplicates them. It never touches the demo personas.

For a sandbox that Nuitée can reach, set `API_KEYS` (one key for Nuitée) and
share only that key — see README "Auth". `DEMO_SIGNING` stays `0`.

## The travellers

| Passport | Holder | Mandate |
|---|---|---|
| `A01` `alpha-01` … `A10` `alpha-10` | Alpha Traveller 01 (test) … 10 (test) | $1,500 max · `hotel-stay<=1500-nuitee-sandbox` · Nuitée sandbox hotel stays only |

Each traveller has their own Ed25519 passport (own keypair, own fingerprint),
1-year expiry, and a sandbox-test-account anchor. Private keys are never
returned by any API response, including at issuance.

Alpha travellers live in cohort `alpha`, separate from the demo personas
(cohort `demo`):

```bash
curl -s http://localhost:3000/api/passports            # demo personas only (default)
curl -s "http://localhost:3000/api/passports?cohort=alpha"  # the 10 test travellers
curl -s "http://localhost:3000/api/passports?cohort=all"    # everything
```

## The booking cycle — one test stay

One stay, one `booking_ref`, four signed receipts. The reference flow is
Alpha Traveller 01, booking `ALPHA-BKG-001`, at the sandbox test hotel:

| Step | Action | Amount | What it proves |
|---|---|---|---|
| 1. Book | `book` | $289.00 | 2 nights held under the mandate |
| 2. Pay | `pay` | $289.00 | Payment in full, signed receipt |
| 3. Modify | `modify` | $319.00 | Room upgrade, new total sealed |
| 4. Cancel | `cancel` | $319.00 | Full refund of the modified amount |

Run the whole cycle end-to-end (fresh temp DB, real server, each receipt
verified through `POST /api/verify`, plus a tamper test on the cancel receipt):

```bash
npm run alpha:cycle
# ALPHA CYCLE PASS — book → pay → modify → cancel all verified.
```

Against a live sandbox server, the same four steps are plain API calls
(`X-API-Key` header needed if `API_KEYS` is set):

```bash
BASE=http://localhost:3000
for STEP in "book 289.00" "pay 289.00" "modify 319.00" "cancel 319.00"; do
  set -- $STEP
  curl -s -X POST $BASE/api/receipts -H 'Content-Type: application/json' \
    -d "{\"passport_id\":\"alpha-01\",\"action\":\"$1\",\"merchant\":\"Nuitée Sandbox — Test Hotel 01\",\"amount\":$2,\"booking_ref\":\"ALPHA-BKG-001\",\"instruction\":\"Alpha test stay — $1\"}"
done
# then verify each receipt id:
curl -s -X POST $BASE/api/verify -H 'Content-Type: application/json' \
  -d '{"passport_id":"alpha-01","receipt_id":"<receipt-id>"}'
# → {"verdict":"VERIFIED", …}
```

`booking_ref` is sealed into the receipt payload (appended to the canonical
`receipt_id|passport_id|…|scope` payload, then SHA-256 + Ed25519 signed), so
all four receipts of one stay are provably tied together. Receipts issued
before `booking_ref` existed verify exactly as before — the field is only
added to the payload when present. Tamper test: verify a receipt with a
changed amount (e.g. `"amount": 999`) → `FAILED / receipt_integrity`.

A verifier that wants everything offline can pull the export bundle and
check it with no server at all:

```bash
curl -s http://localhost:3000/api/passports/alpha-01/export > bundle.json
npm run verify:receipt -- --receipt bundle.json
# → VERIFIED — all 4 receipts verified offline.
```

Revocation is covered offline too. Export bundles are v2 and carry the
signed revocation list; a verifier can also fetch it fresh:

```bash
curl -s http://localhost:3000/api/revocations > revocations.json
npm run verify:receipt -- --receipt bundle.json --revocations revocations.json
# A passport revoked after the bundle was exported still fails as
# `revoked` — even with a stale passport JSON. A tampered list fails as
# `revocation_list_integrity` instead of silently passing.
```

## Success measures (from the roadmap)

| Measure | Target | How to check |
|---|---|---|
| Verification latency | < 100 ms p95 | `elapsed_ms` on every `POST /api/verify` response; `npm run alpha:cycle` fails if any step's verify is ≥ 100 ms |
| Fraud | 0 | Tampered receipts fail `receipt_integrity`; audit trail (`GET /api/audit`) shows every attempt with verdict + reason |
| Dispute resolution | < 10 min | A disputed booking is settled by re-verifying its receipts (`POST /api/verify`) or pulling the export bundle — no back-and-forth, the signature + hash decide it |
| Pricing | Pilot free for the first 10,000 verified bookings | Count verified attempts in `GET /api/audit` (`total` / `verified`); receipts carry `verified_count` |

## What is NOT in this Alpha

- **Real Nuitée sandbox credentials / endpoints.** The sandbox hotel above is
  a labelled test merchant. Connecting to Nuitée's real sandbox needs
  credentials and endpoint details only the user / Nuitée can supply.
- **Real travellers or real money.** All 10 travellers are fictional test
  accounts; amounts are test amounts against a $1,500 test mandate.
- **Changes to auth, rate limiting, or the demo personas.** Untouched:
  per-passport cap is still 10 receipt + verify attempts per minute per
  passport (the 4-receipt + 5-verify cycle uses 9, by design), and the demo
  listing still shows only Maya, Jay, Priya, and Dario by default.

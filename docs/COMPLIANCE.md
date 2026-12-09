# Compliance — SOC 2 Type II readiness

Written Dec 8, 2026 (PRODUCTION.md step 7). Companion docs: [`INCIDENT.md`](INCIDENT.md) (incident runbook), [`SLOS.md`](SLOS.md) (availability objectives), [`PRODUCTION.md`](PRODUCTION.md) (roadmap).

## Where we actually stand

**Unforkable Self has no SOC 2 report, Type I or Type II.** No auditor has been engaged, no audit period has started, and no penetration test has been run. Nothing in this repository should be read as a certification, an attestation, or a third-party assessment.

This document is a **readiness checklist**: the controls a SOC 2 Type II examination would look for, mapped to what the codebase does today, with an honest status. A Type II report covers an observation period. During that period the controls have to be *shown operating*, with evidence, not just designed. That period has not started. Most "Done" items below are *design* controls in code; the operating evidence (reviews, drills on a schedule, access reviews, tickets) mostly does not exist yet.

Legend: **Done** = implemented and covered by a test or script in this repo. **In progress** = a foundation exists, but there is a gap named in the row. **Not started** = nothing in the repo does this yet.

Areas follow the AICPA Trust Services Criteria headings (Security / common criteria, Availability, Confidentiality, Privacy). The CC numbers are given as orientation only. An auditor would do the real mapping.

---

## 1. Access control (CC6)

| Control | Status | What exists / what's missing |
|---|---|---|
| Authentication on state-changing API calls | **Done** | `API_KEYS` (comma-separated) gates every `POST /api/*` route (`src/auth.js`). Constant-time comparison (SHA-256 + `timingSafeEqual`). Tests: `test/auth.test.js`. |
| No secrets in logs | **Done** | Auth failures log a 12-hex SHA-256 fingerprint of a wrong key, never the key itself. The audit log stores no API keys (`src/audit.js`). The idempotency scope is a hash of the caller's key. |
| Auth required in production deploys | **In progress** | `render.yaml` declares `API_KEYS` (`sync: false`), but the server *starts open* when `API_KEYS` is unset and only logs a warning. Nothing refuses `NODE_ENV=production` without keys, unlike `DEMO_SIGNING` and `DEMO_KEY_CUSTODY`, which are refused. |
| Authenticated reads | **Not started** | **All `GET` routes are public**, including `GET /api/receipts` (latest 100 receipts across all holders), `GET /api/passports/:id/export`, `GET /api/passports?cohort=all` and `GET /api/audit`. Anyone with the server URL can read every holder's transaction history. See KI-5. |
| Least privilege / roles | **Not started** | Every API key can do everything: issue passports, create receipts, revoke, rotate. There are no scopes or roles and no per-merchant keys. |
| Separation of duties | **Not started** | One API key can issue a passport *and* spend on it. PRODUCTION.md names this ("no single engineer can issue a passport for themselves and spend"). Nothing enforces it yet. |
| Key revocation for API keys | **In progress** | Remove the key from `API_KEYS` and restart. This works, but there is no key inventory, no expiry and no per-key audit trail. |
| Periodic access reviews | **Not started** | No process, no evidence. |
| Production infrastructure access (who can SSH / read the volume / set secrets on Render or Fly) | **Not started** | Not documented or controlled in this repo. A person with platform access can read the SQLite file directly. |

## 2. Key custody (CC6.1, C1)

| Control | Status | What exists / what's missing |
|---|---|---|
| Issuer key never in the DB, never returned by the API | **Done** | `EnvKeyStore` loads it from `ISSUER_KEY_PATH` / `ISSUER_PRIVATE_KEY`. The `KeyStore` interface has no way to read the private key (`src/keystore.js`). Tests: `test/keystore.test.js`. Re-checked by `npm run audit:data` and `test/compliance.test.js`. |
| Demo custody refused in production | **Done** | `DEMO_KEY_CUSTODY=1` (issuer key in SQLite) is refused when `NODE_ENV=production`. The server fails startup loudly with no silent fallback. |
| Issuer key rotation procedure | **Done (drill)** / **In progress (schedule)** | `npm run rotate:issuer-key` generates a new key (0600, refuses to overwrite), re-signs, confirms that old lists still verify under the old pin, and emits a transition statement signed by the old key. Nothing runs it on a schedule and nothing records that it ran. |
| HSM / KMS for the issuer key | **Not started** | The `KeyStore` interface is the seam. No KMS/HSM backend exists. |
| Threshold signing (no single person can sign) | **In progress** | `src/threshold.js` provides a local 2-of-3 Shamir split (a stub: it reconstructs the key in memory to sign). FROST across separate machines is not built. |
| Holder private keys off the server | **Not started** | **Holder (passport) private keys are generated and stored server-side** in `passports.private_key` so the server can sign receipts. They are never returned by any API. That is enforced and tested, but they are in the DB. See KI-1. |
| Retired holder keys time-bounded | **Not started** | After `POST /api/passports/:id/rotate`, the retired public key still verifies *any* signature, whatever its date. Rotation alone does not neutralise a stolen key: revoke it instead (see INCIDENT.md §5.2). |
| Private keys not committed to git | **Done** | `.gitignore` excludes `*.pem`, `*.key` and `keys/`, and the rotation drill writes outside the repo by default. Repo scans are not automated. |

## 3. Audit trail (CC7.2, CC4)

| Control | Status | What exists / what's missing |
|---|---|---|
| Every verification attempt recorded | **Done** | `verify_attempts`: passport id, receipt id, verdict, reason code, latency, region/instance, timestamp (`src/audit.js`). |
| Tamper-evident | **Done** | SHA-256 hash chain. Triggers refuse UPDATE/DELETE. `npm run verify:audit` replays the chain and detects edited, deleted, reordered and truncated entries. Tests: `test/audit-chain.test.js`. |
| Audit log holds no PII | **Done** | Columns are allowlisted and `reason` is a code, not free text. Identifiers are held to an id charset, and card numbers, emails and PEMs sent as `passport_id` / `receipt_id` are rejected *before* the append-only write (fixed in this step). Tests: `test/compliance.test.js`. |
| External anchoring of the chain head | **Not started** | A DB admin could rewrite the whole chain consistently. `--expect-head` catches that only if someone recorded the head elsewhere, and nothing does on a schedule. |
| Issuance / revocation / rotation events in the audit chain | **Not started** | Only *verify* attempts are chained. Passport issuance, revocation (which has its own sequenced `revocations` log), rotation, renewal and receipt creation are not in the tamper-evident log. Administrative actions have no "who did it" record at all, because API keys are not attributed. |
| Audit log retention policy | **Not started** | Kept indefinitely (append-only). See KI-6. |

## 4. Incident response (CC7.3–CC7.5)

| Control | Status | What exists / what's missing |
|---|---|---|
| Written incident runbook | **Done** | [`INCIDENT.md`](INCIDENT.md): severities, roles, first 30 minutes, key-compromise rotation, revocation, customer notification template, post-incident review. |
| On-call rotation and paging | **Not started** | No paging tool and no rotation. INCIDENT.md names the roles, not people. |
| Alerting on the SLO signals | **In progress** | `GET /api/metrics` (Prometheus text) and `npm run check:revocations` (exit 1 on lag) are the hooks. No metrics backend or burn-rate alert is wired up. |
| Incident drills | **In progress** | `npm run chaos` (kill -9, overload, corruption, revoke mid-transaction) and `npm run rotate:issuer-key` are rehearsals that run, but there is no tabletop exercise, schedule or record. |
| Post-incident reviews on file | **Not started** | A template exists (INCIDENT.md §8). No incidents have been reviewed. |
| Public incident / status page | **Not started** | |

## 5. Data retention & minimization (C1, P4–P5)

| Control | Status | What exists / what's missing |
|---|---|---|
| Written data-minimization policy | **Done** | [Section 8](#8-data-minimization) below. |
| Automated audit of stored + returned data | **Done** | `npm run audit:data` (`scripts/data-minimization-audit.js`): schema, content, API responses and ingest probes (see §8). It runs in `npm test` through `test/compliance.test.js`. |
| Card numbers / private keys / SSNs / IBANs rejected at ingest | **Done** | `400 sensitive_data_rejected` on every stored text field of passports and receipts, on idempotency keys, and on verify identifiers (`src/pii.js`, `src/validate.js`). |
| Short-lived operational data expires | **Done** | Idempotency keys: 24h TTL, purged on use (`src/idempotency.js`). Rate-limit buckets are pruned after an hour or two windows. |
| Retention schedule for passports, receipts, audit log | **Not started** | Kept indefinitely. See KI-6. |
| Deletion / data-subject requests | **Not started** | No endpoint or procedure. The append-only audit log and signed receipts that embed the holder's display name make erasure a design question. See KI-6. |
| Backups and tested restore | **Not started** | A single SQLite file on a platform volume (`fly.toml` `[[mounts]]`). No backups are configured in the repo and no restore has been tested. PRODUCTION.md targets RPO minutes / RTO < 1h. |
| Encryption at rest | **Not started** (unverified) | The SQLite file is not encrypted by the application. Whether the hosting platform encrypts the volume has not been verified or documented. |
| Encryption in transit | **In progress** | `fly.toml` sets `force_https = true`, and Render terminates TLS. Webhook callbacks allow plain `http` (documented as "production partners should use https") and are not enforced. |

## 6. Change management & operations (CC8, CC7.1)

| Control | Status | What exists / what's missing |
|---|---|---|
| Automated tests on every push / PR | **Done** | `.github/workflows/ci.yml` runs `npm ci && npm test` (unit, API, chaos, compliance). |
| Peer review / branch protection | **Not started** | Not configured in the repo. Commits land on `main` directly. |
| Startup safety checks | **Done** | Production refuses demo signing and demo key custody, and an unreadable issuer key fails startup (`src/runtime.js`, `src/keystore.js`). |
| Dependency hygiene | **In progress** | One runtime dependency (`express`) and a lockfile. No automated vulnerability scanning. |
| Penetration testing | **Not started** | No pen test has been performed. |
| Vulnerability disclosure policy | **Not started** | |

## 7. Availability (A1) and vendor risk (CC9)

| Control | Status | What exists / what's missing |
|---|---|---|
| Written SLOs | **Done** | [`SLOS.md`](SLOS.md). |
| Readiness / liveness probes | **Done** | `/api/ready` gates traffic in `fly.toml` and `render.yaml`. |
| Load shedding | **Done** | `MAX_CONCURRENT_VERIFY` → `503 load_shedding`. |
| Multi-region / failover | **In progress** | The app is stateless across instances (PRODUCTION.md step 5), but storage is one SQLite file. There is no replication. |
| Capacity test at 10x peak | **Not started** | |
| Vendor inventory (hosting, CI) and their reports | **Not started** | Render, Fly.io and GitHub Actions are used. Their SOC reports have not been collected or reviewed. |
| Risk assessment | **Not started** | PRODUCTION.md's failure-mode table is a start, not a risk register. |

---

## 8. Data minimization

### Policy

We store **public keys, identifiers, mandates, verdicts, and the signed receipts the product exists to issue**.

We do **not** store card numbers, CVV or expiry, billing or shipping addresses, email addresses or phone numbers, full legal names beyond the passport holder's display name, government IDs, bank account numbers, client IP addresses, or shopping carts and browsing history.

Seeded data follows this. Anchor descriptions say *how* someone was verified ("bank confirmed the card once, number never stored"), never the identifier itself.

### The audit — `npm run audit:data`

`scripts/data-minimization-audit.js` performs four checks:

1. **Schema.** Every column of every table must be classified in `COLUMN_POLICY` (identifier, holder_name, public_key, crypto, transaction, verdict, secret, …).
   - An *unclassified* column fails, so a schema change forces a data-minimization decision before it ships.
   - A column *named* like PII (`*address*`, `email`, `card_number`, `first_name`, `ip`, …) fails.
   - Classified columns that hold data we'd rather not hold are reported as known issues (below) on every run, not hidden.
2. **Content.** Every stored string is scanned (`src/pii.js`).
   - **Fail:** card numbers (Luhn-checked), PEM private keys outside the two known-issue columns, US SSNs, IBANs (mod-97-checked).
   - **Review:** emails, international phone numbers, street addresses.
   - **Audit log:** allowlisted columns only, reason codes not free text, no holder names.
3. **API responses.** About 70 responses: every GET route, every passport and its export bundle, and the POST responses for issue, receipt, verify, rotate, renew and revoke, plus the webhook payload. Each is checked for PEMs, for the *exact* private keys in the DB, for card numbers and other PII, for PII-named JSON fields, and for the caller's API key echoed back.
4. **Ingest probes.** Well-known public *test* card numbers, a throwaway PEM and an email are sent in stored fields. Each must be rejected with 400 and must not appear in the DB, the audit log or the rate-limit table.

The default mode is self-contained: temp DB, ephemeral issuer key, in-process server, demo and Alpha cohorts seeded. `--db <file>` audits an existing DB read-only (checks 1 and 2). `--url <base>` audits a running server's GETs read-only (check 3). `--strict` makes review findings fail too. Findings never contain the matched value, only its type and a masked hint. Exit codes: 0 pass, 1 findings, 2 usage error.

### Findings fixed in this step

The first run of the audit surfaced real issues. All are fixed and tested:

| Finding | Fix |
|---|---|
| `POST /api/verify` wrote any caller-supplied `passport_id` (a card number, an email, a name) into the **append-only** audit log, where it could never be deleted. | Verify ids must match `^[A-Za-z0-9][A-Za-z0-9._:-]{0,99}$` and contain no card number. Otherwise `400`, before the audit write. |
| The per-passport rate limiter runs *before* validation and persisted the raw `passport_id` as a `rate_limits.bucket`, so a card number became a stored row. | The limiter skips ids that validation would reject (`isSafeIdentifier`), and the validator then returns 400. |
| Card numbers (and PEMs, SSNs, IBANs) in receipt `instruction` / `merchant` / `booking_ref`, in passport text fields, or used as an `Idempotency-Key` were stored as given. | `400 sensitive_data_rejected` with `field` and `type`. The value is never echoed. |

### Known issues

The audit reports these on every run. They are deliberate trade-offs or open work, not oversights.

- **KI-1: holder private keys on the server.** `passports.private_key` holds each passport's Ed25519 private key, because the server signs receipts on the holder's behalf (demo custody). No API returns it: `test/security.test.js` and `test/compliance.test.js` check every route, and the audit matches the exact stored keys against every response. Anyone with the DB file can still sign as any holder. *Fix:* holder-side signing (device or secure enclave), so the server stores public keys only. This needs a client and is PRODUCTION.md step 3's open item.
- **KI-2: demo issuer custody.** With `DEMO_KEY_CUSTODY=1`, `issuer_key.private_key` holds the issuer key in SQLite. Refused in production; the self-contained audit uses production-shaped custody, so this table does not exist there.
- **KI-3: receipts are a purchase history.** `receipts` stores merchant, amount, free-text `instruction`, `booking_ref`, and the signed `payload` (which embeds the holder's display name). Per passport, that is a shopping history. It is the product (AP2-style signed receipts, export bundles, server-side verify), but it is more than "verdicts". *Options:* the holder keeps receipts and the server stores only `hash` + `signature` + verdict; or a retention window (KI-6).
- **KI-4: free text can carry PII the detectors miss.** `holder`, `anchor_detail`, `instruction`, `merchant` and `mandate_detail` are free text. Only card numbers, private keys, SSNs and IBANs are hard-rejected. Emails, phones and addresses are flagged by the audit for review but accepted at ingest, because heuristics on free text produce false positives and anchor descriptions may legitimately mention a contact method. `holder` is meant to be a display name, but nothing stops someone entering a full legal name.
- **KI-5: unauthenticated reads.** All GET routes are public (see §1). This is the largest confidentiality gap: KI-3's purchase history is readable by anyone who knows the URL. *Fix:* require an API key on reads, scoped to the passport or merchant, and keep only `/api/health`, `/api/ready`, `/api/revocations` and public-key lookups public.
- **KI-6: no retention or erasure.** Passports, receipts and the audit log are kept forever. The audit log is append-only by design, but it holds only pseudonymous passport ids, so the person-to-id link lives in `passports.holder`. Erasure would mean breaking that link without breaking the hash chain, and signed receipt payloads embed the holder's display name, so they cannot be edited without invalidating signatures. This needs a written design (for example per-holder encryption keys that can be destroyed, i.e. crypto-shredding) before any real personal data is onboarded.
- **KI-7: operational logs.** Auth failures log the client IP and path. Webhook failures log the callback URL. Logs go to stdout, and retention is whatever the hosting platform does, which has not been reviewed. IP addresses are personal data under GDPR.

## Evidence index (for an auditor, later)

| Evidence | Where |
|---|---|
| Test suite (incl. compliance, security, chaos) | `npm test`; CI: `.github/workflows/ci.yml` |
| Data-minimization report | `npm run audit:data -- --json` |
| Audit-chain integrity | `npm run verify:audit` (`--expect-head id:hash` against a recorded head) |
| Issuer key rotation drill | `npm run rotate:issuer-key -- --out <path> --save-lists <dir> --json` |
| Revocation propagation | `npm run check:revocations -- --json` |
| Multi-instance consistency | `npm run check:multi-instance` |
| Chaos / failure handling | `npm run chaos` |
| SLOs and metrics | `docs/SLOS.md`, `GET /api/metrics` |

None of these outputs are retained anywhere yet. Keeping them, dated, per run, is itself a Type II prerequisite (**Not started**).

# Incident runbook

Written Dec 8, 2026 (PRODUCTION.md step 7). The plan is written *before* the incident, so it is followed during one, not invented. Related: [`COMPLIANCE.md`](COMPLIANCE.md), [`SLOS.md`](SLOS.md), [`PRODUCTION.md`](PRODUCTION.md) ("Failure modes, decided in advance").

> **Status:** this is a procedure, not an operating on-call program. No paging tool, no on-call rotation and no status page exist yet. Roles below are filled by whoever is available, and today that may be one person holding every role. Replace each `[set up: …]` placeholder when the tool exists. Do not pretend it exists.

## 1. Severity levels

| Sev | Definition (this system) | Examples | Response |
|---|---|---|---|
| **SEV1** | Wrong answers, or key material exposed. Trust in signatures is broken. | Issuer private key exposed or suspected; a forged receipt verified (false `VERIFIED`); audit chain fails `verify:audit`; DB file copied by an unauthorised party; any private key or card number returned by the API | Page immediately, any hour. All hands. Customer notification is likely (§7). |
| **SEV2** | Verification unavailable or degraded beyond SLO, *or* a single holder/API key compromised | `/api/ready` 503 across instances; verify error+shed rate burning the 99.99% budget fast; revocation lag > 15 s and growing; one passport's private key or one API key leaked | Page in hours; respond within 15 min. |
| **SEV3** | Degraded, with a workaround | One instance unready; p99 > 250 ms; webhook deliveries failing; rotation drill failing in CI | Next business day. |
| **SEV4** | No customer impact | A data-minimization `review` finding; flaky test; doc gap | Ticket. |

**If unsure, pick the higher severity.** Downgrading later is cheap; upgrading late is not. Any doubt about *correctness* (could we have said `VERIFIED` when we shouldn't have?) is SEV1 until ruled out.

## 2. Who is paged

| Role | Responsibility | Who |
|---|---|---|
| **Incident Commander (IC)** | Owns the incident. Decides severity, assigns roles, decides when it's over. Does not debug. | Primary on-call `[set up: on-call rotation]` |
| **Ops lead** | Hands on keyboard: diagnosis, mitigation, rotation, revocation. | Secondary on-call `[set up: on-call rotation]` |
| **Comms lead** | Status updates, customer and partner notifications (§7), keeps the timeline. | `[set up: named owner]` |
| **Key custodian(s)** | Required for issuer key rotation. With threshold signing, two of the three share holders. | `[set up: named share holders — see src/threshold.js]` |

Paging channel: `[set up: paging tool]`. Until it exists, use phone, then the incident chat channel `[set up: channel]`.
Escalation: if there's no ack in 10 min (SEV1) or 30 min (SEV2), page the next person on the list.

## 3. First 30 minutes

**0–5 min: declare.**
- [ ] Declare the incident with a severity and name the IC, even if both are you.
- [ ] Open a timeline doc and write every action with a UTC timestamp from here on.
- [ ] **Do not** delete data, restart everything, or "clean up". Evidence first.

**5–15 min: assess. Facts, not theories.**

```bash
BASE=https://<your-host>          # production base URL
curl -s $BASE/api/ready  | jq .    # per-check: db, issuer keystore signs, revocation list builds
curl -s $BASE/api/health | jq '{region, instance_id, key_custody, auth_enabled, demo_signing}'
curl -s $BASE/api/metrics | grep -E 'verify_requests_total|error_rate|shed_total|revocation_lag'
npm run check:revocations -- --url $BASE --json     # lag + signature of the served list
npm run verify:audit -- --url $BASE --json          # replay the audit hash chain
```

- [ ] Record the **audit chain head** (`curl -s $BASE/api/audit?limit=1 | jq .chain`) somewhere outside the system: the incident doc, or a message to a second person. Later, `--expect-head <id>:<hash>` proves history after this point wasn't rewritten.
- [ ] Note `key_custody.public_key_fingerprint` from `/api/health`. It identifies which issuer key is live.
- [ ] Preserve evidence: copy the DB file (`data/unforkable.db` plus `-wal`/`-shm`) and the logs for the window to restricted storage. **These contain holder private keys (KI-1) and receipt history (KI-3). Treat the copy as secret.**

**15–30 min: contain.**
- [ ] Choose a containment from §4–§6 and say it in the channel *before* doing it.
- [ ] Fail closed if correctness is in doubt. A `503` or a `FAILED` is safe; a false `VERIFIED` is not. Merchants verifying offline keep working (PRODUCTION.md: verification must not depend on us).
- [ ] SEV1/SEV2: Comms posts the first internal update with what we know, what we're doing and the next update time (≤ 30 min).
- [ ] Decide whether customers or partners must be told now (§7). Personal-data breach? Start the clock (§7.1).

## 4. Common containments

| Situation | Action |
|---|---|
| Overload | Load shedding already caps verify (`MAX_CONCURRENT_VERIFY`); scale instances; lower `RATE_LIMIT_MAX` / `PER_PASSPORT_RATE_LIMIT_MAX` and restart. |
| One bad actor | Per-passport limit isolates a passport. For an API key, remove it from `API_KEYS` and restart (§5.3). |
| DB unavailable | `/api/ready` → 503 takes instances out of rotation. Verifiers fall back to offline verification with the cached signed revocation list (`src/verify-sdk.js` freshness policy: high-value re-checks, low-value proceeds with a warning). |
| Audit chain broken | SEV1. Don't "repair" it: the break is the evidence. Note the first failing id and error from `verify:audit`; compare with the last witnessed head; treat the DB as possibly tampered with (§5.4). |

## 5. Key compromise

### 5.1 Issuer key (signs the revocation list) — SEV1

Whoever holds the issuer key can sign a revocation list that **omits** revoked passports. To verifiers pinned to that key, a revoked passport looks valid.

1. **Generate the new key** outside the repo, using the same procedure as the drill:
   ```bash
   npm run rotate:issuer-key -- --out /secure/path/issuer-$(date -u +%Y%m%dT%H%M%SZ).pem \
     --save-lists /secure/path/rotation-evidence --json
   ```
   The drill confirms the new key loads through `EnvKeyStore`, re-signs the current revocation list, and that pins separate old from new. It writes the key 0600 and refuses to overwrite.
2. **Cut over:** put the new PEM in the platform secret store as `ISSUER_PRIVATE_KEY` (or set `ISSUER_KEY_PATH`), remove the old value, and restart every instance. Confirm that `/api/health` → `key_custody.public_key_fingerprint` shows the **new** fingerprint on every instance, and that `/api/ready` is 200.
3. **Re-pin verifiers out-of-band.** The drill emits a transition statement signed by the old key. **In a compromise, do not rely on it.** The attacker holds the old key and can sign a transition to *their* key. Send the new public key and its fingerprint to merchants and partners through an authenticated channel they already trust (signed email from a known address, partner portal, a call to a known contact), and ask them to update `issuerPublicKey` pinning (`createRevocationCache({ issuerPublicKey })`, `check:revocations --issuer-public-key`).
4. **Distrust lists signed by the old key after the compromise time.** Tell verifiers to fetch a fresh list signed by the new key before any high-value decision. Treat cached lists signed by the old key as stale, whatever their `issued_at`, because an attacker can backdate.
5. **Re-check revocations:** compare the new signed list's entries with the `revocations` table (`check:revocations --min-sequence <latest>`). Every revocation must be present.
6. **Destroy the old private key** everywhere (secret store versions, files, backups you control), and record where it was destroyed.
7. Holder keys and receipts are unaffected by an issuer-key compromise. Receipts are signed by holder keys, not the issuer key. Say so in the notification.

### 5.2 Holder (passport) private key — SEV2, or SEV1 if many

Holder keys live in `passports.private_key` (KI-1). One leaked key lets an attacker sign receipts as that holder. A copied DB file leaks **all** of them (SEV1).

- **Revoke; don't just rotate.** Rotation keeps the old public key in key history, and the old key *still verifies any signature, whatever its date* (COMPLIANCE.md §2). An attacker with the old key can still produce receipts that verify.
  ```bash
  curl -s -X POST $BASE/api/passports/<id>/revoke -H "X-API-Key: $KEY"   # → revocation_sequence
  ```
  Then issue the holder a new passport (`POST /api/passports`). Revocation is final; a revoked passport can't rotate or renew.
- **Confirm propagation:** `npm run check:revocations -- --url <each edge/origin> --min-sequence <revocation_sequence>`. Exit 0 means that copy knows about the revocation.
- **Review what was signed:** `GET /api/receipts?passport_id=<id>`. Receipts created after the suspected compromise time are suspect. Tell the affected merchants their receipt IDs (§7).
- **Whole DB copied:** revoke every active passport and re-issue. This is the case that makes holder-side keys (KI-1) the priority fix.

### 5.3 API key — SEV2

1. Find the key's fingerprint from the logs (`key_fp=`; we never log the key itself) or compute `sha256(key)[:12]`.
2. Remove it from `API_KEYS`, add the replacement, restart all instances, and send the new key to its owner over an authenticated channel.
3. Review what it could have done: POSTs are not attributed to keys (COMPLIANCE.md §3), so review **all** passports issued, receipts created, revocations and rotations in the window. Revoke any passport that should not exist.

### 5.4 DB file exposed or tampered with — SEV1

Do everything in §5.2 (all holder keys) and §5.1 (if demo issuer custody was on, which it must never be in production). Run `verify:audit --expect-head` against every head you have witnessed. Restore from a known-good copy only after preserving the tampered one. (Backups are not set up yet; see COMPLIANCE.md §5.)

## 6. Revocation (any reason)

```bash
curl -s -X POST $BASE/api/passports/<id>/revoke -H "X-API-Key: $KEY" | jq '{id, revoked_at, revocation_sequence}'
curl -s $BASE/api/revocations/status | jq                       # latest_sequence, propagation_lag_seconds, within_bound
npm run check:revocations -- --url $BASE --min-sequence <revocation_sequence>
```

- Revocation is sequenced and idempotent: revoking twice keeps the first `revoked_at` and sequence.
- Server-side, `POST /api/verify` and `POST /api/receipts` refuse a revoked passport at once.
- Offline verifiers learn about it when they refresh the signed list. Their freshness bound (15 min / $100 by default) decides what happens in between. Tell high-value merchants to refresh now.

## 7. Customer / partner notification

Notify when: any SEV1; any SEV2 involving a key or data; any personal-data exposure; or when a partner must *act* (re-pin, refresh lists, re-check receipts). Notify early with what is known, then update.

### 7.1 Personal data

If personal data may have been exposed (holder names, receipt history, IPs in logs; see COMPLIANCE.md §8), involve legal counsel immediately. Under GDPR, a notifiable personal-data breach must generally be reported to the supervisory authority within 72 hours of becoming aware of it, and affected individuals informed without undue delay when the risk is high. Counsel decides; the IC makes sure the clock is known.

### 7.2 Template

```
Subject: [Unforkable Self] Security incident — <short title> — action <required / not required>

What happened
On <date, time UTC> we <detected / were informed of> <one plain sentence: what, not why>.

What it affects
- <e.g. revocation lists signed between <t1> and <t2> UTC>
- <e.g. receipts for passports <ids>, created after <t> UTC>
- Not affected: <e.g. receipts signed by holder keys remain valid; no card data is stored by this service>

What we have done
- <e.g. rotated the issuer signing key at <t> UTC; new key fingerprint: <sha256>>
- <e.g. revoked passports <ids> (revocation sequence <n>)>

What you need to do
- <e.g. update your pinned issuer public key to the one attached (fingerprint <sha256>). Confirm the fingerprint with us by phone before trusting it.>
- <e.g. refresh the revocation list before any verification over $<n>>
- <e.g. re-check receipts <ids>; treat them as unverified>
<or: No action is required.>

What we don't know yet
<honest list, or "nothing outstanding">

Next update: <time UTC>, or sooner if anything changes.
Contact: <incident contact — set up>
```

Never put key material, API keys, or more personal data than the recipient already has in a notification.

## 8. Closing and post-incident review

**Close** when the IC confirms the impact has ended, containment is verified (fingerprints, `check:revocations`, `verify:audit`, `npm run audit:data` all clean), and the final customer update has been sent.

**Review** within 5 business days for SEV1/SEV2. It is blameless: we look for systems and process, not people.

```
# Post-incident review — <title> (<SEV>)
Date / duration (UTC):       Detected by:             IC:
Impact: who, what, how long; any false VERIFIED? (yes/no + evidence); error budget spent
Timeline: from the incident doc, UTC
Root cause(s) and contributing factors:
What went well:
What went badly / where we got lucky:
Was this runbook followed? Where was it wrong or missing? (fix it in the same PR)
Action items: owner, due date, ticket. Prevention, detection, response
Evidence retained: DB copy location, logs, chain heads, rotation-evidence dir
```

File it in `[set up: incident records location]` and link it from the timeline. Runbook gaps found during the incident are fixed in this file, so the next responder doesn't hit the same one.

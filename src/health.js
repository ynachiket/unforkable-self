'use strict';
// Liveness vs readiness (PRODUCTION.md step 5).
//
//   GET /api/health  liveness — the process is up and the event loop
//                    answers. Always 200 while the process runs; DB
//                    counts are included best-effort (null if the DB is
//                    down) so a DB outage never makes the orchestrator
//                    kill-and-restart a healthy process.
//   GET /api/ready   readiness — this instance can do its job. 200 only
//                    when every check passes, 503 otherwise, with a
//                    per-check breakdown. A load balancer / platform
//                    health check should route on this one.
//
// Readiness checks:
//   db               DB reachable: a real read against the schema.
//   keystore         issuer KeyStore loadable: public key available and a
//                    probe signature verifies against it.
//   revocation_list  revocation list signable: build the signed list
//                    from the DB and verify it offline — the end-to-end
//                    path an offline verifier depends on.
//
// Check failures report an error code and a short message, never key
// material (KeyStore errors are written to never echo key values).
const { buildRevocationList, verifyRevocationList } = require('./revocations');

function runCheck(fn) {
  const start = process.hrtime.bigint();
  try {
    const detail = fn() || {};
    return { ok: true, elapsed_ms: Number(process.hrtime.bigint() - start) / 1e6, ...detail };
  } catch (err) {
    return {
      ok: false,
      elapsed_ms: Number(process.hrtime.bigint() - start) / 1e6,
      error: (err && (err.code || err.name)) || 'error',
      detail: String((err && err.message) || err).slice(0, 200),
    };
  }
}

function checkDb(db) {
  return runCheck(() => {
    if (!db) throw Object.assign(new Error('no database handle'), { code: 'db_missing' });
    db.prepare('SELECT 1 AS ok').get();
    const passports = db.prepare('SELECT COUNT(*) AS n FROM passports').get().n;
    return { passports: Number(passports) };
  });
}

function checkKeyStore(keyStore, cryptoLib) {
  return runCheck(() => {
    if (!keyStore) throw Object.assign(new Error('no issuer keystore loaded'), { code: 'keystore_missing' });
    const pub = keyStore.publicKey();
    const probe = `readiness-probe|${Date.now()}`;
    const sig = keyStore.sign(probe);
    if (!cryptoLib.verifySignature(pub, probe, sig)) {
      throw Object.assign(new Error('probe signature does not verify against the issuer public key'), { code: 'keystore_sign_mismatch' });
    }
    return { kind: keyStore.kind, public_key_fingerprint: keyStore.fingerprint() };
  });
}

function checkRevocationList(db, cryptoLib, keyStore) {
  return runCheck(() => {
    if (!keyStore) throw Object.assign(new Error('no issuer keystore loaded'), { code: 'keystore_missing' });
    const list = buildRevocationList(db, cryptoLib, { keyStore });
    const v = verifyRevocationList(list, cryptoLib);
    if (!v.valid) throw Object.assign(new Error(v.detail || 'signed revocation list does not verify'), { code: v.reason });
    return { sequence: list.sequence, count: list.count };
  });
}

// Returns { ready, checks: { db, keystore, revocation_list } }.
function checkReadiness({ db, keyStore, cryptoLib }) {
  const checks = {
    db: checkDb(db),
    keystore: checkKeyStore(keyStore, cryptoLib),
    revocation_list: checkRevocationList(db, cryptoLib, keyStore),
  };
  return { ready: Object.values(checks).every((c) => c.ok), checks };
}

module.exports = { checkReadiness, checkDb, checkKeyStore, checkRevocationList };

'use strict';
// Issuer key rotation drill — `npm run rotate:issuer-key`
//
// PRODUCTION.md step 3: routine rotation drills, so a compromised issuer
// key is handled by a rehearsed procedure, not one invented mid-incident.
// The drill:
//
//   1. signs the current revocation list with the CURRENT issuer key
//      (whatever custody the env selects — ISSUER_KEY_PATH /
//      ISSUER_PRIVATE_KEY, or DEMO_KEY_CUSTODY=1 outside production);
//   2. generates a NEW Ed25519 issuer keypair and writes the private key to
//      --out (mode 0600, refuses to overwrite; never to the DB, never to
//      stdout);
//   3. loads it back through EnvKeyStore — the same path production uses;
//   4. re-signs the revocation list with the new key and verifies it with
//      the new key pinned;
//   5. checks old lists STILL verify with the OLD public key pinned (the
//      list signed in step 1, plus any --old-list files, e.g. SDK caches
//      or export bundles), and that pins really separate the keys (old
//      list rejected under the new pin, and vice versa);
//   6. emits a key-transition statement signed by the OLD key over the new
//      public key, so verifiers that pin the old key can move to the new
//      one on a signature, not on trust.
//
// Non-destructive: the DB is only read, and the server keeps signing with
// the old key until you point ISSUER_KEY_PATH at the new file and restart.
//
// Options:
//   --out <path>          where to write the new private key PEM
//                         (default: a fresh 0700 temp dir)
//   --db <path>           SQLite DB (default $DB_PATH or data/unforkable.db)
//   --old-list <file>     extra pre-rotation list to re-verify (a list, an
//                         SDK cache file { list }, or an export bundle);
//                         repeatable
//   --save-lists <dir>    write old-list.json, new-list.json, transition.json
//   --json                machine-readable report
//
// Exit: 0 drill passed, 1 any check failed, 2 usage / custody error.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const cryptoLib = require('../src/crypto');
const { openDb, DB_PATH } = require('../src/db');
const { buildRevocationList } = require('../src/revocations');
const { EnvKeyStore, createKeyStoreFromEnv } = require('../src/keystore');
const sdk = require('../src/verify-sdk');

const TRANSITION_FORMAT = 'unforkable-self-issuer-key-transition/1';

const USAGE = `Usage:
  node scripts/rotate-issuer-key.js [--out <path>] [--db <path>] [--old-list <file>]...
       [--save-lists <dir>] [--json]
Current key: ISSUER_KEY_PATH | ISSUER_PRIVATE_KEY | DEMO_KEY_CUSTODY=1 (not in production).
Exit: 0 drill passed, 1 a check failed, 2 usage / custody error.`;

function transitionPayload(t) {
  return `issuer-key-transition/1|${JSON.stringify([t.old_public_key_fingerprint, t.new_public_key, t.issued_at])}`;
}

function verifyTransition(t, oldPublicKeyPem) {
  return !!t && t.format === TRANSITION_FORMAT
    && cryptoLib.fingerprint(oldPublicKeyPem) === t.old_public_key_fingerprint
    && cryptoLib.verifySignature(oldPublicKeyPem, transitionPayload(t), t.signature);
}

function extractList(doc) {
  if (!doc || typeof doc !== 'object') return null;
  if (Array.isArray(doc.entries)) return doc;
  if (doc.list && Array.isArray(doc.list.entries)) return doc.list; // SDK cache file
  if (doc.revocations && Array.isArray(doc.revocations.entries)) return doc.revocations; // export bundle
  return null;
}

function writeNewPrivateKey(outPath) {
  const { privateKey } = crypto.generateKeyPairSync('ed25519');
  const pem = privateKey.export({ type: 'pkcs8', format: 'pem' });
  fs.mkdirSync(path.dirname(outPath), { recursive: true, mode: 0o700 });
  // 'wx': fail if the file exists — a drill must never clobber a live key.
  fs.writeFileSync(outPath, pem, { mode: 0o600, flag: 'wx' });
}

// The drill as a function, for tests. Returns a report; never throws for a
// failed check (it is recorded in report.steps), only for setup errors.
//   db, oldKeyStore  required
//   outPath          new private key path (must not exist)
//   oldLists         [{ label, list }] extra pre-rotation lists
//   now              ms, for deterministic runs
function runRotationDrill({ db, oldKeyStore, outPath, oldLists = [], now = Date.now() }) {
  const steps = [];
  const step = (name, ok, detail = '') => { steps.push({ name, ok: !!ok, detail }); return !!ok; };
  const oldPub = oldKeyStore.publicKey();
  const pinned = (list, pub) => sdk.checkRevocationList(list, { issuerPublicKey: pub, now: now + 1000 });

  // 1. Current list, signed by the current key.
  const oldList = buildRevocationList(db, cryptoLib, { keyStore: oldKeyStore, now: now - 1 });
  step('old key signs current list', pinned(oldList, oldPub).valid, `fingerprint ${oldKeyStore.fingerprint().slice(0, 16)}…`);

  // 2–3. New keypair, written 0600, loaded through the production path.
  writeNewPrivateKey(outPath);
  const newKeyStore = new EnvKeyStore({ keyPath: outPath });
  const newPub = newKeyStore.publicKey();
  step('new key generated and loads via EnvKeyStore', newKeyStore.fingerprint() !== oldKeyStore.fingerprint(),
    `fingerprint ${newKeyStore.fingerprint().slice(0, 16)}…`);
  if (process.platform !== 'win32') {
    const mode = fs.statSync(outPath).mode & 0o777;
    step('new key file is owner-only (0600)', mode === 0o600, mode.toString(8));
  }

  // 4. Re-sign with the new key.
  const newList = buildRevocationList(db, cryptoLib, { keyStore: newKeyStore, now });
  step('new key re-signs revocation list', pinned(newList, newPub).valid);
  step('re-signed list has the same entries and sequence',
    newList.sequence === oldList.sequence
      && JSON.stringify(newList.entries) === JSON.stringify(oldList.entries),
    `sequence ${newList.sequence}, ${newList.count} entries`);

  // 5. Old lists still verify with the old public key; pins separate keys.
  step('old list still verifies with old public key', pinned(oldList, oldPub).valid);
  for (const { label, list } of oldLists) {
    const r = pinned(list, oldPub);
    step(`old list ${label} still verifies with old public key`, r.valid, r.valid ? '' : r.detail);
  }
  step('old list rejected under new pin', !pinned(oldList, newPub).valid);
  step('new list rejected under old pin', !pinned(newList, oldPub).valid);

  // 6. Transition statement: old key vouches for the new key.
  const transition = {
    format: TRANSITION_FORMAT,
    old_public_key_fingerprint: oldKeyStore.fingerprint(),
    new_public_key: newPub,
    issued_at: new Date(now).toISOString(),
  };
  transition.signature = oldKeyStore.sign(transitionPayload(transition));
  step('transition statement verifies with old public key', verifyTransition(transition, oldPub));

  return {
    ok: steps.every((s) => s.ok),
    steps,
    old_public_key: oldPub,
    old_public_key_fingerprint: oldKeyStore.fingerprint(),
    old_custody: oldKeyStore.kind,
    new_public_key: newPub,
    new_public_key_fingerprint: newKeyStore.fingerprint(),
    new_key_path: outPath,
    old_list: oldList,
    new_list: newList,
    transition,
  };
}

function parseArgs(argv) {
  const opts = { oldLists: [], json: false };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    const next = () => {
      if (i + 1 >= argv.length) throw new Error(`${a} needs a value`);
      i += 1;
      return argv[i];
    };
    if (a === '--out') opts.out = next();
    else if (a === '--db') opts.db = next();
    else if (a === '--old-list') opts.oldLists.push(next());
    else if (a === '--save-lists') opts.saveLists = next();
    else if (a === '--json') opts.json = true;
    else if (a === '-h' || a === '--help') opts.help = true;
    else throw new Error(`Unknown option ${a}`);
  }
  return opts;
}

function main(argv = process.argv.slice(2)) {
  let opts;
  try {
    opts = parseArgs(argv);
  } catch (err) {
    console.error(`${err.message}\n${USAGE}`);
    return 2;
  }
  if (opts.help) { console.log(USAGE); return 0; }

  let db, oldKeyStore, oldLists;
  const outPath = path.resolve(opts.out
    || path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'unforkable-issuer-')), 'issuer-key.pem'));
  try {
    if (fs.existsSync(outPath)) throw new Error(`Refusing to overwrite existing key file ${outPath}`);
    db = openDb(opts.db ? path.resolve(opts.db) : DB_PATH);
    oldKeyStore = createKeyStoreFromEnv({ db, cryptoLib, logger: { warn: (m) => console.error(m) } });
    oldLists = opts.oldLists.map((f) => {
      const list = extractList(JSON.parse(fs.readFileSync(f, 'utf8')));
      if (!list) throw new Error(`${f} does not contain a revocation list`);
      return { label: path.basename(f), list };
    });
  } catch (err) {
    console.error(`Rotation drill setup failed: ${err.message}`);
    return 2;
  }

  const report = runRotationDrill({ db, oldKeyStore, outPath, oldLists });
  if (opts.saveLists) {
    fs.mkdirSync(opts.saveLists, { recursive: true });
    fs.writeFileSync(path.join(opts.saveLists, 'old-list.json'), JSON.stringify(report.old_list, null, 2));
    fs.writeFileSync(path.join(opts.saveLists, 'new-list.json'), JSON.stringify(report.new_list, null, 2));
    fs.writeFileSync(path.join(opts.saveLists, 'transition.json'), JSON.stringify(report.transition, null, 2));
  }

  if (opts.json) {
    // Public material only — the report never contains a private key.
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(`Issuer key rotation drill — ${report.ok ? 'PASSED' : 'FAILED'}`);
    for (const s of report.steps) console.log(`${s.ok ? '✓' : '✗'} ${s.name}${s.detail ? ` — ${s.detail}` : ''}`);
    console.log(`\nOld key: ${report.old_public_key_fingerprint} (${report.old_custody} custody)`);
    console.log(`New key: ${report.new_public_key_fingerprint}`);
    console.log(`New private key written to ${outPath} (0600). Never commit it.`);
    if (report.ok) {
      console.log('\nTo cut over (after the drill, in a real rotation):');
      console.log(`  1. Move the key into your secret store; set ISSUER_KEY_PATH=${outPath} (or ISSUER_PRIVATE_KEY) and restart.`);
      console.log('  2. Publish the new public key + transition statement; verifiers update their pin.');
      console.log('  3. Keep the OLD public key in verifier trust for lists signed before the cutover.');
      console.log('  4. Destroy the old private key once the grace period ends; if compromised, destroy now.');
    }
  }
  return report.ok ? 0 : 1;
}

if (require.main === module) process.exitCode = main();

module.exports = { runRotationDrill, verifyTransition, transitionPayload, extractList, main, TRANSITION_FORMAT };

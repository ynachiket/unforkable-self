'use strict';
// Nuitée Alpha seed: `npm run alpha:seed`
// Creates the 10 fictional test travellers (cohort 'alpha') in the DB at
// DB_PATH (default data/unforkable.db) — the same DB the server uses.
// Idempotent: re-running it skips travellers that already exist and never
// duplicates them. Demo personas are untouched; the server seeds those
// on startup. Test data only — no real people, no real hotel, no real keys.
const cryptoLib = require('../src/crypto');
const { openDb } = require('../src/db');
const { ALPHA_COUNT, seedAlpha } = require('../src/alpha');

function main() {
  const db = openDb();
  const { created, skipped } = seedAlpha(db, cryptoLib);
  console.log(`Nuitée Alpha seed — ${ALPHA_COUNT} test travellers (cohort 'alpha')`);
  if (created.length) console.log(`  created: ${created.join(', ')}`);
  if (skipped.length) console.log(`  already present, skipped: ${skipped.join(', ')}`);
  const demo = db.prepare("SELECT COUNT(*) AS n FROM passports WHERE cohort = 'demo'").get().n;
  const alpha = db.prepare("SELECT COUNT(*) AS n FROM passports WHERE cohort = 'alpha'").get().n;
  console.log(`  passports now: ${demo} demo, ${alpha} alpha`);
  console.log('  demo personas untouched — start the server to see them at GET /api/passports,');
  console.log('  alpha travellers at GET /api/passports?cohort=alpha');
  db.close();
}

main();

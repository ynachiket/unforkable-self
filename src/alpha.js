'use strict';
// Nuitée Alpha sandbox travellers — 10 fictional test travellers, clearly
// labelled test/alpha. Not real people, no real credentials, no real hotel.
// They live in cohort 'alpha', separate from the four demo personas
// (cohort 'demo'), and are excluded from the default passport listing.
// Each traveller gets their own Ed25519 passport and a hotel-stay mandate.
const ALPHA_COUNT = 10;
const ALPHA_MERCHANT = 'Nuitée Sandbox — Test Hotel 01';
const ALPHA_BOOKING_REF = 'ALPHA-BKG-001';

// One test stay, four signed receipts, one booking_ref tying them together.
// Amounts are the amount each action concerns; all fit the $1,500 mandate.
// Cancel carries the modified booking amount ($319) — the amount being
// cancelled / refunded in full.
const ALPHA_CYCLE = [
  { action: 'book', amount: 289.00,
    instruction: 'Book 2 nights, 1 room, Test Hotel 01 — check-in 2027-01-12, check-out 2027-01-14' },
  { action: 'pay', amount: 289.00,
    instruction: 'Pay in full for booking ALPHA-BKG-001 — 2 nights, 1 room' },
  { action: 'modify', amount: 319.00,
    instruction: 'Modify booking ALPHA-BKG-001 — upgrade to a larger room, new total $319.00' },
  { action: 'cancel', amount: 319.00,
    instruction: 'Cancel booking ALPHA-BKG-001 — full refund of $319.00' },
];

const ALPHA_TRAVELLERS = Array.from({ length: ALPHA_COUNT }, (_, i) => {
  const n = String(i + 1).padStart(2, '0');
  return {
    id: `alpha-${n}`,
    passport_no: `A${n}`,
    holder: `Alpha Traveller ${n} (test)`,
    role: 'Nuitée Alpha test traveller',
    attestor: `Alpha Traveller ${n}'s test agent`,
    anchor_type: 'sandbox_test_account',
    anchor_detail: 'Sandbox test account — fictional test traveller for the Nuitée Alpha; no real person, no real credentials',
    mandate_max_amount: 1500,
    mandate_scope: 'hotel-stay<=1500-nuitee-sandbox',
    mandate_detail: '$1,500 max · Nuitée sandbox hotel stays only · Test data',
    key_location: 'Sandbox test vault',
  };
});

// Idempotent: travellers that already exist (by id) are skipped, never
// duplicated. Returns { created: [ids], skipped: [ids] }. Safe to re-run.
function seedAlpha(db, cryptoLib) {
  const now = new Date().toISOString();
  const expires = new Date(Date.now() + 365 * 24 * 3600 * 1000).toISOString();
  const exists = db.prepare('SELECT 1 FROM passports WHERE id = ?');
  const insert = db.prepare(`INSERT INTO passports
    (id, passport_no, holder, role, attestor, anchor_type, anchor_detail,
     mandate_max_amount, mandate_scope, mandate_detail, cohort,
     public_key, private_key, fingerprint, expires_at, created_at)
    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`);
  const created = [];
  const skipped = [];
  for (const p of ALPHA_TRAVELLERS) {
    if (exists.get(p.id)) { skipped.push(p.id); continue; }
    const { publicKeyPem, privateKeyPem } = cryptoLib.generateKeypair();
    insert.run(
      p.id, p.passport_no, p.holder, p.role, p.attestor,
      p.anchor_type, p.anchor_detail,
      p.mandate_max_amount, p.mandate_scope, p.mandate_detail, 'alpha',
      publicKeyPem, privateKeyPem, cryptoLib.fingerprint(publicKeyPem),
      expires, now,
    );
    created.push(p.id);
  }
  return { created, skipped };
}

module.exports = { ALPHA_COUNT, ALPHA_MERCHANT, ALPHA_BOOKING_REF, ALPHA_CYCLE, ALPHA_TRAVELLERS, seedAlpha };

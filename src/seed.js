'use strict';
// The four illustrative personas from the website.
// Fictional — not real people. No real person's passport is seeded here.
const PERSONAS = [
  {
    id: 'maya-002', passport_no: '002', holder: 'Maya', role: 'The drop hunter',
    attestor: "Maya's personal agent",
    anchor_type: 'work_email_bank_card',
    anchor_detail: 'Work email + bank card — bank confirmed the card once, number never stored',
    mandate_max_amount: 220, mandate_scope: 'trainers-only<=220-1pair',
    mandate_detail: '$220 · 1 pair per drop · Drops only',
    key_location: 'Her phone',
  },
  {
    id: 'jay-003', passport_no: '003', holder: 'Jay', role: 'Pays for the group',
    attestor: "Jay's personal agent",
    anchor_type: 'bank_friends_vouch',
    anchor_detail: 'Bank account + 3 friends vouch — bank verified once, friends confirmed in-app',
    mandate_max_amount: 600, mandate_scope: 'group4<=600-150each',
    mandate_detail: '$600 total · $150 per person · Group of 4 only',
    key_location: 'His laptop',
  },
  {
    id: 'priya-004', passport_no: '004', holder: 'Priya', role: 'Guards her ID',
    attestor: "Priya's home agent",
    anchor_type: 'university_id_checked_once',
    anchor_detail: 'University email + ID checked once by a trusted checker, then discarded — only the proof is kept',
    mandate_max_amount: 300, mandate_scope: 'student<=300-id-never-shared',
    mandate_detail: '$300 max · write-only ID · Stores see “verified student”, never her real ID',
    key_location: 'Her home agent',
  },
  {
    id: 'dario-005', passport_no: '005', holder: 'Dario', role: 'The indie seller',
    attestor: "Dario's shop agent",
    anchor_type: 'business_sales_history',
    anchor_detail: 'Business email + bank + sales history — bank and marketplace history verified, credit is portable',
    mandate_max_amount: null, mandate_scope: 'verified-buyers-only-credit-portable',
    mandate_detail: 'Verified buyers only · Both sides hold passports · Seller credit travels with him',
    key_location: 'His shop computer',
  },
];

function seed(db, cryptoLib) {
  // Count demo-cohort passports only: alpha travellers (cohort 'alpha')
  // must never block the demo seed, and the demo seed must never touch them.
  // Check-then-insert under one write lock: two instances starting on
  // the same fresh DB file must not both seed (PRODUCTION.md step 5).
  db.exec('BEGIN IMMEDIATE');
  try {
    const created = seedLocked(db, cryptoLib);
    db.exec('COMMIT');
    return created;
  } catch (err) {
    try { db.exec('ROLLBACK'); } catch { /* already rolled back */ }
    throw err;
  }
}

function seedLocked(db, cryptoLib) {
  const count = db.prepare("SELECT COUNT(*) AS n FROM passports WHERE cohort = 'demo'").get().n;
  if (count > 0) return [];
  const now = new Date().toISOString();
  const expires = new Date(Date.now() + 365 * 24 * 3600 * 1000).toISOString();
  const insert = db.prepare(`INSERT INTO passports
    (id, passport_no, holder, role, attestor, anchor_type, anchor_detail,
     mandate_max_amount, mandate_scope, mandate_detail, cohort,
     public_key, private_key, fingerprint, expires_at, created_at)
    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`);
  const created = [];
  for (const p of PERSONAS) {
    const { publicKeyPem, privateKeyPem } = cryptoLib.generateKeypair();
    insert.run(
      p.id, p.passport_no, p.holder, p.role, p.attestor,
      p.anchor_type, p.anchor_detail,
      p.mandate_max_amount, p.mandate_scope, p.mandate_detail, 'demo',
      publicKeyPem, privateKeyPem, cryptoLib.fingerprint(publicKeyPem),
      expires, now,
    );
    created.push(p.id);
  }
  return created;
}

module.exports = { PERSONAS, seed };

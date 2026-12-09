'use strict';
// Data-minimization audit — `npm run audit:data` (PRODUCTION.md step 7).
//
// Policy (docs/COMPLIANCE.md): we store public keys, identifiers,
// mandates and verdicts. We do NOT store card numbers, addresses, full
// names beyond the passport holder's display name, contact details,
// government IDs, bank accounts, or shopping history beyond the signed
// receipts the product exists to issue.
//
// What it checks:
//   1. Schema — every column of every table must be classified in
//      COLUMN_POLICY below. An unclassified column fails (a schema change
//      forces a data-minimization decision); a column whose name looks
//      like PII (address, email, card_number, first_name, …) and isn't
//      classified fails. Classified columns that hold data we'd rather
//      not hold are reported as KNOWN ISSUES (KI-n, documented in
//      docs/COMPLIANCE.md) — reported every run, not hidden.
//   2. Content — every stored string is scanned (src/pii.js): card
//      numbers (Luhn), private keys, SSNs, IBANs (mod-97) fail; emails,
//      phone numbers and street addresses are flagged for review. The
//      audit log is checked further: only allowlisted columns, reason is
//      a code not free text, no holder names.
//   3. API responses — GET endpoints (and, in self-contained mode, the
//      POST responses too) are scanned for private keys (any PEM, and
//      the exact private keys in the DB), card numbers and other PII,
//      forbidden JSON keys, and the caller's API key echoed back.
//   4. Ingest probes (self-contained mode only) — card numbers / private
//      keys / emails sent in stored fields must be rejected with 400 and
//      leave no trace in the DB or the audit log.
//
// Modes:
//   (default)       self-contained: temp DB, ephemeral in-memory issuer
//                   key, in-process server; seeds the demo personas + the
//                   Alpha cohort, exercises the API, runs 1–4. Touches
//                   nothing outside a temp dir.
//   --db <path>     audit an existing DB file (read-only): 1 + 2.
//   --url <base>    audit a running server's GET responses (read-only): 3.
//                   --api-key <k> is only used to check it's never echoed.
//   --json          machine-readable report.
//   --strict        review-level findings (emails, phones, addresses)
//                   fail too. Known issues never fail: they are tracked
//                   in COMPLIANCE.md and reported on every run.
//
// Findings never include the matched value — only its type, a masked
// hint and where it was found — so the report is not itself a PII leak.
//
// Exit: 0 pass, 1 findings, 2 usage / runtime error.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');
const { scanValue, detectPii, classifyName } = require('../src/pii');

// Known issues: real data-minimization gaps we have chosen to carry for
// now. Each one is written up in docs/COMPLIANCE.md ("Known issues").
const KNOWN_ISSUES = {
  'KI-1': 'Holder (passport) private keys are stored server-side in passports.private_key (demo custody). Never returned by any API; production target is keys on the holder device.',
  'KI-2': 'With DEMO_KEY_CUSTODY=1 the issuer private key is stored in issuer_key.private_key. Refused when NODE_ENV=production.',
  'KI-3': 'Receipts store transaction detail (merchant, amount, free-text instruction, booking_ref, signed payload incl. holder) — a per-passport purchase history.',
  'KI-4': 'Free-text fields (holder, anchor_detail, instruction, …) can carry PII the detectors miss; only card numbers / private keys / SSNs / IBANs are hard-rejected.',
};

// class: identifier | holder_name | descriptive | free_text | mandate |
//        public_key | crypto | timestamp | verdict | operational |
//        transaction | secret
// ki: known-issue id. secret: column is EXPECTED to hold a private key
//     (the private-key detector is not a finding there; the KI is).
const COLUMN_POLICY = {
  passports: {
    id: { class: 'identifier' },
    passport_no: { class: 'identifier' },
    holder: { class: 'holder_name', note: 'display name; the one name field kept, by design', ki: 'KI-4' },
    role: { class: 'descriptive' },
    attestor: { class: 'descriptive' },
    anchor_type: { class: 'descriptive' },
    anchor_detail: { class: 'free_text', note: 'describes the anchor method, never the anchor value', ki: 'KI-4' },
    mandate_max_amount: { class: 'mandate' },
    mandate_scope: { class: 'mandate' },
    mandate_detail: { class: 'mandate' },
    cohort: { class: 'operational' },
    public_key: { class: 'public_key' },
    private_key: { class: 'secret', secret: true, ki: 'KI-1' },
    fingerprint: { class: 'crypto' },
    expires_at: { class: 'timestamp' },
    revoked_at: { class: 'timestamp' },
    created_at: { class: 'timestamp' },
    key_rotated_at: { class: 'timestamp' },
  },
  receipts: {
    id: { class: 'identifier' },
    passport_id: { class: 'identifier' },
    action: { class: 'descriptive' },
    booking_ref: { class: 'transaction', ki: 'KI-3' },
    instruction: { class: 'transaction', ki: 'KI-3' },
    merchant: { class: 'transaction', ki: 'KI-3' },
    amount: { class: 'transaction', ki: 'KI-3' },
    currency: { class: 'transaction' },
    scope: { class: 'mandate' },
    payload: { class: 'transaction', note: 'canonical signed payload; contains holder + the fields above', ki: 'KI-3' },
    hash: { class: 'crypto' },
    signature: { class: 'crypto' },
    verified_count: { class: 'operational' },
    created_at: { class: 'timestamp' },
  },
  // The audit log: passport id, receipt id, verdict — and nothing that
  // identifies a person beyond the (pseudonymous) passport id.
  verify_attempts: {
    id: { class: 'identifier' },
    passport_id: { class: 'identifier' },
    receipt_id: { class: 'identifier' },
    verdict: { class: 'verdict' },
    reason: { class: 'verdict' },
    elapsed_ms: { class: 'operational' },
    created_at: { class: 'timestamp' },
    prev_hash: { class: 'crypto' },
    entry_hash: { class: 'crypto' },
    region: { class: 'operational' },
    instance_id: { class: 'operational', note: 'hostname-pid of the server, not a client identifier' },
  },
  passport_keys: {
    id: { class: 'identifier' },
    passport_id: { class: 'identifier' },
    public_key: { class: 'public_key' },
    fingerprint: { class: 'crypto' },
    rotated_at: { class: 'timestamp' },
  },
  revocations: {
    sequence: { class: 'identifier' },
    passport_id: { class: 'identifier' },
    revoked_at: { class: 'timestamp' },
    issued_at: { class: 'timestamp' },
  },
  idempotency_keys: {
    scope: { class: 'crypto', note: 'SHA-256 fingerprint of the caller API key, never the key' },
    idem_key: { class: 'operational', note: 'client-chosen, 24h TTL; sensitive values rejected at ingest' },
    request_hash: { class: 'crypto' },
    receipt_id: { class: 'identifier' },
    created_at: { class: 'timestamp' },
    expires_at: { class: 'timestamp' },
  },
  rate_limits: {
    bucket: { class: 'operational', note: 'passport:<id> — per-IP counters are in memory, never in the DB' },
    window_start: { class: 'operational' },
    count: { class: 'operational' },
  },
  issuer_key: {
    id: { class: 'identifier' },
    public_key: { class: 'public_key' },
    private_key: { class: 'secret', secret: true, ki: 'KI-2' },
    created_at: { class: 'timestamp' },
  },
};

const AUDIT_TABLE = 'verify_attempts';
const AUDIT_REASON_RE = /^[a-z0-9_]{1,64}$/;

function finding(severity, area, check, where, detail, extra = {}) {
  return { severity, area, check, where, detail, ...extra };
}

function article(type) {
  return /^[aeiou]/.test(type) ? 'an' : 'a';
}

function quoteIdent(name) {
  return `"${String(name).replace(/"/g, '""')}"`;
}

function listTables(db) {
  return db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name").all().map((r) => r.name);
}

function listColumns(db, table) {
  return db.prepare(`PRAGMA table_info(${quoteIdent(table)})`).all().map((c) => c.name);
}

// 1. Schema: every column classified; PII-looking names never unclassified.
function auditSchema(db, policy = COLUMN_POLICY) {
  const findings = [];
  const knownIssues = new Map();
  const stored = [];
  for (const table of listTables(db)) {
    for (const column of listColumns(db, table)) {
      const where = `${table}.${column}`;
      const rule = policy[table] && policy[table][column];
      if (!rule) {
        const pii = classifyName(column);
        findings.push(pii
          ? finding('fail', 'schema', 'forbidden_pii_column', where, `column name looks like ${pii} data, which this service must not store`)
          : finding('fail', 'schema', 'unclassified_column', where, 'column is not classified in COLUMN_POLICY — decide whether it is allowed before shipping it'));
        continue;
      }
      stored.push({ where, class: rule.class, ki: rule.ki || null, note: rule.note || null });
      if (rule.ki) {
        if (!knownIssues.has(rule.ki)) knownIssues.set(rule.ki, { id: rule.ki, summary: KNOWN_ISSUES[rule.ki], columns: [] });
        knownIssues.get(rule.ki).columns.push(where);
      }
    }
  }
  return { findings, stored, knownIssues: [...knownIssues.values()].sort((a, b) => a.id.localeCompare(b.id, 'en', { numeric: true })) };
}

// 2. Content: scan every stored string value.
function auditContent(db, policy = COLUMN_POLICY) {
  const findings = [];
  const counts = {};
  for (const table of listTables(db)) {
    const cols = listColumns(db, table);
    const rows = db.prepare(`SELECT * FROM ${quoteIdent(table)}`).all();
    counts[table] = rows.length;
    for (const row of rows) {
      for (const col of cols) {
        const v = row[col];
        if (typeof v !== 'string') continue;
        const rule = policy[table] && policy[table][col];
        for (const hit of detectPii(v)) {
          if (hit.type === 'private_key' && rule && rule.secret) continue; // the KI covers it
          findings.push(finding(hit.severity === 'block' ? 'fail' : 'review', 'content', `stored_${hit.type}`,
            `${table}.${col}`, `stored value contains ${article(hit.type)} ${hit.type.replace(/_/g, ' ')} (${hit.hint})`, { row: rowRef(table, row) }));
        }
      }
    }
  }
  findings.push(...auditLogChecks(db));
  return { findings, counts };
}

function rowRef(table, row) {
  if (row.id != null) return `id=${row.id}`;
  if (row.sequence != null) return `sequence=${row.sequence}`;
  if (table === 'idempotency_keys') return `receipt_id=${row.receipt_id}`;
  if (table === 'rate_limits') return `bucket=${row.bucket}`;
  return null;
}

// The audit log may carry passport id, receipt id, verdict and reason
// code — nothing that identifies a person beyond the passport id.
function auditLogChecks(db) {
  const findings = [];
  if (!listTables(db).includes(AUDIT_TABLE)) return findings;
  const allowed = Object.keys(COLUMN_POLICY[AUDIT_TABLE]);
  for (const col of listColumns(db, AUDIT_TABLE)) {
    if (!allowed.includes(col)) findings.push(finding('fail', 'audit_log', 'audit_column_not_allowed', `${AUDIT_TABLE}.${col}`, 'audit log column outside the allowlist'));
  }
  const rows = db.prepare(`SELECT * FROM ${AUDIT_TABLE}`).all();
  const holders = listTables(db).includes('passports')
    ? db.prepare('SELECT DISTINCT holder FROM passports').all().map((r) => r.holder).filter((h) => typeof h === 'string' && h.length >= 3)
    : [];
  for (const r of rows) {
    if (r.reason != null && !AUDIT_REASON_RE.test(String(r.reason))) {
      findings.push(finding('fail', 'audit_log', 'audit_reason_free_text', `${AUDIT_TABLE}.reason`, 'reason must be a short code, not free text', { row: `id=${r.id}` }));
    }
    if (!['VERIFIED', 'FAILED'].includes(r.verdict)) {
      findings.push(finding('fail', 'audit_log', 'audit_verdict_unknown', `${AUDIT_TABLE}.verdict`, 'verdict must be VERIFIED or FAILED', { row: `id=${r.id}` }));
    }
    const text = JSON.stringify([r.passport_id, r.receipt_id, r.reason, r.region, r.instance_id]);
    if (holders.some((h) => text.includes(h))) {
      findings.push(finding('fail', 'audit_log', 'audit_contains_holder_name', AUDIT_TABLE, 'audit entry contains a passport holder name', { row: `id=${r.id}` }));
    }
  }
  return findings;
}

// 3. API responses.
// privateKeys: exact private-key PEMs from the DB — matched even if a
// response re-encoded them oddly enough to dodge the PEM header regex.
function scanApiResponse(label, body, { privateKeys = [], apiKey } = {}) {
  const findings = [];
  const text = typeof body === 'string' ? body : JSON.stringify(body);
  for (const hit of scanValue(body)) {
    findings.push(finding(hit.severity === 'block' ? 'fail' : 'review', 'api', `response_${hit.type}`, `${label} ${hit.path}`, `response contains ${article(hit.type)} ${hit.type.replace(/_/g, ' ')} (${hit.hint})`));
  }
  for (const pk of privateKeys) {
    const b64 = pk.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
    if (b64 && text.includes(b64)) findings.push(finding('fail', 'api', 'response_private_key_material', label, 'response contains a stored private key'));
  }
  if (apiKey && text.includes(apiKey)) findings.push(finding('fail', 'api', 'response_echoes_api_key', label, 'response contains the caller API key'));
  const walkKeys = (v, p) => {
    if (Array.isArray(v)) return v.forEach((x, i) => walkKeys(x, `${p}[${i}]`));
    if (!v || typeof v !== 'object') return;
    for (const [k, x] of Object.entries(v)) {
      const t = classifyName(k);
      if (t) findings.push(finding('fail', 'api', `response_field_${t}`, `${label} ${p}.${k}`, `response has a field named like ${t} data`));
      walkKeys(x, `${p}.${k}`);
    }
  };
  if (typeof body !== 'string') walkKeys(body, '$');
  return findings;
}

const GET_PATHS = (ids) => [
  '/api/health', '/api/ready', '/api/metrics', '/api/audit?limit=100', '/api/revocations', '/api/revocations/status',
  '/api/passports', '/api/passports?cohort=all', '/api/receipts',
  ...ids.passports.flatMap((id) => [`/api/passports/${encodeURIComponent(id)}`, `/api/passports/${encodeURIComponent(id)}/export`, `/api/receipts?passport_id=${encodeURIComponent(id)}`]),
  ...ids.receipts.map((id) => `/api/receipts/${encodeURIComponent(id)}`),
];

async function fetchBody(base, p, headers = {}) {
  const res = await fetch(base + p, { headers });
  const ct = res.headers.get('content-type') || '';
  const body = ct.includes('json') ? await res.json() : await res.text();
  return { status: res.status, body };
}

async function auditApi(base, { privateKeys = [], apiKey, extra = [] } = {}) {
  const findings = [];
  const scanned = [];
  const first = await fetchBody(base, '/api/passports?cohort=all');
  const passports = Array.isArray(first.body) ? first.body.map((p) => p.id) : [];
  const rec = await fetchBody(base, '/api/receipts');
  const receipts = Array.isArray(rec.body) ? rec.body.slice(0, 20).map((r) => r.id) : [];
  for (const p of GET_PATHS({ passports, receipts })) {
    const { status, body } = await fetchBody(base, p);
    scanned.push(`GET ${p} → ${status}`);
    findings.push(...scanApiResponse(`GET ${p}`, body, { privateKeys, apiKey }));
  }
  for (const { label, body } of extra) {
    scanned.push(label);
    findings.push(...scanApiResponse(label, body, { privateKeys, apiKey }));
  }
  return { findings, scanned };
}

// 4 + everything: self-contained run against a fresh seeded instance.
async function runSelfContained() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'unforkable-audit-data-'));
  const { privateKey } = crypto.generateKeyPairSync('ed25519');
  const apiKey = `audit-${crypto.randomBytes(16).toString('hex')}`;
  // Ephemeral issuer key in memory (production-shaped custody, no
  // issuer_key table), auth on, generous per-passport limit for the run.
  process.env.DB_PATH = path.join(dir, 'audit.db');
  process.env.ISSUER_PRIVATE_KEY = privateKey.export({ type: 'pkcs8', format: 'pem' });
  delete process.env.ISSUER_KEY_PATH;
  delete process.env.DEMO_KEY_CUSTODY;
  delete process.env.DEMO_SIGNING;
  process.env.API_KEYS = apiKey;
  process.env.PER_PASSPORT_RATE_LIMIT_MAX = process.env.PER_PASSPORT_RATE_LIMIT_MAX || '1000';
  process.env.RATE_LIMIT_MAX = process.env.RATE_LIMIT_MAX || '1000';
  // The server logs at startup ("Seeded personas: …"); keep stdout
  // clean for --json by routing that to stderr.
  const log = console.log;
  console.log = console.error;
  let app, db;
  try { ({ app, db } = require('../src/server')); } finally { console.log = log; }
  const cryptoLib = require('../src/crypto');
  const { seedAlpha } = require('../src/alpha');
  const { buildWebhookPayload } = require('../src/webhooks');
  seedAlpha(db, cryptoLib);
  const server = app.listen(0, '127.0.0.1');
  await new Promise((r) => server.on('listening', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  const post = async (p, body, headers = {}) => {
    const res = await fetch(base + p, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-API-Key': apiKey, ...headers }, body: JSON.stringify(body) });
    return { status: res.status, body: await res.json() };
  };
  const extra = [];
  const probes = [];
  try {
    // Exercise the write paths so every table has realistic rows.
    const issued = await post('/api/passports', {
      holder: 'Audit Holder', role: 'Audit', attestor: 'Audit agent', anchor_type: 'sandbox_test_account',
      anchor_detail: 'Sandbox test account', mandate_max_amount: 500, mandate_scope: 'audit<=500',
    });
    extra.push({ label: 'POST /api/passports', body: issued.body });
    const pid = issued.body.id;
    const mk = (passport_id, action, amount, more = {}) => post('/api/receipts', { passport_id, action, merchant: 'Nuitée Sandbox — Test Hotel 01', amount, instruction: `Audit ${action}`, booking_ref: 'AUDIT-BKG-001', ...more });
    const r1 = await mk(pid, 'book', 120, { idempotency_key: crypto.randomUUID() });
    const r2 = await mk('maya-002', 'pay', 99);
    const r3 = await mk('alpha-01', 'book', 289);
    for (const [i, r] of [r1, r2, r3].entries()) extra.push({ label: `POST /api/receipts #${i + 1}`, body: r.body });
    for (const [p, r] of [[pid, r1], ['maya-002', r2], ['alpha-01', r3]]) {
      extra.push({ label: `POST /api/verify ${r.body.id}`, body: (await post('/api/verify', { passport_id: p, receipt_id: r.body.id })).body });
    }
    extra.push({ label: 'POST /api/verify (tampered)', body: (await post('/api/verify', { passport_id: 'maya-002', receipt_id: r2.body.id, amount: 9999 })).body });
    extra.push({ label: 'POST /api/verify (unknown passport)', body: (await post('/api/verify', { passport_id: 'no-such-passport', receipt_id: 'RCP-000-X' })).body });
    extra.push({ label: 'POST /api/passports/:id/rotate', body: (await post(`/api/passports/${pid}/rotate`, {})).body });
    extra.push({ label: 'POST /api/passports/:id/renew', body: (await post(`/api/passports/${pid}/renew`, { expires_days: 30 })).body });
    extra.push({ label: 'POST /api/passports/:id/revoke', body: (await post(`/api/passports/${pid}/revoke`, {})).body });
    const passportRow = db.prepare("SELECT * FROM passports WHERE id = 'maya-002'").get();
    const receiptRow = db.prepare('SELECT * FROM receipts WHERE id = ?').get(r2.body.id);
    extra.push({ label: 'webhook payload (receipt.created)', body: buildWebhookPayload({ receipt: receiptRow, passport: passportRow, verification: null }) });

    // 4. Ingest probes: well-known public TEST card numbers, a throwaway
    // PEM, an email — each must be rejected and leave no trace.
    const auditBefore = db.prepare(`SELECT COUNT(*) AS n FROM ${AUDIT_TABLE}`).get().n;
    const throwawayPem = crypto.generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' });
    const PROBES = [
      ['receipt instruction with card number', () => mk('maya-002', 'pay', 10, { instruction: 'Pay with card 4111 1111 1111 1111' })],
      ['receipt merchant with card number', () => mk('maya-002', 'pay', 10, { merchant: 'Shop 5555-5555-5555-4444' })],
      ['receipt booking_ref with card number', () => mk('maya-002', 'pay', 10, { booking_ref: '4111111111111111' })],
      ['idempotency key that is a card number', () => mk('maya-002', 'pay', 10, { idempotency_key: '4111111111111111' })],
      ['passport anchor_detail with card number', () => post('/api/passports', { holder: 'P', attestor: 'A', anchor_type: 'card', anchor_detail: 'card 4111111111111111', mandate_scope: 's' })],
      ['passport holder with private key', () => post('/api/passports', { holder: throwawayPem, attestor: 'A', anchor_type: 't', mandate_scope: 's' })],
      ['verify passport_id that is a card number', () => post('/api/verify', { passport_id: '4111111111111111', receipt_id: 'RCP-1' })],
      ['verify passport_id that is an email', () => post('/api/verify', { passport_id: 'someone@example.test', receipt_id: 'RCP-1' })],
    ];
    for (const [name, run] of PROBES) {
      const r = await run();
      const ok = r.status === 400;
      probes.push({ probe: name, status: r.status, error: r.body && r.body.error, ok });
    }
    const auditAfter = db.prepare(`SELECT COUNT(*) AS n FROM ${AUDIT_TABLE}`).get().n;
    const probeFindings = probes.filter((p) => !p.ok).map((p) => finding('fail', 'ingest', 'sensitive_input_accepted', p.probe, `expected 400, got ${p.status}${p.error ? ` (${p.error})` : ''} — the value may now be stored`));
    if (auditAfter !== auditBefore) probeFindings.push(finding('fail', 'ingest', 'sensitive_input_audited', AUDIT_TABLE, `${auditAfter - auditBefore} rejected probe(s) were written to the append-only audit log`));

    const privateKeys = [
      ...db.prepare('SELECT private_key FROM passports').all().map((r) => r.private_key),
      process.env.ISSUER_PRIVATE_KEY,
    ];
    const api = await auditApi(base, { privateKeys, apiKey, extra });
    const schema = auditSchema(db);
    const content = auditContent(db);
    return buildReport({ mode: 'self-contained', schema, content, api, probes, probeFindings });
  } finally {
    server.close();
    server.closeAllConnections();
    try { db.close(); } catch { /* already closed */ }
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function buildReport({ mode, schema, content, api, probes, probeFindings = [], strict = false }) {
  const findings = [
    ...(schema ? schema.findings : []), ...(content ? content.findings : []),
    ...(api ? api.findings : []), ...probeFindings,
  ];
  const failures = findings.filter((f) => f.severity === 'fail' || (strict && f.severity === 'review'));
  const report = {
    format: 'unforkable-self-data-minimization-audit/1',
    mode,
    ok: failures.length === 0,
    summary: {
      fail: findings.filter((f) => f.severity === 'fail').length,
      review: findings.filter((f) => f.severity === 'review').length,
      known_issues: schema ? schema.knownIssues.length : 0,
    },
    findings,
  };
  if (schema) {
    report.stored = schema.stored;
    report.known_issues = schema.knownIssues;
  }
  if (content) report.row_counts = content.counts;
  if (api) report.api_scanned = api.scanned;
  if (probes) report.ingest_probes = probes;
  return report;
}

function applyStrict(report) {
  const failing = report.findings.filter((f) => f.severity === 'fail' || f.severity === 'review');
  return { ...report, strict: true, ok: failing.length === 0 };
}

function printReport(r) {
  const out = [];
  out.push(`Data-minimization audit (${r.mode}) — ${r.ok ? 'PASS' : 'FAIL'}`);
  out.push(`  findings: ${r.summary.fail} fail, ${r.summary.review} review; known issues: ${r.summary.known_issues}`);
  if (r.stored) {
    const byClass = {};
    for (const s of r.stored) (byClass[s.class] = byClass[s.class] || []).push(s.where);
    out.push('\nStored (by class):');
    for (const [c, cols] of Object.entries(byClass)) out.push(`  ${c.padEnd(12)} ${cols.join(', ')}`);
    out.push('\nNot stored (policy): card numbers, CVV/expiry, addresses, contact details, full names beyond holder,');
    out.push('  government IDs, bank accounts, client IPs, shopping carts / history beyond signed receipts.');
  }
  if (r.known_issues && r.known_issues.length) {
    out.push('\nKnown issues (docs/COMPLIANCE.md):');
    for (const k of r.known_issues) out.push(`  ${k.id}  ${k.summary}\n        columns: ${k.columns.join(', ')}`);
  }
  if (r.ingest_probes) {
    out.push('\nIngest probes (must be rejected):');
    for (const p of r.ingest_probes) out.push(`  ${p.ok ? 'ok  ' : 'FAIL'} ${p.probe} → ${p.status}${p.error ? ` ${p.error}` : ''}`);
  }
  if (r.api_scanned) out.push(`\nAPI responses scanned: ${r.api_scanned.length}`);
  if (r.findings.length) {
    out.push('\nFindings:');
    for (const f of r.findings) out.push(`  [${f.severity}] ${f.check} @ ${f.where}${f.row ? ` (${f.row})` : ''} — ${f.detail}`);
  }
  return out.join('\n');
}

function parseArgs(argv) {
  const opts = { json: false, strict: false };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    const next = () => {
      if (i + 1 >= argv.length) throw new Error(`${a} needs a value`);
      i += 1;
      return argv[i];
    };
    if (a === '--db') opts.db = next();
    else if (a === '--url') opts.url = next().replace(/\/+$/, '');
    else if (a === '--api-key') opts.apiKey = next();
    else if (a === '--json') opts.json = true;
    else if (a === '--strict') opts.strict = true;
    else if (a === '-h' || a === '--help') opts.help = true;
    else throw new Error(`unknown argument: ${a}`);
  }
  return opts;
}

const USAGE = `Usage: node scripts/data-minimization-audit.js [--db <path> | --url <base>] [--api-key <k>] [--json] [--strict]
  (no --db/--url) self-contained: temp DB, seeded, in-process server — schema, content, API, ingest probes
Exit: 0 pass, 1 findings, 2 usage / runtime error.`;

async function main(argv = process.argv.slice(2)) {
  let opts;
  try {
    opts = parseArgs(argv);
  } catch (e) {
    console.error(`${e.message}\n${USAGE}`);
    return 2;
  }
  if (opts.help) { console.log(USAGE); return 0; }
  let report;
  try {
    if (opts.db || opts.url) {
      let schema, content, api;
      if (opts.db) {
        if (!fs.existsSync(opts.db)) throw new Error(`no such DB file: ${opts.db}`);
        const db = new DatabaseSync(opts.db, { readOnly: true });
        try { schema = auditSchema(db); content = auditContent(db); } finally { db.close(); }
      }
      if (opts.url) api = await auditApi(opts.url, { apiKey: opts.apiKey });
      report = buildReport({ mode: [opts.db && 'db', opts.url && 'url'].filter(Boolean).join('+'), schema, content, api });
    } else {
      report = await runSelfContained();
    }
  } catch (e) {
    console.error(`audit error: ${e.message}`);
    return 2;
  }
  if (opts.strict) report = applyStrict(report);
  console.log(opts.json ? JSON.stringify(report, null, 2) : printReport(report));
  return report.ok ? 0 : 1;
}

if (require.main === module) {
  main().then((code) => { process.exitCode = code; });
}

module.exports = {
  COLUMN_POLICY, KNOWN_ISSUES, AUDIT_TABLE, auditSchema, auditContent, auditLogChecks, scanApiResponse, auditApi,
  runSelfContained, buildReport, main,
};

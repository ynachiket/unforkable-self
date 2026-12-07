'use strict';
// Frontend for The Unforkable Self — talks to the real /api/* backend.
const $ = (id) => document.getElementById(id);
const AVATARS = {
  'maya-002': ['linear-gradient(160deg,#3d2f4f,#1e1a2b)', '#e9dff5'],
  'jay-003': ['linear-gradient(160deg,#173d33,#0f241e)', '#c9f0dd'],
  'priya-004': ['linear-gradient(160deg,#4a2b1a,#241610)', '#f5ddc9'],
  'dario-005': ['linear-gradient(160deg,#1f3350,#101c2e)', '#d3e4f7'],
};
const DEFAULTS = {
  'maya-002': { instruction: 'Get me the limited drop — my size only', action: 'book', merchant: 'NikeAI demo merchant', amount: 189.99, use: 'Proves a real person, not a bot, got one fair pair.' },
  'jay-003': { instruction: 'Book the trip for all four of us', action: 'book', merchant: 'Nuitée demo merchant', amount: 480.00, use: 'One payment, four witnesses, no chasing IOUs.' },
  'priya-004': { instruction: "Prove I'm a student — don't share my ID", action: 'verify', merchant: 'University store demo', amount: 249.99, use: 'Verified without being exposed.' },
  'dario-005': { instruction: 'Sell only to a verified buyer', action: 'sell', merchant: 'Marketplace demo', amount: 340.00, use: 'Trust he earned in one place counts everywhere.' },
};
let passports = [], current = null, currentReceipt = null;

// API key (optional): entered once in the UI, kept in sessionStorage
// only — never sent to the server except as the X-API-Key header on
// POSTs, and never persisted to disk or localStorage.
const API_KEY_STORAGE = 'unforkable-api-key';
function getApiKey() { try { return sessionStorage.getItem(API_KEY_STORAGE) || ''; } catch { return ''; } }
function apiHeaders() {
  const h = { 'Content-Type': 'application/json' };
  const key = getApiKey();
  if (key) h['X-API-Key'] = key;
  return h;
}

async function api(path, opts) {
  const res = await fetch(path, { headers: apiHeaders(), ...opts });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    if (res.status === 401 || res.status === 403) showAuthBar('This server needs an API key — enter it below and try again.');
    throw new Error(data.error || data.detail || `HTTP ${res.status}`);
  }
  return data;
}
function showAuthBar(msg) {
  const bar = $('authBar');
  if (!bar) return;
  bar.style.display = 'block';
  if (msg) $('authStatus').textContent = msg;
}
function clearVerdict() {
  const v = $('verdict'); v.className = 'verdict'; v.innerHTML = '';
  document.querySelectorAll('#steps [data-step]').forEach((li, i) => { li.className = ''; li.querySelector('.ic').textContent = String(i + 1); });
  $('timer').textContent = '';
}
function applyPassport(p) {
  current = p; currentReceipt = null;
  const d = DEFAULTS[p.id] || { instruction: 'Act for me', action: 'book', merchant: 'Demo merchant', amount: 100, use: '' };
  document.querySelectorAll('.ptab').forEach((b) => {
    const on = b.dataset.pid === p.id;
    b.classList.toggle('active', on); b.setAttribute('aria-selected', on);
  });
  $('pNo').textContent = p.passport_no;
  $('sealNo').textContent = '№ ' + p.passport_no;
  $('pInitials').textContent = p.holder[0];
  $('pRole').textContent = p.role;
  const [bg, color] = AVATARS[p.id] || ['linear-gradient(160deg,#333,#111)', '#fff'];
  const av = $('pAvatar'); av.style.background = bg; av.style.color = color;
  $('holderName').textContent = p.holder;
  $('holderSub').textContent = 'Illustrative persona · ' + p.role.toLowerCase();
  $('statusPill').textContent = p.revoked_at ? '● Revoked' : '● Active · Attested today';
  $('attestor').textContent = p.attestor;
  $('anchorMain').textContent = p.anchor_detail;
  $('anchorSub').textContent = p.anchor_type;
  $('mandateMain').textContent = p.mandate_detail;
  $('mandateSub').textContent = p.mandate_scope;
  $('mandateRemaining').textContent = p.mandate_max_amount != null
    ? `$${Number(p.mandate_remaining ?? p.mandate_max_amount).toFixed(2)} remaining of $${Number(p.mandate_max_amount).toFixed(2)} · $${Number(p.mandate_spent || 0).toFixed(2)} spent`
    : 'No amount cap · spent so far: $' + Number(p.mandate_spent || 0).toFixed(2);
  $('revocationStatus').textContent = p.revoked_at ? `Revoked at ${new Date(p.revoked_at).toLocaleString()} — verification will fail` : 'Not revoked · verification can pass';
  $('expiresAt').textContent = new Date(p.expires_at).toLocaleDateString();
  $('fingerprint').textContent = p.fingerprint.slice(0, 32) + ' · ' + p.fingerprint.slice(32, 48) + ' · ' + p.fingerprint.slice(48, 64);
  $('mrz').textContent = `P<SELF<${p.holder.toUpperCase()}<<${p.role.toUpperCase().replace(/ /g, '-')}  ${p.passport_no}<<POPPY-KEYREG<<AP2-SIGNED<<DAILY-ATTESTED`;
  $('verifyTitle').textContent = `Is this really ${p.holder}'s agent?`;
  $('rHolder').textContent = `${p.holder} · Passport № ${p.passport_no}`;
  $('rAgent').textContent = p.attestor;
  $('rInstruction').textContent = '“' + d.instruction + '”';
  $('rAction').textContent = d.action;
  $('rMerchant').textContent = d.merchant;
  $('rScope').textContent = p.mandate_detail;
  $('amountInput').value = d.amount;
  $('receiptId').textContent = '— create a receipt below —';
  $('receiptHash').textContent = '—'; $('receiptSig').textContent = '—'; $('rIssued').textContent = '—';
  $('verifyNote').textContent = '';
  clearVerdict();
}
async function createReceipt() {
  if (!current) return;
  const d = DEFAULTS[current.id] || {};
  const body = { passport_id: current.id, action: d.action || 'book', instruction: d.instruction, merchant: d.merchant, amount: Number($('amountInput').value) || 0 };
  try {
    currentReceipt = await api('/api/receipts', { method: 'POST', body: JSON.stringify(body) });
    $('receiptId').textContent = currentReceipt.id;
    $('receiptHash').textContent = currentReceipt.hash;
    $('receiptSig').textContent = currentReceipt.signature.slice(0, 64) + '…';
    $('rIssued').textContent = new Date(currentReceipt.created_at).toLocaleString();
    $('rAction').textContent = currentReceipt.action;
    $('rMerchant').textContent = currentReceipt.merchant;
    // Refresh mandate remaining / revocation status from the server,
    // without resetting the receipt just created.
    try {
      const fresh = await api(`/api/passports/${current.id}`);
      Object.assign(current, fresh);
      $('mandateRemaining').textContent = fresh.mandate_max_amount != null
        ? `$${Number(fresh.mandate_remaining ?? fresh.mandate_max_amount).toFixed(2)} remaining of $${Number(fresh.mandate_max_amount).toFixed(2)} · $${Number(fresh.mandate_spent || 0).toFixed(2)} spent`
        : 'No amount cap · spent so far: $' + Number(fresh.mandate_spent || 0).toFixed(2);
      $('revocationStatus').textContent = fresh.revoked_at ? `Revoked at ${new Date(fresh.revoked_at).toLocaleString()} — verification will fail` : 'Not revoked · verification can pass';
    } catch {}
    clearVerdict();
  } catch (e) { $('verifyNote').textContent = 'Receipt failed: ' + e.message; }
}
async function runVerify() {
  if (!current) return;
  if (!currentReceipt) await createReceipt();
  if (!currentReceipt) return;
  const btn = $('runVerify'); btn.disabled = true;
  clearVerdict();
  const steps = [...document.querySelectorAll('#steps [data-step]')];
  const start = performance.now();
  const amount = Number($('amountInput').value);
  try {
    const res = await fetch('/api/verify', { method: 'POST', headers: apiHeaders(), body: JSON.stringify({ passport_id: current.id, receipt_id: currentReceipt.id, amount }) });
    const result = await res.json();
    if (res.status === 401 || res.status === 403) {
      showAuthBar('This server needs an API key — enter it below and try again.');
      $('verifyNote').textContent = 'Verify failed: ' + (result.error || `HTTP ${res.status}`);
      return;
    }
    const ms = Math.round(result.elapsed_ms || (performance.now() - start));
    $('timer').textContent = `${ms} ms · target < 100 ms`;
    // Animate steps in order, marking failed step if any
    const failStep = result.reason === 'receipt_integrity' ? 3 : result.reason === 'revoked' ? 2 : result.reason === 'mandate_exceeded' ? 3 : null;
    for (let i = 0; i < steps.length; i++) {
      steps[i].className = 'run'; steps[i].querySelector('.ic').textContent = '…';
      await new Promise((r) => setTimeout(r, 180));
      if (failStep === i) { steps[i].className = 'fail'; steps[i].querySelector('.ic').textContent = '✕'; }
      else { steps[i].className = 'done'; steps[i].querySelector('.ic').textContent = '✓'; }
    }
    const v = $('verdict');
    if (result.verdict === 'VERIFIED') {
      v.className = 'verdict show ok';
      v.innerHTML = `<div class="big">✓ VERIFIED</div><p>${result.detail} <span class="mono">Checked in ${ms} ms.</span></p>`;
    } else {
      v.className = 'verdict show bad';
      v.innerHTML = `<div class="big">✕ VERIFICATION FAILED</div><p><strong>${result.reason}:</strong> ${result.detail}</p>`;
    }
  } catch (e) {
    $('verifyNote').textContent = 'Verify failed: ' + e.message;
  } finally { btn.disabled = false; }
  loadAudit();
}
async function loadAudit() {
  const list = $('auditList');
  if (!list) return;
  try {
    const a = await api('/api/audit?limit=8');
    $('auditSummary').textContent = `${a.total} checks recorded · ${a.verified} verified · ${a.failed} failed`;
    list.innerHTML = a.attempts.length ? a.attempts.map((t) => {
      const ok = t.verdict === 'VERIFIED';
      const when = new Date(t.created_at).toLocaleTimeString();
      return `<div class="r-row"><span>${when} · ${t.passport_id || '—'}${t.receipt_id ? ' · ' + t.receipt_id : ''}</span><span><b style="color:${ok ? 'var(--ok,#1a7f4b)' : 'var(--bad,#b3261e)'}">${ok ? '✓ VERIFIED' : '✕ FAILED'}</b>${t.reason ? ` · ${t.reason}` : ''}</span></div>`;
    }).join('') : '<p style="color:var(--muted)">No verifications yet — run one above.</p>';
  } catch { list.innerHTML = '<p style="color:var(--muted)">Activity unavailable.</p>'; }
}
async function load() {
  try {
    const h = await api('/api/health');
    $('healthLine').textContent = `${h.passports} passports · ${h.receipts} receipts${h.auth_enabled ? ' · API key required' : ''}`;
    if (h.auth_enabled) {
      showAuthBar(getApiKey() ? 'API key saved for this tab.' : 'This server requires an API key for receipts, verification, issuing and revoking.');
      $('apiKeyInput').value = getApiKey();
    }
  } catch { $('healthLine').textContent = 'backend unreachable'; }
  passports = await api('/api/passports');
  const tabs = $('personaTabs');
  tabs.innerHTML = '';
  passports.forEach((p) => {
    const b = document.createElement('button');
    b.className = 'ptab'; b.type = 'button'; b.dataset.pid = p.id; b.setAttribute('role', 'tab');
    b.innerHTML = `<span class="pno">PASSPORT № ${p.passport_no}</span><b>${p.holder}</b><span>${p.role} — ${p.mandate_detail}</span>`;
    b.addEventListener('click', () => applyPassport(p));
    tabs.appendChild(b);
  });
  if (passports[0]) applyPassport(passports[0]);
  loadAudit();
}
$('refreshAudit').addEventListener('click', loadAudit);
$('saveApiKey').addEventListener('click', () => {
  const v = $('apiKeyInput').value.trim();
  try { if (v) sessionStorage.setItem(API_KEY_STORAGE, v); else sessionStorage.removeItem(API_KEY_STORAGE); } catch {}
  $('authStatus').textContent = v ? 'API key saved for this tab only — it is not sent anywhere except as X-API-Key on POSTs.' : 'API key cleared.';
});
$('clearApiKey').addEventListener('click', () => {
  try { sessionStorage.removeItem(API_KEY_STORAGE); } catch {}
  $('apiKeyInput').value = '';
  $('authStatus').textContent = 'API key cleared.';
});
$('runVerify').addEventListener('click', runVerify);
$('createReceipt').addEventListener('click', createReceipt);
$('resetReceipt').addEventListener('click', () => { if (current) applyPassport(current); });
$('downloadReceipt').addEventListener('click', () => {
  if (!currentReceipt) return;
  const blob = new Blob([JSON.stringify(currentReceipt, null, 2)], { type: 'application/json' });
  const a = document.createElement('a'); a.href = URL.createObjectURL(blob);
  a.download = `unforkable-receipt-${currentReceipt.id}.json`; a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
});
$('copyKey').addEventListener('click', async () => {
  try { await navigator.clipboard.writeText($('fingerprint').textContent); $('copyKey').textContent = 'Copied ✓'; setTimeout(() => { $('copyKey').textContent = 'Copy'; }, 1500); } catch {}
});
$('revokeBtn').addEventListener('click', async () => {
  if (!current) return;
  const updated = await api(`/api/passports/${current.id}/revoke`, { method: 'POST', body: '{}' });
  passports = passports.map((p) => (p.id === updated.id ? updated : p));
  applyPassport(updated);
  $('verifyNote').textContent = 'Passport revoked. Run verification — it should now fail on revocation.';
});
$('renewBtn').addEventListener('click', async () => {
  if (!current) return;
  try {
    const updated = await api(`/api/passports/${current.id}/renew`, { method: 'POST', body: JSON.stringify({ expires_days: 365 }) });
    passports = passports.map((p) => (p.id === updated.id ? updated : p));
    applyPassport(updated);
    $('verifyNote').textContent = `Passport renewed — now expires ${new Date(updated.expires_at).toLocaleDateString()}.`;
  } catch (e) { $('verifyNote').textContent = 'Renew failed: ' + e.message; }
});
$('issueBtn').addEventListener('click', async () => {
  const body = {
    holder: $('fHolder').value.trim(), attestor: $('fAttestor').value.trim(),
    anchor_type: $('fAnchor').value.trim() || 'other', mandate_scope: $('fScope').value.trim() || 'general',
    mandate_max_amount: $('fMax').value ? Number($('fMax').value) : null,
  };
  try {
    const p = await api('/api/passports', { method: 'POST', body: JSON.stringify(body) });
    const out = $('issueOut'); out.style.display = 'block';
    out.textContent = JSON.stringify(p, null, 2);
    passports.push(p); load();
  } catch (e) { const out = $('issueOut'); out.style.display = 'block'; out.textContent = 'Failed: ' + e.message; }
});
load();

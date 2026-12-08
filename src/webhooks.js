'use strict';
// Receipt webhooks — POST a signed receipt to a partner's callback URL
// when a receipt is created, so e.g. Nuitée learns about a booking
// without polling. The payload carries no private keys and no API keys:
// the receipt's own Ed25519 signature (verifiable against the passport's
// public key, which is included) is the authenticity proof, sent both in
// the body and as X-Unforkable-Signature. Delivery is fire-and-forget
// from the receipts route: a slow / down callback must never fail or
// delay receipt creation. It resolves true on a 2xx response, false
// otherwise, and never throws.

const WEBHOOK_TIMEOUT_MS = 5000;
const MAX_URL_LENGTH = 2048;

// Valid callback URLs: http(s) only, no embedded credentials, hostname
// required. localhost is allowed (local dev / tests); production
// partners should use https.
function validateCallbackUrl(url) {
  if (typeof url !== 'string' || !url) {
    return { ok: false, detail: 'callback_url must be a non-empty string.' };
  }
  if (url.length > MAX_URL_LENGTH) {
    return { ok: false, detail: 'callback_url is too long (max 2048 chars).' };
  }
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    return { ok: false, detail: 'callback_url must be a valid URL.' };
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { ok: false, detail: 'callback_url must use http or https.' };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, detail: 'callback_url must not contain credentials.' };
  }
  if (!parsed.hostname) {
    return { ok: false, detail: 'callback_url must have a hostname.' };
  }
  return { ok: true };
}

function buildWebhookPayload({ receipt, passport, verification }) {
  return {
    event: 'receipt.created',
    issued_at: new Date().toISOString(),
    receipt,
    passport: {
      id: passport.id,
      passport_no: passport.passport_no,
      holder: passport.holder,
      public_key: passport.public_key,
      fingerprint: passport.fingerprint,
    },
    verification: verification || null,
  };
}

async function deliverWebhook(url, payload, { fetchFn = fetch, timeoutMs = WEBHOOK_TIMEOUT_MS } = {}) {
  try {
    const res = await fetchFn(url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'User-Agent': 'unforkable-self/1',
        'X-Unforkable-Event': 'receipt.created',
        // The receipt's Ed25519 signature — verify it against the
        // passport public_key in the payload body.
        'X-Unforkable-Signature': payload.receipt.signature || '',
      },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!res.ok) {
      console.error(`[webhook] callback ${url} returned HTTP ${res.status}`);
      return false;
    }
    return true;
  } catch (e) {
    console.error(`[webhook] callback ${url} failed: ${e.message}`);
    return false;
  }
}

module.exports = { validateCallbackUrl, buildWebhookPayload, deliverWebhook, WEBHOOK_TIMEOUT_MS };

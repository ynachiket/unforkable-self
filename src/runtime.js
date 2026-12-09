'use strict';
// Runtime identity + startup safety checks (PRODUCTION.md step 5).
//
// Region awareness: every instance knows which region it runs in and a
// stable-per-process instance id, so health/readiness probes and audit
// entries can say *which* instance answered or wrote. Both come from the
// environment — the platform (or the operator) sets them; nothing here
// knows about any real cloud provider.
//
//   REGION       free-form label, default 'local'. e.g. 'eu-1', 'us-1'.
//   INSTANCE_ID  default '<hostname>-<pid>'. Set it explicitly when the
//                platform gives you a machine/allocation id.
//
// Both must match /^[A-Za-z0-9._-]{1,64}$/ — they end up in the hashed
// audit log and in logs, so no whitespace or control characters.
const os = require('node:os');

const LABEL_RE = /^[A-Za-z0-9._-]{1,64}$/;

class StartupConfigError extends Error {
  constructor(message, code = 'startup_config_error') {
    super(message);
    this.name = 'StartupConfigError';
    this.code = code;
  }
}

function isProductionMode(env = process.env) {
  return env.NODE_ENV === 'production';
}

function defaultInstanceId() {
  const host = String(os.hostname() || 'host').replace(/[^A-Za-z0-9._-]/g, '-').slice(0, 48) || 'host';
  return `${host}-${process.pid}`;
}

// Resolve { region, instance_id } from env. Throws StartupConfigError on
// a malformed value — a bad label must fail startup, not silently
// pollute the audit log.
function resolveRuntimeIdentity(env = process.env) {
  const region = env.REGION === undefined || env.REGION === '' ? 'local' : env.REGION;
  const instanceId = env.INSTANCE_ID === undefined || env.INSTANCE_ID === '' ? defaultInstanceId() : env.INSTANCE_ID;
  if (!LABEL_RE.test(region)) {
    throw new StartupConfigError('REGION must be 1-64 chars of [A-Za-z0-9._-].', 'region_invalid');
  }
  if (!LABEL_RE.test(instanceId)) {
    throw new StartupConfigError('INSTANCE_ID must be 1-64 chars of [A-Za-z0-9._-].', 'instance_id_invalid');
  }
  return { region, instance_id: instanceId };
}

// Startup checks that must hold before the server takes traffic.
// Throws StartupConfigError; the server exits non-zero on it.
function assertSafeStartup(env = process.env) {
  if (isProductionMode(env) && env.DEMO_SIGNING === '1') {
    throw new StartupConfigError(
      'DEMO_SIGNING=1 is refused when NODE_ENV=production — the demo signing endpoint signs with '
      + 'server-held passport keys. Unset DEMO_SIGNING.',
      'demo_signing_refused',
    );
  }
  return resolveRuntimeIdentity(env);
}

module.exports = { StartupConfigError, isProductionMode, resolveRuntimeIdentity, assertSafeStartup, LABEL_RE };

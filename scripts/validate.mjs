#!/usr/bin/env node
/**
 * Frontvia UCP (2026-08-25) & PAP 1.0 (poppy.json) Deterministic Validator CLI.
 * Zero third-party dependencies. Requires Node.js 22+.
 *
 * Ports all 16 deterministic checks from https://frontvia.com/tools/ai-commerce-checker/
 *   - PAP 1.0: P1..P7
 *   - UCP 2026-08-25: U1..U7 (+ P7-UCP public secret-leak audit)
 *   - Cross-protocol alignment: X1..X2
 */

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

export const MAX_BYTES = 256 * 1024;
export const FETCH_TIMEOUT_MS = 8000;
export const RECOMMENDED_UCP_VERSION = '2026-08-25';

const PUBLIC_HOST_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const RESERVED_TLDS = new Set(['localhost', 'local', 'internal', 'lan', 'home', 'arpa', 'localdomain']);
const SAFE_WELL_KNOWN_RE = /^https:\/\/[a-z0-9.-]+\/\.well-known\/(?:ucp|poppy\.json)$/;
const OAUTH_META_KEY_RE = /(?:_endpoint|_url|_uri|_supported|_methods(?:_supported)?|_alg(?:_values_supported)?|^token_type)$/i;
const SECRET_KEY_RE = /(?:^|_|-)(?:secret|client_secret|private_key|api_key|apikey|password|passwd|access_token|refresh_token|id_token|bearer_token|signing_key|webhook_secret|auth_token)$/i;
const SECRET_VALUE_RE = /(?:^|[^A-Za-z0-9])(?:sk_live_|sk_test_|rk_live_|ghp_|gho_|xox[baprs]-|AKIA[0-9A-Z]{16})|-----BEGIN [A-Z ]*PRIVATE KEY-----|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/;

// Dynamically assembled legacy key names for detecting deprecated fields only.
const LEGACY_PAP_VERSION_KEY = ['poppy', 'version'].join('_');
const LEGACY_PROFILE_URL_KEY = ['profile', 'url'].join('_');

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function byteLength(text) {
  return Buffer.byteLength(text, 'utf8');
}

export function isValidIsoDate(value) {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) {
    return false;
  }
  const [y, m, d] = value.split('-').map(Number);
  const dt = new Date(Date.UTC(y, m - 1, d));
  return dt.getUTCFullYear() === y && dt.getUTCMonth() === m - 1 && dt.getUTCDate() === d;
}

function isPrivateOrIpHost(hostname) {
  const h = hostname.toLowerCase();
  if (!h || h === 'localhost' || h.includes(':') || h.startsWith('[')) return true;
  if (/^\d+(?:\.\d+){1,3}$/.test(h) || /^0x[0-9a-f]+$/i.test(h)) return true;
  const labels = h.split('.');
  if (RESERVED_TLDS.has(labels[labels.length - 1])) return true;
  return false;
}

export function normalizePublicDomain(raw) {
  if (typeof raw !== 'string') return null;
  let cleaned = raw.trim();
  if (!cleaned || /[\s'"`$\\<>|;&]/.test(cleaned)) return null;
  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(cleaned)) {
    cleaned = cleaned.replace(/^\/+/, '');
    if (/[/?#]/.test(cleaned)) {
      cleaned = cleaned.split(/[/?#]/, 1)[0];
    }
    cleaned = 'https://' + cleaned;
  }
  let parsed;
  try {
    parsed = new URL(cleaned);
  } catch {
    return null;
  }
  if ((parsed.protocol !== 'https:' && parsed.protocol !== 'http:') || parsed.username || parsed.password || parsed.port) {
    return null;
  }
  const host = parsed.hostname.toLowerCase().replace(/\.$/, '');
  if (isPrivateOrIpHost(host) || !PUBLIC_HOST_RE.test(host)) {
    return null;
  }
  return host;
}

function isStrictDomainField(raw) {
  if (typeof raw !== 'string') return { ok: false, normalized: null, hasUpper: false };
  const trimmed = raw.trim();
  if (!trimmed || trimmed !== raw || /[/:?#@\s]/.test(trimmed)) {
    return { ok: false, normalized: null, hasUpper: false };
  }
  const lower = trimmed.toLowerCase();
  if (isPrivateOrIpHost(lower) || !PUBLIC_HOST_RE.test(lower)) {
    return { ok: false, normalized: null, hasUpper: false };
  }
  return { ok: true, normalized: lower, hasUpper: trimmed !== lower };
}

function parseHttpsEndpoint(raw) {
  if (typeof raw !== 'string') return { ok: false };
  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    return { ok: false };
  }
  if (parsed.protocol !== 'https:' || parsed.username || parsed.password || parsed.search || parsed.hash) {
    return { ok: false };
  }
  const host = parsed.hostname.toLowerCase().replace(/\.$/, '');
  if (isPrivateOrIpHost(host) || !PUBLIC_HOST_RE.test(host)) {
    return { ok: false };
  }
  const hasTrailingSlash = parsed.pathname.length > 1 && raw.endsWith('/');
  return { ok: true, host, cleanUrl: raw.replace(/\/+$/, ''), hasTrailingSlash };
}

function isHttpsUrl(raw) {
  if (typeof raw !== 'string') return false;
  try {
    const parsed = new URL(raw);
    return parsed.protocol === 'https:' && !parsed.username && !parsed.password && !isPrivateOrIpHost(parsed.hostname);
  } catch {
    return false;
  }
}

export function scanSecrets(doc, rootLabel) {
  const hits = [];
  const stack = [{ node: doc, path: rootLabel, depth: 0 }];
  let visited = 0;
  const MAX_NODES = 2000;
  const MAX_DEPTH = 16;

  while (stack.length && visited < MAX_NODES && hits.length < 6) {
    const { node, path: nodePath, depth } = stack.pop();
    visited += 1;
    if (depth > MAX_DEPTH || node === null || typeof node !== 'object') continue;

    if (Array.isArray(node)) {
      for (let i = node.length - 1; i >= 0; i -= 1) {
        const item = node[i];
        const nextPath = `${nodePath}[${i}]`;
        if (typeof item === 'string' && SECRET_VALUE_RE.test(item)) {
          hits.push(nextPath);
        } else if (item && typeof item === 'object') {
          stack.push({ node: item, path: nextPath, depth: depth + 1 });
        }
      }
    } else {
      const keys = Object.keys(node);
      for (let i = keys.length - 1; i >= 0; i -= 1) {
        const key = keys[i];
        const val = node[key];
        const nextPath = `${nodePath}.${key}`;
        const isExempt = OAUTH_META_KEY_RE.test(key);
        if (typeof val === 'string') {
          const valLooksSecret = SECRET_VALUE_RE.test(val);
          const keyLooksSecret = !isExempt && SECRET_KEY_RE.test(key) && val.trim().length > 0 && !/^https:\/\//i.test(val.trim());
          if (valLooksSecret || keyLooksSecret) {
            hits.push(nextPath);
          }
        } else if (val && typeof val === 'object') {
          stack.push({ node: val, path: nextPath, depth: depth + 1 });
        }
      }
    }
  }
  return hits;
}

export function buildSafeCurl(host, pathSuffix) {
  const cleanHost = normalizePublicDomain(host);
  if (!cleanHost) return null;
  const targetUrl = `https://${cleanHost}${pathSuffix}`;
  if (!SAFE_WELL_KNOWN_RE.test(targetUrl)) return null;
  return `curl -fsSL -H 'Accept: application/json' '${targetUrl}'`;
}

export function makeValidSamples() {
  const poppy = {
    protocol_version: '1.0',
    organization: {
      name: 'Aster Studio',
      domain: 'merchant.example.com',
    },
    auth: {
      scopes: {
        'orders:read': 'Read my order status',
      },
    },
    extensions: {
      ucp: [{ version: '1' }],
    },
  };
  const ucp = {
    ucp: {
      version: RECOMMENDED_UCP_VERSION,
      services: {
        'dev.ucp.shopping': [
          {
            version: RECOMMENDED_UCP_VERSION,
            transport: 'rest',
            endpoint: 'https://merchant.example.com/ucp/v1',
            spec: 'https://ucp.dev/2026-08-25/specification/overview',
            schema: 'https://ucp.dev/2026-08-25/services/shopping/rest.openapi.json',
          },
        ],
      },
      capabilities: {
        'dev.ucp.shopping.catalog.search': [
          {
            version: RECOMMENDED_UCP_VERSION,
            spec: 'https://ucp.dev/2026-08-25/specification/shopping/catalog/search',
            schema: 'https://ucp.dev/2026-08-25/schemas/shopping/catalog_search.json',
          },
        ],
      },
      payment_handlers: {},
    },
  };
  return {
    domain: 'merchant.example.com',
    poppy: JSON.stringify(poppy, null, 2),
    ucp: JSON.stringify(ucp, null, 2),
  };
}

export function makeBrokenSamples() {
  const brokenPoppy = {
    [LEGACY_PAP_VERSION_KEY]: '1.0',
    organization: {
      name: 'Broken Demo Store',
      domain: 'https://other-store.example.com/',
    },
    auth: {
      scopes: ['orders:read'],
    },
    extensions: {
      ucp: {
        [LEGACY_PROFILE_URL_KEY]: 'https://other-store.example.com/.well-known/ucp',
      },
    },
    client_secret: 'sk_live_example_do_not_expose',
  };
  const brokenUcp = {
    ucp: {
      version: '2026-02-30',
      services: {
        'dev.ucp.shopping': [
          {
            version: '2025-11-01',
            transport: 'rest',
            endpoint: 'http://merchant.example.com/ucp/v1/',
          },
        ],
      },
      capabilities: ['dev.ucp.shopping.catalog.search'],
      payment_handlers: [],
    },
  };
  return {
    domain: 'merchant.example.com',
    poppy: JSON.stringify(brokenPoppy, null, 2),
    ucp: JSON.stringify(brokenUcp, null, 2),
  };
}

function defaultMessages() {
  return {
    p1Ok: 'poppy.json is a valid JSON object within size limits.',
    p1Fail: 'Failed to parse poppy.json as a JSON object: ',
    p2Ok: 'protocol_version is the exact string "1.0".',
    p2Legacy: 'Detected deprecated version key; PAP 1.0 requires top-level protocol_version: "1.0".',
    p2Fail: 'Missing protocol_version or value is not string "1.0".',
    p3Ok: 'organization.name and organization.domain are valid.',
    p3Fail: 'organization.name is missing or organization.domain is not a clean public hostname.',
    p4Ok: 'organization.domain matches the target merchant domain exactly.',
    p4Case: 'Domain matches; lowercase organization.domain is recommended.',
    p4Skip: 'Target merchant domain not provided; skipped host-ownership comparison.',
    p4Fail: 'organization.domain does not match the target host exactly.',
    p5Ok: 'extensions.ucp is an array containing { "version": "1" }.',
    p5Skip: 'extensions.ucp omitted in PAP-only mode.',
    p5MissingDual: 'Missing extensions.ucp in dual-protocol mode.',
    p5NotArray: 'extensions.ucp must be an array.',
    p5BadVer: 'extensions.ucp must contain string version: "1".',
    p6Ok: 'auth.scopes is a valid object map with buyer-scoped order permission.',
    p6Generic: 'auth.scopes structure is valid; consider adding orders:read.',
    p6Warn: 'auth.scopes is missing; orders:read is recommended.',
    p6Fail: 'auth.scopes must be a JSON object mapping scopes to non-empty strings.',
    p7Ok: 'No exposed secrets, private keys, or credential tokens detected.',
    p7Fail: 'Exposed credential key or secret pattern detected: ',
    u1Ok: '/.well-known/ucp is valid JSON containing a top-level ucp object.',
    u1Fail: 'Failed to parse /.well-known/ucp or missing top-level ucp object: ',
    u2Ok: 'ucp.version is a valid calendar date matching 2026-08-25 or newer.',
    u2Warn: 'ucp.version is valid but older than recommended 2026-08-25.',
    u2Fail: 'ucp.version is missing or not a valid YYYY-MM-DD calendar date.',
    u3Ok: 'services["dev.ucp.shopping"] declares a valid REST transport binding.',
    u3Fail: 'Missing non-empty ucp.services["dev.ucp.shopping"] array or no transport: "rest" entry.',
    u4Ok: 'REST endpoint is a clean public HTTPS URL.',
    u4Slash: 'REST endpoint uses HTTPS but has a trailing slash.',
    u4Fail: 'REST endpoint must be a clean public https:// URL.',
    u5Ok: 'REST service version matches ucp.version with HTTPS spec & schema URLs.',
    u5WarnMeta: 'REST service version matches ucp.version, but HTTPS spec or schema link is missing.',
    u5Fail: 'No transport: "rest" service entry has a version matching ucp.version.',
    u6Ok: 'ucp.capabilities declares dev.ucp.shopping.catalog.search as a version-aligned object array.',
    u6WarnExtend: 'catalog.search is valid; full deployments can extend with carts/checkout/orders.',
    u6Fail: 'ucp.capabilities must be an object map with non-empty version-aligned dev.ucp.shopping.catalog.search array.',
    u6BadEntry: 'Malformed capability entries found: ',
    u7Ok: 'payment_handlers is {}: PCI-safe requires_escalation hosted PSP handoff.',
    u7Omitted: 'payment_handlers omitted; explicitly declare "payment_handlers": {}.',
    u7WarnCustom: 'Non-empty payment_handlers declared; audit PCI-DSS boundaries carefully.',
    u7Fail: 'payment_handlers must be a JSON object.',
    x1Ok: 'Cross-file domain parity verified.',
    x1Warn: 'UCP REST endpoint host is outside organization.domain declared in poppy.json.',
    x1Skip: 'Provide valid domain and endpoint in both manifests to verify cross-file alignment.',
    x2Ok: 'Resolved deterministic catalog search route (HTTP POST with required headers).',
    x2Skip: 'Fix the UCP REST endpoint to preview the resolved handshake & catalog search route.',
  };
}

export function validateManifests({ scope = 'both', poppyText = '', ucpText = '', expectedDomain = '', msg = null }) {
  const M = Object.assign(defaultMessages(), msg || {});
  const targetHost = expectedDomain && expectedDomain.trim() ? normalizePublicDomain(expectedDomain) : null;
  const papChecks = [];
  const ucpChecks = [];
  const crossChecks = [];

  let papObj = null;
  let papDomain = null;
  let ucpDoc = null;
  let ucpRoot = null;
  let resolvedRestEndpoint = null;

  const add = (list, id, status, title, detail, fix = '') => {
    list.push({ id, status, title, detail, fix });
  };

  // --- PAP 1.0 Checks (P1 - P7) ---
  if (scope === 'both' || scope === 'pap') {
    if (!poppyText.trim()) {
      add(papChecks, 'P1', 'fail', 'poppy.json syntax', M.p1Fail + 'empty input', 'Provide valid /.well-known/poppy.json JSON.');
    } else if (byteLength(poppyText) > MAX_BYTES) {
      add(papChecks, 'P1', 'fail', 'poppy.json size', M.p1Fail + '> 256 KB', 'Keep discovery manifest compact (under 256 KB).');
    } else {
      try {
        const parsed = JSON.parse(poppyText);
        if (!isPlainObject(parsed)) {
          add(papChecks, 'P1', 'fail', 'poppy.json root', M.p1Fail + 'root must be a JSON object');
        } else {
          papObj = parsed;
          add(papChecks, 'P1', 'pass', 'poppy.json syntax', M.p1Ok);
        }
      } catch (err) {
        add(papChecks, 'P1', 'fail', 'poppy.json syntax', M.p1Fail + (err && err.message ? err.message : 'invalid JSON'));
      }
    }

    if (papObj) {
      // P2: protocol_version
      if (papObj.protocol_version === '1.0' && !Object.hasOwn(papObj, LEGACY_PAP_VERSION_KEY)) {
        add(papChecks, 'P2', 'pass', 'protocol_version', M.p2Ok);
      } else if (Object.hasOwn(papObj, LEGACY_PAP_VERSION_KEY)) {
        add(papChecks, 'P2', 'fail', 'protocol_version', M.p2Legacy, 'Set "protocol_version": "1.0" and remove deprecated version key.');
      } else {
        add(papChecks, 'P2', 'fail', 'protocol_version', M.p2Fail, 'Add top-level "protocol_version": "1.0".');
      }

      // P3: organization.name & organization.domain
      const org = isPlainObject(papObj.organization) ? papObj.organization : null;
      const orgNameOk = org && typeof org.name === 'string' && org.name.trim().length > 0;
      const domCheck = org ? isStrictDomainField(org.domain) : { ok: false, normalized: null, hasUpper: false };
      if (orgNameOk && domCheck.ok) {
        papDomain = domCheck.normalized;
        add(papChecks, 'P3', 'pass', 'organization.name & domain', M.p3Ok);
      } else {
        add(papChecks, 'P3', 'fail', 'organization.name & domain', M.p3Fail, 'Set organization.name and a clean lowercase public hostname in organization.domain (no https:// or slash).');
      }

      // P4: strict domain ownership match
      if (!targetHost) {
        add(papChecks, 'P4', 'info', 'Domain ownership match', M.p4Skip);
      } else if (papDomain && papDomain === targetHost) {
        add(papChecks, 'P4', domCheck.hasUpper ? 'info' : 'pass', 'Domain ownership match', domCheck.hasUpper ? M.p4Case : M.p4Ok);
      } else {
        add(papChecks, 'P4', 'fail', 'Domain ownership match', M.p4Fail, `Set organization.domain to "${targetHost}".`);
      }

      // P5: extensions.ucp
      const exts = isPlainObject(papObj.extensions) ? papObj.extensions : null;
      const ucpExt = exts ? exts.ucp : undefined;
      if (ucpExt === undefined) {
        if (scope === 'both') {
          add(papChecks, 'P5', 'fail', 'extensions.ucp', M.p5MissingDual, 'Add "extensions": { "ucp": [{ "version": "1" }] }.');
        } else {
          add(papChecks, 'P5', 'info', 'extensions.ucp', M.p5Skip);
        }
      } else if (!Array.isArray(ucpExt)) {
        add(papChecks, 'P5', 'fail', 'extensions.ucp', M.p5NotArray, 'Replace with "extensions": { "ucp": [{ "version": "1" }] }.');
      } else {
        const hasValidV1 = ucpExt.some(item => isPlainObject(item) && item.version === '1');
        if (hasValidV1) {
          add(papChecks, 'P5', 'pass', 'extensions.ucp', M.p5Ok);
        } else {
          add(papChecks, 'P5', 'fail', 'extensions.ucp', M.p5BadVer, 'Use string "1": [{ "version": "1" }].');
        }
      }

      // P6: auth.scopes
      const auth = papObj.auth;
      if (auth === undefined || (isPlainObject(auth) && auth.scopes === undefined)) {
        add(papChecks, 'P6', 'warn', 'auth.scopes', M.p6Warn, 'Add "auth": { "scopes": { "orders:read": "Read my order status" } }.');
      } else if (!isPlainObject(auth) || !isPlainObject(auth.scopes)) {
        add(papChecks, 'P6', 'fail', 'auth.scopes', M.p6Fail, 'Use an object map: { "orders:read": "Read my order status" }.');
      } else {
        const entries = Object.entries(auth.scopes);
        const allStrings = entries.length > 0 && entries.every(([k, v]) => k.trim().length > 0 && typeof v === 'string' && v.trim().length > 0);
        if (!allStrings) {
          add(papChecks, 'P6', 'fail', 'auth.scopes', M.p6Fail, 'Map each scope name to a non-empty description string.');
        } else {
          const hasOrderScope = entries.some(([k]) => /^orders(?::|$)/.test(k));
          add(papChecks, 'P6', hasOrderScope ? 'pass' : 'info', 'auth.scopes', hasOrderScope ? M.p6Ok : M.p6Generic);
        }
      }

      // P7: secret scan (PAP)
      const papSecrets = scanSecrets(papObj, 'poppy');
      if (papSecrets.length === 0) {
        add(papChecks, 'P7', 'pass', 'Public secret-leak audit (PAP)', M.p7Ok);
      } else {
        add(papChecks, 'P7', 'fail', 'Public secret-leak audit (PAP)', M.p7Fail + papSecrets.join(', '), 'Remove secrets immediately and rotate any leaked credentials.');
      }
    }
  }

  // --- UCP Checks (U1 - U7) ---
  if (scope === 'both' || scope === 'ucp') {
    if (!ucpText.trim()) {
      add(ucpChecks, 'U1', 'fail', '/.well-known/ucp syntax', M.u1Fail + 'empty input', 'Provide valid /.well-known/ucp JSON.');
    } else if (byteLength(ucpText) > MAX_BYTES) {
      add(ucpChecks, 'U1', 'fail', '/.well-known/ucp size', M.u1Fail + '> 256 KB', 'Keep discovery manifest compact (under 256 KB).');
    } else {
      try {
        const parsed = JSON.parse(ucpText);
        if (!isPlainObject(parsed) || !isPlainObject(parsed.ucp)) {
          add(ucpChecks, 'U1', 'fail', '/.well-known/ucp root', M.u1Fail + 'missing top-level "ucp" object');
        } else {
          ucpDoc = parsed;
          ucpRoot = parsed.ucp;
          add(ucpChecks, 'U1', 'pass', '/.well-known/ucp syntax', M.u1Ok);
        }
      } catch (err) {
        add(ucpChecks, 'U1', 'fail', '/.well-known/ucp syntax', M.u1Fail + (err && err.message ? err.message : 'invalid JSON'));
      }
    }

    if (ucpRoot) {
      // Secret scan on UCP too
      const ucpSecrets = scanSecrets(ucpDoc, 'ucp');
      if (ucpSecrets.length > 0) {
        add(ucpChecks, 'P7-UCP', 'fail', 'Public secret-leak audit (UCP)', M.p7Fail + ucpSecrets.join(', '), 'Remove secrets from /.well-known/ucp and rotate leaked credentials.');
      }

      // U2: ucp.version valid ISO calendar date
      const ver = ucpRoot.version;
      const verValid = isValidIsoDate(ver);
      if (!verValid) {
        add(ucpChecks, 'U2', 'fail', 'ucp.version', M.u2Fail, `Set "version": "${RECOMMENDED_UCP_VERSION}".`);
      } else if (ver < RECOMMENDED_UCP_VERSION) {
        add(ucpChecks, 'U2', 'warn', 'ucp.version', M.u2Warn, `Upgrade to "${RECOMMENDED_UCP_VERSION}".`);
      } else {
        add(ucpChecks, 'U2', 'pass', 'ucp.version', M.u2Ok);
      }

      // U3: services["dev.ucp.shopping"] REST entries
      const services = isPlainObject(ucpRoot.services) ? ucpRoot.services : null;
      const shopping = services && Array.isArray(services['dev.ucp.shopping']) ? services['dev.ucp.shopping'] : null;
      const restEntries = shopping ? shopping.filter(s => isPlainObject(s) && s.transport === 'rest') : [];
      if (restEntries.length > 0) {
        add(ucpChecks, 'U3', 'pass', 'dev.ucp.shopping REST binding', M.u3Ok);
      } else {
        add(ucpChecks, 'U3', 'fail', 'dev.ucp.shopping REST binding', M.u3Fail, 'Add a transport: "rest" object under ucp.services["dev.ucp.shopping"].');
      }

      const alignedRest = restEntries.find(s => verValid && s.version === ver);
      const primaryRest = alignedRest || restEntries[0] || null;

      // U4: REST endpoint HTTPS boundary
      if (primaryRest) {
        const ep = parseHttpsEndpoint(primaryRest.endpoint);
        if (!ep.ok) {
          add(ucpChecks, 'U4', 'fail', 'REST endpoint HTTPS', M.u4Fail, 'Use a clean public https://<your-domain>/ucp/v1 endpoint.');
        } else {
          resolvedRestEndpoint = ep;
          if (ep.hasTrailingSlash) {
            add(ucpChecks, 'U4', 'warn', 'REST endpoint HTTPS', M.u4Slash, `Use "${ep.cleanUrl}" without trailing slash.`);
          } else {
            add(ucpChecks, 'U4', 'pass', 'REST endpoint HTTPS', M.u4Ok);
          }
        }
      } else {
        add(ucpChecks, 'U4', 'fail', 'REST endpoint HTTPS', M.u4Fail);
      }

      // U5: REST service version alignment & spec/schema HTTPS links
      if (alignedRest) {
        const specOk = isHttpsUrl(alignedRest.spec);
        const schemaOk = isHttpsUrl(alignedRest.schema);
        if (specOk && schemaOk) {
          add(ucpChecks, 'U5', 'pass', 'Service version & spec/schema', M.u5Ok);
        } else {
          add(ucpChecks, 'U5', 'warn', 'Service version & spec/schema', M.u5WarnMeta, 'Add HTTPS "spec" and "schema" URLs to the REST service entry.');
        }
      } else {
        add(ucpChecks, 'U5', 'fail', 'Service version & spec/schema', M.u5Fail, `Set REST service "version" to match ucp.version ("${verValid ? ver : RECOMMENDED_UCP_VERSION}").`);
      }

      // U6: ucp.capabilities object-array map
      const caps = ucpRoot.capabilities;
      if (!isPlainObject(caps)) {
        add(ucpChecks, 'U6', 'fail', 'ucp.capabilities', M.u6Fail, 'Use an object map: { "dev.ucp.shopping.catalog.search": [{ "version": "2026-08-25", ... }] }.');
      } else {
        const searchArr = caps['dev.ucp.shopping.catalog.search'];
        const searchOk = Array.isArray(searchArr) && searchArr.some(c => isPlainObject(c) && (verValid ? c.version === ver : isValidIsoDate(c.version)));
        const malformedKeys = [];
        for (const [capKey, capVal] of Object.entries(caps)) {
          const validArr = Array.isArray(capVal) && capVal.length > 0 && capVal.every(c => isPlainObject(c) && isValidIsoDate(c.version));
          if (!validArr) malformedKeys.push(capKey);
        }
        if (!searchOk) {
          add(ucpChecks, 'U6', 'fail', 'ucp.capabilities', M.u6Fail, 'Declare "dev.ucp.shopping.catalog.search" as a non-empty array with matching version.');
        } else if (malformedKeys.length > 0) {
          add(ucpChecks, 'U6', 'fail', 'ucp.capabilities', M.u6BadEntry + malformedKeys.join(', '), 'Ensure every capability key maps to a non-empty array of objects with valid YYYY-MM-DD version.');
        } else if (Object.keys(caps).length === 1) {
          add(ucpChecks, 'U6', 'pass', 'ucp.capabilities', M.u6Ok + ' ' + M.u6WarnExtend);
        } else {
          add(ucpChecks, 'U6', 'pass', 'ucp.capabilities', M.u6Ok);
        }
      }

      // U7: payment_handlers type & PCI boundary
      const ph = ucpRoot.payment_handlers;
      if (ph === undefined) {
        add(ucpChecks, 'U7', 'info', 'payment_handlers (PCI boundary)', M.u7Omitted);
      } else if (!isPlainObject(ph)) {
        add(ucpChecks, 'U7', 'fail', 'payment_handlers (PCI boundary)', M.u7Fail, 'Set "payment_handlers": {} for PCI-isolated hosted PSP checkout.');
      } else if (Object.keys(ph).length === 0) {
        add(ucpChecks, 'U7', 'pass', 'payment_handlers (PCI boundary)', M.u7Ok);
      } else {
        add(ucpChecks, 'U7', 'warn', 'payment_handlers (PCI boundary)', M.u7WarnCustom);
      }
    }
  }

  // --- Cross-Protocol Checks (X1 - X2) ---
  let wireSummary = null;
  if (scope === 'both') {
    if (papDomain && resolvedRestEndpoint) {
      const epHost = resolvedRestEndpoint.host;
      const domainMatch = epHost === papDomain || epHost.endsWith('.' + papDomain);
      if (domainMatch) {
        add(crossChecks, 'X1', 'pass', 'Cross-file domain alignment', M.x1Ok);
      } else {
        add(crossChecks, 'X1', 'warn', 'Cross-file domain alignment', M.x1Warn, `Serve UCP REST under "${papDomain}" or a verified subdomain.`);
      }
    } else {
      add(crossChecks, 'X1', 'info', 'Cross-file domain alignment', M.x1Skip);
    }

    if (resolvedRestEndpoint) {
      const searchUrl = `${resolvedRestEndpoint.cleanUrl}/catalog/search`;
      wireSummary = {
        catalogSearch: `POST ${searchUrl}`,
        headers: [
          'Poppy-Version: 1.0',
          'Poppy-Session: <signed-session-jwt>',
          'Poppy-Extensions: ucp=1',
          'UCP-Agent: profile="https://agent.example/profile"',
          'Content-Type: application/json',
        ],
      };
      add(crossChecks, 'X2', 'pass', 'Catalog search wire preview', M.x2Ok);
    } else {
      add(crossChecks, 'X2', 'info', 'Catalog search wire preview', M.x2Skip);
    }
  } else if (scope === 'ucp' && resolvedRestEndpoint) {
    wireSummary = {
      catalogSearch: `POST ${resolvedRestEndpoint.cleanUrl}/catalog/search`,
      headers: [
        'UCP-Agent: profile="https://agent.example/profile"',
        'Content-Type: application/json',
      ],
    };
  }

  const all = [...papChecks, ...ucpChecks, ...crossChecks];
  const counts = { pass: 0, warn: 0, fail: 0, info: 0 };
  all.forEach(item => { counts[item.status] += 1; });

  let score = 100;
  if (counts.fail > 0) {
    const scoredCount = Math.max(1, counts.pass + counts.warn + counts.fail);
    score = Math.max(0, Math.min(79, Math.round(((counts.pass + counts.warn * 0.5) / scoredCount) * 100)));
  } else if (counts.warn > 0) {
    score = Math.max(80, 100 - counts.warn * 6);
  }

  const verdict = counts.fail > 0 ? 'fail' : counts.warn > 0 ? 'warn' : 'pass';
  return { scope, targetHost, verdict, score, counts, papChecks, ucpChecks, crossChecks, wireSummary };
}

export function buildMarkdownReport(result, labels = {}) {
  const lines = [
    labels.reportTitle || '# Frontvia UCP & PAP 1.0 Validation Report',
    '',
    `- **Score**: ${result.score} / 100`,
    `- **Summary**: PASS ${result.counts.pass} | WARN ${result.counts.warn} | FAIL ${result.counts.fail} | INFO ${result.counts.info}`,
  ];
  if (result.targetHost) lines.push(`- **Target Domain**: \`${result.targetHost}\``);
  if (result.wireSummary) lines.push(`- **Resolved Catalog Search**: \`${result.wireSummary.catalogSearch}\``);
  lines.push('');

  const dumpGroup = (heading, items) => {
    if (!items.length) return;
    lines.push(`## ${heading}`, '');
    items.forEach(item => {
      lines.push(`- **[${item.status.toUpperCase()}] ${item.id} (${item.title})**: ${item.detail}`);
      if (item.fix) lines.push(`  - ${labels.fixPrefix || 'Fix: '}${item.fix}`);
    });
    lines.push('');
  };

  dumpGroup(labels.groupPap || 'PAP 1.0 Checks', result.papChecks);
  dumpGroup(labels.groupUcp || 'UCP 2026-08-25 Checks', result.ucpChecks);
  dumpGroup(labels.groupCross || 'Dual-Protocol Alignment', result.crossChecks);
  return lines.join('\n').trim() + '\n';
}

async function fetchJsonWithTimeout(url, expectedHost) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
  const start = performance.now();
  try {
    const resp = await fetch(url, {
      method: 'GET',
      redirect: 'follow',
      headers: {
        Accept: 'application/json',
        'User-Agent': 'Frontvia-UCP-PAP-Validator/0.1 (+https://frontvia.com/tools/ai-commerce-checker/)',
      },
      signal: controller.signal,
    });
    const elapsedMs = Math.round(performance.now() - start);
    const text = await resp.text();
    if (byteLength(text) > MAX_BYTES) {
      return { ok: false, kind: 'too_large', status: resp.status, elapsedMs, text: '' };
    }
    let redirectedCrossHost = false;
    if (expectedHost && resp.url) {
      try {
        redirectedCrossHost = new URL(resp.url).hostname.toLowerCase() !== expectedHost;
      } catch {
        redirectedCrossHost = false;
      }
    }
    return {
      ok: resp.ok,
      kind: resp.ok ? 'ok' : 'http_error',
      status: resp.status,
      contentType: resp.headers.get('content-type') || '',
      elapsedMs,
      redirectedCrossHost,
      text,
    };
  } catch (err) {
    return {
      ok: false,
      kind: err && err.name === 'AbortError' ? 'timeout' : 'network_error',
      status: 0,
      elapsedMs: Math.round(performance.now() - start),
      error: err && err.message ? err.message : 'network error',
      text: '',
    };
  } finally {
    clearTimeout(timer);
  }
}

export async function fetchWellKnownManifests(rawDomain, scope = 'both') {
  const host = normalizePublicDomain(rawDomain);
  if (!host) {
    throw new Error(`Invalid public merchant domain: "${rawDomain}"`);
  }
  const tasks = [];
  const wantPap = scope === 'both' || scope === 'pap';
  const wantUcp = scope === 'both' || scope === 'ucp';

  tasks.push(wantPap ? fetchJsonWithTimeout(`https://${host}/.well-known/poppy.json`, host) : Promise.resolve(null));
  tasks.push(wantUcp ? fetchJsonWithTimeout(`https://${host}/.well-known/ucp`, host) : Promise.resolve(null));

  const [poppyResp, ucpResp] = await Promise.all(tasks);
  return { host, poppyResp, ucpResp };
}

function formatTextReport(result, metaLines = []) {
  const lines = [];
  lines.push('Frontvia UCP (2026-08-25) & PAP 1.0 Validator');
  lines.push('=============================================');
  lines.push(`Verdict : ${result.verdict.toUpperCase()} (${result.score}/100)`);
  lines.push(`Counts  : PASS ${result.counts.pass} | WARN ${result.counts.warn} | FAIL ${result.counts.fail} | INFO ${result.counts.info}`);
  if (result.targetHost) lines.push(`Domain  : ${result.targetHost}`);
  metaLines.forEach(line => lines.push(line));
  if (result.wireSummary) {
    lines.push(`Route   : ${result.wireSummary.catalogSearch}`);
  }
  lines.push('');

  const printGroup = (heading, items) => {
    if (!items.length) return;
    lines.push(`[${heading}]`);
    for (const item of items) {
      const badge = item.status.toUpperCase().padEnd(4, ' ');
      lines.push(`  ${badge}  ${item.id.padEnd(6, ' ')}  ${item.title}: ${item.detail}`);
      if (item.fix) {
        lines.push(`        Fix: ${item.fix}`);
      }
    }
    lines.push('');
  };

  printGroup('PAP 1.0 Checks (P1-P7)', result.papChecks);
  printGroup('UCP 2026-08-25 Checks (U1-U7)', result.ucpChecks);
  printGroup('Cross-Protocol Alignment (X1-X2)', result.crossChecks);
  return lines.join('\n').trimEnd() + '\n';
}

function collectJsonFiles(rootDir) {
  const results = [];
  const skipDirs = new Set(['.git', 'node_modules']);

  function walk(current) {
    const entries = fs.readdirSync(current, { withFileTypes: true });
    for (const entry of entries) {
      if (entry.isDirectory()) {
        if (!skipDirs.has(entry.name)) {
          walk(path.join(current, entry.name));
        }
      } else if (entry.isFile() && entry.name.endsWith('.json')) {
        results.push(path.join(current, entry.name));
      }
    }
  }

  walk(rootDir);
  return results.sort();
}

function runSelfTest(repoRoot) {
  const summary = [];

  // 1. Built-in valid sample must score 100/100 with 16/16 PASS.
  const valid = makeValidSamples();
  const validRes = validateManifests({
    scope: 'both',
    poppyText: valid.poppy,
    ucpText: valid.ucp,
    expectedDomain: valid.domain,
  });
  assert.equal(validRes.verdict, 'pass', 'Built-in valid sample must pass');
  assert.equal(validRes.score, 100, 'Built-in valid sample must score 100');
  assert.equal(validRes.counts.pass, 16, 'Built-in valid sample must pass all 16 checks');
  assert.equal(validRes.counts.fail, 0, 'Built-in valid sample must have 0 FAIL');
  assert.equal(validRes.counts.warn, 0, 'Built-in valid sample must have 0 WARN');
  assert.equal(validRes.counts.info, 0, 'Built-in valid sample must have 0 INFO');
  summary.push('PASS  self-test/valid-sample        16/16 PASS (100/100)');

  // 2. Repository well-known/ files must score 100/100 with 16/16 PASS.
  const poppyPath = path.join(repoRoot, 'well-known', 'poppy.json');
  const ucpPath = path.join(repoRoot, 'well-known', 'ucp.json');
  const repoRes = validateManifests({
    scope: 'both',
    poppyText: fs.readFileSync(poppyPath, 'utf8'),
    ucpText: fs.readFileSync(ucpPath, 'utf8'),
    expectedDomain: 'merchant.example.com',
  });
  assert.equal(repoRes.verdict, 'pass', 'well-known/ manifests must pass');
  assert.equal(repoRes.score, 100, 'well-known/ manifests must score 100');
  assert.equal(repoRes.counts.pass, 16, 'well-known/ manifests must pass all 16 checks');
  assert.equal(repoRes.counts.fail, 0, 'well-known/ manifests must have 0 FAIL');
  assert.equal(repoRes.counts.warn, 0, 'well-known/ manifests must have 0 WARN');
  summary.push('PASS  self-test/repo-well-known     16/16 PASS (100/100)');

  // 3. Broken samples must accurately catch all expected FAIL rules.
  const broken = makeBrokenSamples();
  const brokenRes = validateManifests({
    scope: 'both',
    poppyText: broken.poppy,
    ucpText: broken.ucp,
    expectedDomain: broken.domain,
  });
  const actualFails = [
    ...brokenRes.papChecks,
    ...brokenRes.ucpChecks,
    ...brokenRes.crossChecks,
  ]
    .filter(item => item.status === 'fail')
    .map(item => item.id)
    .sort();
  const expectedFails = ['P2', 'P3', 'P4', 'P5', 'P6', 'P7', 'U2', 'U4', 'U5', 'U6', 'U7'];
  assert.equal(brokenRes.verdict, 'fail', 'Broken sample must return verdict=fail');
  assert.ok(brokenRes.score <= 79, 'Broken sample score must be capped <= 79');
  assert.deepEqual(actualFails, expectedFails, 'Broken sample must trigger exact expected FAIL set');
  summary.push(`PASS  self-test/broken-sample       caught all ${expectedFails.length} expected FAIL rules (${expectedFails.join(', ')})`);

  // 4. Edge-case coverage for remaining rules (P1, U1, U3, P7-UCP, X1 warn).
  const syntaxRes = validateManifests({ scope: 'both', poppyText: '{bad', ucpText: '{}', expectedDomain: 'merchant.example.com' });
  assert.equal(syntaxRes.papChecks[0].id, 'P1');
  assert.equal(syntaxRes.papChecks[0].status, 'fail');
  assert.equal(syntaxRes.ucpChecks[0].id, 'U1');
  assert.equal(syntaxRes.ucpChecks[0].status, 'fail');

  const noRestUcp = JSON.parse(valid.ucp);
  noRestUcp.ucp.services['dev.ucp.shopping'] = [{ version: RECOMMENDED_UCP_VERSION, transport: 'mcp', endpoint: 'https://merchant.example.com/mcp' }];
  noRestUcp.ucp.api_key = 'sk_test_leak_check_0001';
  const edgeUcpRes = validateManifests({ scope: 'ucp', ucpText: JSON.stringify(noRestUcp) });
  const edgeFailIds = edgeUcpRes.ucpChecks.filter(c => c.status === 'fail').map(c => c.id);
  assert.ok(edgeFailIds.includes('U3'), 'Missing REST transport must fail U3');
  assert.ok(edgeFailIds.includes('P7-UCP'), 'Secret inside UCP manifest must fail P7-UCP');

  const crossHostUcp = JSON.parse(valid.ucp);
  crossHostUcp.ucp.services['dev.ucp.shopping'][0].endpoint = 'https://other-host.example.org/ucp/v1';
  const crossRes = validateManifests({
    scope: 'both',
    poppyText: valid.poppy,
    ucpText: JSON.stringify(crossHostUcp),
    expectedDomain: 'merchant.example.com',
  });
  const x1 = crossRes.crossChecks.find(c => c.id === 'X1');
  assert.equal(x1.status, 'warn', 'Cross-domain UCP endpoint must warn on X1');
  assert.equal(crossRes.verdict, 'warn');
  summary.push('PASS  self-test/edge-rules          verified P1, U1, U3, P7-UCP, and X1 warn');

  // 5. Validate syntax and secret hygiene across every JSON file in the repository.
  const jsonFiles = collectJsonFiles(repoRoot);
  assert.ok(jsonFiles.length >= 5, 'Expected repository JSON files to exist');
  for (const filePath of jsonFiles) {
    const raw = fs.readFileSync(filePath, 'utf8');
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch (err) {
      throw new Error(`Invalid JSON in ${path.relative(repoRoot, filePath)}: ${err.message}`);
    }
    const rel = path.relative(repoRoot, filePath);
    const leaked = scanSecrets(parsed, rel);
    assert.deepEqual(leaked, [], `Secret pattern detected in ${rel}: ${leaked.join(', ')}`);
  }
  summary.push(`PASS  self-test/repo-json-files     ${jsonFiles.length}/${jsonFiles.length} valid JSON files (0 secret leaks)`);

  process.stdout.write('Frontvia Validator Self-Test\n');
  process.stdout.write('============================\n');
  for (const line of summary) {
    process.stdout.write(line + '\n');
  }
}

function parseCliArgs(argv) {
  const args = {
    poppy: null,
    ucp: null,
    domain: '',
    scope: null,
    format: 'text',
    strict: false,
    selfTest: false,
    help: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === '--self-test') {
      args.selfTest = true;
    } else if (token === '--strict') {
      args.strict = true;
    } else if (token === '--help' || token === '-h') {
      args.help = true;
    } else if (token === '--poppy' && i + 1 < argv.length) {
      args.poppy = argv[++i];
    } else if (token === '--ucp' && i + 1 < argv.length) {
      args.ucp = argv[++i];
    } else if (token === '--domain' && i + 1 < argv.length) {
      args.domain = argv[++i];
    } else if (token === '--scope' && i + 1 < argv.length) {
      args.scope = argv[++i];
    } else if (token === '--format' && i + 1 < argv.length) {
      args.format = argv[++i];
    } else {
      throw new Error(`Unknown or incomplete argument: ${token}`);
    }
  }

  return args;
}

function printUsage() {
  process.stdout.write(`Usage:
  node scripts/validate.mjs --poppy <path> --ucp <path> [--domain <host>] [--format text|json|markdown] [--strict]
  node scripts/validate.mjs --domain <merchant-domain> [--scope both|pap|ucp] [--format text|json|markdown]
  node scripts/validate.mjs --self-test

Options:
  --poppy <file>     Path to local /.well-known/poppy.json file
  --ucp <file>       Path to local /.well-known/ucp JSON file
  --domain <host>    Expected merchant domain (fetches live /.well-known/* if no local files given)
  --scope <mode>     Validation scope: both | pap | ucp (auto-detected from flags if omitted)
  --format <fmt>     Output format: text | json | markdown (default: text)
  --strict           Exit with code 1 on warnings as well as failures
  --self-test        Run built-in valid/broken rule tests and verify all repository JSON files
  -h, --help         Show this help message
`);
}

async function main() {
  const args = parseCliArgs(process.argv.slice(2));

  if (args.help) {
    printUsage();
    return;
  }

  const scriptDir = path.dirname(fileURLToPath(import.meta.url));
  const repoRoot = path.resolve(scriptDir, '..');

  if (args.selfTest) {
    runSelfTest(repoRoot);
    return;
  }

  if (!['text', 'json', 'markdown'].includes(args.format)) {
    throw new Error(`Unsupported --format "${args.format}". Use text, json, or markdown.`);
  }

  let scope = args.scope;
  let poppyText = '';
  let ucpText = '';
  let expectedDomain = args.domain;
  const metaLines = [];

  if (args.poppy || args.ucp) {
    if (!scope) {
      scope = args.poppy && args.ucp ? 'both' : args.poppy ? 'pap' : 'ucp';
    }
    if (args.poppy) {
      poppyText = fs.readFileSync(path.resolve(args.poppy), 'utf8');
    }
    if (args.ucp) {
      ucpText = fs.readFileSync(path.resolve(args.ucp), 'utf8');
    }
  } else if (args.domain) {
    scope = scope || 'both';
    const fetched = await fetchWellKnownManifests(args.domain, scope);
    expectedDomain = fetched.host;
    if (fetched.poppyResp) {
      const r = fetched.poppyResp;
      metaLines.push(`Fetch   : /.well-known/poppy.json -> ${r.status ? `HTTP ${r.status}` : r.kind} (${r.elapsedMs}ms)${r.redirectedCrossHost ? ' [cross-host redirect]' : ''}`);
      poppyText = r.ok ? r.text : '';
    }
    if (fetched.ucpResp) {
      const r = fetched.ucpResp;
      metaLines.push(`Fetch   : /.well-known/ucp -> ${r.status ? `HTTP ${r.status}` : r.kind} (${r.elapsedMs}ms)${r.redirectedCrossHost ? ' [cross-host redirect]' : ''}`);
      ucpText = r.ok ? r.text : '';
    }
  } else {
    printUsage();
    process.exitCode = 2;
    return;
  }

  if (!['both', 'pap', 'ucp'].includes(scope)) {
    throw new Error(`Unsupported --scope "${scope}". Use both, pap, or ucp.`);
  }

  const result = validateManifests({
    scope,
    poppyText,
    ucpText,
    expectedDomain,
  });

  if (args.format === 'json') {
    process.stdout.write(JSON.stringify(result, null, 2) + '\n');
  } else if (args.format === 'markdown') {
    process.stdout.write(buildMarkdownReport(result));
  } else {
    process.stdout.write(formatTextReport(result, metaLines));
  }

  if (result.verdict === 'fail' || (args.strict && result.verdict === 'warn')) {
    process.exitCode = 1;
  }
}

const isEntrypoint = process.argv[1] &&
  pathToFileURL(fs.realpathSync(process.argv[1])).href === import.meta.url;

if (isEntrypoint) {
  main().catch(err => {
    process.stderr.write(`Error: ${err && err.message ? err.message : String(err)}\n`);
    process.exitCode = 1;
  });
}

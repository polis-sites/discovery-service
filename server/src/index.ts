/**
 * Polis Discovery Service - Fly.io Hono Server
 *
 * Routes the DS endpoints to core handlers via PostgresStorage adapter.
 */

import { Hono, Context, Next } from 'jsr:@hono/hono@4.13.8';

// Type the per-request context variables once, globally. Without this Hono's
// ContextVariableMap is empty, so every c.get('requestId')/c.set('requestId')
// is inferred as `never`. requestId is set by requestLoggerMiddleware and read
// by the structured loggers throughout this file and the middleware.
declare module 'jsr:@hono/hono@4.13.8' {
  interface ContextVariableMap {
    requestId: string;
  }
}

import { PostgresStorage } from './postgres-storage.ts';
import { securityHeadersMiddleware } from './middleware/security.ts';
import { corsMiddleware } from './middleware/cors.ts';
import { operatorAuth } from './middleware/operator.ts';
import { operatorKeyCheck } from './operator-key.ts';
import { parseBatchQuery, parseQueryTime } from './query-input.ts';
import { bodyProblem, BodyTooLargeError, readBodyText } from './request-body.ts';
import { guardAdmin } from './admin-gate.ts';
import { createAdminAuditLogger } from './admin-audit.ts';
import {
  buildHistoryDocument,
  type DSKeyHistoryDocument,
  reconcileAtBoot,
  stageHandover,
} from '../../core/ds_key_history.ts';
import { logLine, domainForLog, requestLoggerMiddleware } from './middleware/logger.ts';
import { loadConfigFromEnv } from './env-config.ts';
import { loadClientKeyer, type ClientKeyer } from './client-key.ts';
import { setValidationConfig, evictWellKnownCache, getWellKnownCacheStats, resetWellKnownCacheStats, setPerfCallback, setLogCallback } from '../../core/validation.ts';

// Core handlers
import {
  registerSite,
  unregisterSite,
  checkSite,
  listSites,
  type SiteRegisterInput,
  type SiteUnregisterInput,
} from '../../core/handlers/sites.ts';
import { getDomainKeyHistory, rotateKey } from '../../core/handlers/keys.ts';
import { announceBranch } from '../../core/handlers/branch.ts';
import {
  registerContent,
  unregisterContent,
  unpublishContent,
  checkContent,
  queryContent,
} from '../../core/handlers/content.ts';
import { getCommentCounts } from '../../core/handlers/counts.ts';
import { getLatestComments } from '../../core/handlers/latest.ts';
import { getProjections } from '../../core/handlers/projections.ts';
import { getFollowedTargets } from '../../core/handlers/followed.ts';
import {
  updateRelationship,
  queryRelationships,
  type RelationshipUpdateInput,
} from '../../core/handlers/relationships.ts';
import {
  queryStream,
  queryStreamBatch,
  queryStreamUnified,
  publishToStream,
  streamEventTimestamp,
  getStreamHealth,
  pqlToStreamQueryFilters,
  isPQLMapError,
} from '../../core/handlers/stream.ts';
import { composePQL, explainPQL, parsePQLPathWithReason, sentenceOfPath } from '../../core/pql.ts';
import type {
  StreamBatchRequest,
  StreamQueryFilters,
  ContentRegisterPayload,
  ContentUnregisterPayload,
  KeyRotatePayload,
  SiteBranchedPayload,
  StreamPublishPayload,
} from '../../core/types.ts';
import { setDefaultLogger, setDSPolicies, invalidateDSPolicies } from '../../core/stream.ts';
import { loadListingFilter, parseListingParam } from '../../core/listing.ts';
import { setWakeLogger, setWakeEnabled, cleanupWakeRateLimits } from '../../core/wake.ts';
import { getDSDefaultPolicies } from '../../core/policy.ts';
import { adminRoutes } from './admin-routes.ts';
import { healthRoutes, parseBuildInfo, type BuildInfo } from './health.ts';
import { readyRoutes } from './ready.ts';
import { WritePause } from './write-pause.ts';

import { authenticateGetRequest, getClientIP, parseStreamSince } from '../../core/validation.ts';
import { signResponse } from '../../core/response_signing.ts';
import { witnessSigner } from '../../core/witness.ts';
import { errBody } from '../../core/error_response.ts';
import type { AuthContext } from '../../core/types.ts';

// ============================================================================
// APP SETUP
// ============================================================================

const app = new Hono();

// Canonical error-response shape: { error: <message string>, code?: <machine
// code> }. errBody (core/error_response.ts) is the single body constructor;
// jsonErr wraps it with a status. Route ALL errors through jsonErr so the shape
// can't drift back to the object form that broke the Go client (see the module
// doc + error_response_test.ts).
function jsonErr(c: Context, status: number, message: string, code?: string) {
  return c.json(errBody(message, code), status as 400);
}

// Global error handler — catch unhandled exceptions and return structured JSON
app.onError((err, c) => {
  logAction('system', 'unhandled_error', { path: new URL(c.req.url).pathname }, 'error', String(err), c.get('requestId'));
  return jsonErr(c, 500, 'Internal server error', 'INTERNAL_ERROR');
});

const DATABASE_URL = Deno.env.get('DATABASE_URL');
if (!DATABASE_URL) {
  console.error('DATABASE_URL environment variable is required');
  Deno.exit(1);
}

const storage = new PostgresStorage(DATABASE_URL);

// Run schema migration on startup (idempotent — safe on every boot)
const schemaPath = new URL('../../schema/postgres.sql', import.meta.url).pathname;
await storage.migrate(schemaPath);
console.log('Schema migration complete');

const startedAt = Date.now();

// Seed current DS key into admin_ds_keys (idempotent)
{
  const dsKeyId = Deno.env.get('DISCOVERY_SERVICE_KEY_ID') || 'ds-primary';
  const dsPublicKey = Deno.env.get('DISCOVERY_SERVICE_PUBLIC_KEY') || '';
  if (dsPublicKey) {
    try {
      await storage.insertDSKey(dsKeyId, dsPublicKey);
      console.log(`DS key seeded: ${dsKeyId}`);
    } catch (err) {
      console.error(`Failed to seed DS key: ${err}`);
    }
  }
}

const DS_PRIVATE_KEY = Deno.env.get('DS_PRIVATE_KEY');
if (!DS_PRIVATE_KEY) {
  console.error('DS_PRIVATE_KEY environment variable is required');
  Deno.exit(1);
}
const DS_PUBLIC_URL = Deno.env.get('DS_PUBLIC_URL');
if (!DS_PUBLIC_URL) {
  console.error('DS_PUBLIC_URL environment variable is required');
  Deno.exit(1);
}
const DS_KEY_ID = Deno.env.get('DISCOVERY_SERVICE_KEY_ID') || 'ds-primary';

// The per-client rate limits key on a salted hash of the address, never the
// address (client-key.ts says why). ⛔ Without the secret the DS does not start.
let clientKey: ClientKeyer;
try {
  clientKey = loadClientKeyer(Deno.env.get('DS_CLIENT_HASH_SECRET'));
} catch (err) {
  console.error(err instanceof Error ? err.message : String(err));
  Deno.exit(1);
}

// What this DS was built from, for /health (health.ts says why). A malformed
// stamp stops the boot rather than publishing something nobody can check.
let BUILD: BuildInfo;
try {
  BUILD = parseBuildInfo(Deno.env.get('DS_BUILD_VERSION'), Deno.env.get('DS_SOURCE_TREES'));
} catch (err) {
  console.error(err instanceof Error ? err.message : String(err));
  Deno.exit(1);
}

// The DS's own key history (core/ds_key_history.ts): genesis at the first boot,
// a staged handover published once the DS runs the key it names. Computed once
// here, because the published history changes only at a boot.
let DS_KEY_HISTORY: DSKeyHistoryDocument | null = null;
{
  const dsPublicKey = Deno.env.get('DISCOVERY_SERVICE_PUBLIC_KEY') || '';
  if (dsPublicKey) {
    try {
      const genesisValidFrom = (await storage.getDSKeyCreatedAt(DS_KEY_ID)) ?? new Date().toISOString();
      const out = await reconcileAtBoot(storage, { keyId: DS_KEY_ID, publicKey: dsPublicKey, genesisValidFrom });
      if (out.outcome === 'head-mismatch') {
        console.error(JSON.stringify({
          ts: new Date().toISOString(), source: 'system', action: 'ds_key_history_head_mismatch',
          running_key_id: DS_KEY_ID, head_key_id: out.head_key_id, epoch: out.epoch,
          detail: 'the DS runs a key its published history does not name; rotate with a handover (POST /v1/admin/ds-keys/handover)',
        }));
      } else {
        console.log(`DS key history: ${out.outcome} (epoch ${out.epoch})`);
      }
      DS_KEY_HISTORY = buildHistoryDocument(await storage.listDSKeyHistory());
    } catch (err) {
      console.error(`Failed to reconcile DS key history: ${err}`);
    }
  }
}

// Load operator config from DS_* env vars (fail fast on invalid values)
const dsConfig = loadConfigFromEnv();
setValidationConfig(dsConfig.sizeLimits, dsConfig.timeouts);

// Security headers (before CORS so headers are always set)
app.use('*', securityHeadersMiddleware);

// Global CORS
app.use('*', corsMiddleware);

// Request logging (structured JSON to stdout for Axiom)
app.use('*', requestLoggerMiddleware);

// Wire structured logger for stream event helpers (replaces console.error/warn)
setDefaultLogger((source, action, params, result, detail) => {
  logAction(source, action, params, result as 'success' | 'error', detail);
});

// Wire performance callback for slow operations (well-known fetch >500ms, sig verify >10ms)
setPerfCallback((label, durationMs, params) => {
  logAction('perf', label, { ...params, duration_ms: durationMs }, 'success');
});

// Wire structured log callback so core handlers can emit action logs (policy_eval, policy_fetch_failed)
setLogCallback((source, action, params, status) => {
  logAction(source, action, params, status as 'success' | 'error' | 'warning');
});

// Wire wake callback logger and optional killswitch
setWakeLogger((source, action, params, status) => {
  logAction(source, action, params, status as 'success' | 'error' | 'warning');
});
if (Deno.env.get('DS_WAKE_ENABLED') === 'false') {
  setWakeEnabled(false);
  logAction('system', 'wake_disabled', {}, 'success');
}

// Periodic cleanup of stale wake rate-limit entries
setInterval(() => cleanupWakeRateLimits(), 5 * 60 * 1000);

// Initialize DS operator policies from DB (fall back to defaults for first boot)
{
  try {
    const rows = await storage.getOperatorPolicies();
    if (rows.length > 0) {
      const policies = rows.map(r => ({ active: r.active, policy: r.policy }));
      setDSPolicies(policies);
      logAction('system', 'policies_loaded', { count: policies.length, source: 'database' }, 'success');
    } else {
      const defaults = getDSDefaultPolicies();
      setDSPolicies(defaults);
      logAction('system', 'policies_loaded', { count: defaults.length, source: 'defaults' }, 'success');
    }
  } catch (err) {
    // Fall back to defaults if DB read fails on startup
    const defaults = getDSDefaultPolicies();
    setDSPolicies(defaults);
    logAction('system', 'policies_load_error', { error: String(err) }, 'error');
  }
}

// Serve DS operator policies at /policies/rules.jsonl (live from DB)
app.get('/policies/rules.jsonl', async (c) => {
  try {
    const policies = await storage.getOperatorPolicies();
    const version = Deno.env.get('DS_VERSION') || '1.0.0';
    const lines = [
      JSON.stringify({ version: 1, generator: `polis-ds/${version}` }),
      ...policies.map(p => JSON.stringify({ active: p.active, policy: p.policy })),
    ];
    return new Response(lines.join('\n') + '\n', {
      headers: {
        'Content-Type': 'application/jsonl',
        'Cache-Control': 'public, max-age=300',
      },
    });
  } catch {
    return c.json({ error: 'Failed to load policies' }, 500);
  }
});

// The operator's write pause: ahead of the body, the rate limits and every route.
const writePause = new WritePause(storage, {
  failed: (err) => logAction('system', 'write_pause_unreadable', {}, 'error', String(err)),
});
{
  const state = await writePause.current();
  if (state.paused) logAction('system', 'writes_paused_at_start', { reason: state.reason, since: state.since }, 'warning');
}
app.use('*', writePause.middleware);

// Body size limit for all POST routes
app.use('*', async (c: Context, next: Next) => {
  if (c.req.method === 'POST') {
    const contentLength = parseInt(c.req.header('content-length') || '0', 10);
    if (contentLength > dsConfig.sizeLimits.postBodyMaxBytes) {
      logAction('security', 'payload_too_large', {
        path: new URL(c.req.url).pathname,
        content_length: contentLength,
      }, 'error', undefined, c.get('requestId'));
      return jsonErr(c, 413, `Request body exceeds ${dsConfig.sizeLimits.postBodyMaxBytes} byte limit`, 'PAYLOAD_TOO_LARGE');
    }
  }
  // Postgres can't store a NUL, and answers one with an error.
  if (/%00/.test(c.req.url)) return jsonErr(c, 400, 'The address may not contain a NUL character', 'INVALID_PAYLOAD');
  await next();
});

// ============================================================================
// HELPER: Safe body parsing
// ============================================================================

async function safeParseBody(
  c: Context,
): Promise<Record<string, unknown> | Response> {
  try {
    // Reject non-JSON content types
    const contentType = c.req.header('content-type') || '';
    if (!contentType.includes('application/json')) {
      return jsonErr(c, 415, 'Content-Type must be application/json', 'INVALID_CONTENT_TYPE');
    }
    // Counted while it is read: Content-Length can be missing or false.
    const text = await readBodyText(c.req.raw, dsConfig.sizeLimits.postBodyMaxBytes);
    const body = JSON.parse(text);
    const problem = bodyProblem(body, dsConfig.sizeLimits.signatureMaxLength);
    if (problem !== null) return jsonErr(c, 400, problem, 'INVALID_PAYLOAD');
    return body as Record<string, unknown>;
  } catch (err) {
    if (err instanceof BodyTooLargeError) {
      logAction('security', 'payload_too_large', {
        path: new URL(c.req.url).pathname,
        bytes_read: err.bytesRead,
      }, 'error', undefined, c.get('requestId'));
      return jsonErr(c, 413, `Request body exceeds ${dsConfig.sizeLimits.postBodyMaxBytes} byte limit`, 'PAYLOAD_TOO_LARGE');
    }
    return jsonErr(c, 400, 'Invalid JSON', 'INVALID_PAYLOAD');
  }
}

function isBody(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === 'object' && !(v instanceof Response);
}

function parseNonNegativeInt(value: string | undefined, defaultValue: number): number | null {
  const parsed = parseInt(value || String(defaultValue), 10);
  if (isNaN(parsed) || parsed < 0) return null;
  return parsed;
}


// ============================================================================
// HELPER: IP rate limiting
// ============================================================================

async function checkIPLimit(
  req: Request,
  endpoint: string,
  limit: number,
): Promise<Response | null> {
  // ⛔ Counted and logged under the hash, never the address (client-key.ts).
  const client = await clientKey(getClientIP(req));
  const result = await storage.checkRateLimit(client, endpoint, limit, 3600);
  if (!result.allowed) {
    logAction('rate_limit', endpoint, { client }, 'error', `retry_after=${result.retry_after_seconds}s`);
    return new Response(
      JSON.stringify(errBody(`Rate limit exceeded. Retry after ${result.retry_after_seconds}s`, 'RATE_LIMIT_EXCEEDED')),
      {
        status: 429,
        headers: {
          'Content-Type': 'application/json',
          'Retry-After': String(result.retry_after_seconds),
        },
      },
    );
  }
  return null;
}

// ============================================================================
// HELPER: Parse auth headers
// ============================================================================

async function parseAuth(req: Request): Promise<AuthContext | Response> {
  const domain = req.headers.get('X-Polis-Domain');
  const result = await authenticateGetRequest({
    domain,
    signature: req.headers.get('X-Polis-Signature'),
    timestamp: req.headers.get('X-Polis-Timestamp'),
  });

  if ('error' in result) {
    // Note: parseAuth doesn't have Context — requestId added at call sites where available
    logAction('auth', 'auth_failure', { domain: domainForLog(domain) ?? 'unknown', code: result.code }, 'error', result.error);
    return new Response(
      JSON.stringify(errBody(result.error, result.code)),
      { status: 401, headers: { 'Content-Type': 'application/json' } },
    );
  }

  return {
    authenticated: result.authenticated,
    domain: result.domain,
  };
}

function isResponse(v: unknown): v is Response {
  return v instanceof Response;
}

// ============================================================================
// DS IDENTITY
// ============================================================================

app.get('/.well-known/polis', (c) => {
  return c.json({
    public_key: Deno.env.get('DISCOVERY_SERVICE_PUBLIC_KEY') || '',
    key_id: DS_KEY_ID,
    signing_algorithm: 'ed25519-ssh',
    ...(DS_KEY_HISTORY ? { public_key_history: DS_KEY_HISTORY } : {}),
  });
});

// ============================================================================
// SITE ENDPOINTS
// ============================================================================

app.post('/v1/sites', async (c) => {
  const rateLimited = await checkIPLimit(c.req.raw, 'write-preauth', dsConfig.ipRateLimits.writePreauth);
  if (rateLimited) return rateLimited;
  const bodyOrError = await safeParseBody(c);
  if (!isBody(bodyOrError)) return bodyOrError as Response;
  const body = bodyOrError as unknown as SiteRegisterInput;
  const domain = loggedDomain(body.domain);
  const result = await registerSite(storage, body, DS_PRIVATE_KEY, DS_PUBLIC_URL, dsConfig.domainRateLimits, DS_KEY_ID);
  if ('error' in result) {
    logAction('api', 'site_register', { domain, signed_form: signedForm(body) }, 'error', result.error, c.get('requestId'));
    return c.json({ error: result.error }, result.status as 400);
  }
  logAction('api', 'site_register', { domain, signed_form: signedForm(body) }, 'success', undefined, c.get('requestId'));
  return c.json(result, 201);
});

/** A domain from a request body as a log line may carry it: the sender chose it. */
function loggedDomain(domain: unknown): string | undefined {
  return typeof domain === 'string' ? domainForLog(domain) : undefined;
}

/** Which form a registration was signed in. The older one is refused once nothing sends it. */
function signedForm(body: { timestamp?: string }): 'timed' | 'untimed' {
  return body.timestamp === undefined ? 'untimed' : 'timed';
}

app.post('/v1/sites/unregister', async (c) => {
  const rateLimited = await checkIPLimit(c.req.raw, 'write-preauth', dsConfig.ipRateLimits.writePreauth);
  if (rateLimited) return rateLimited;
  const bodyOrError = await safeParseBody(c);
  if (!isBody(bodyOrError)) return bodyOrError as Response;
  const body = bodyOrError as unknown as SiteUnregisterInput;
  const domain = loggedDomain(body.domain);
  const result = await unregisterSite(storage, body, dsConfig.domainRateLimits);
  if ('error' in result) {
    logAction('api', 'site_unregister', { domain }, 'error', result.error, c.get('requestId'));
    return c.json({ error: result.error }, result.status as 400);
  }
  logAction('api', 'site_unregister', { domain }, 'success', undefined, c.get('requestId'));
  return c.json(result);
});

app.get('/v1/sites/check', async (c) => {
  const rateLimited = await checkIPLimit(c.req.raw, 'sites-check', dsConfig.ipRateLimits.sitesCheck);
  if (rateLimited) return rateLimited;
  const domain = c.req.query('domain');
  if (!domain) {
    return jsonErr(c, 400, 'domain query parameter required', 'INVALID_PAYLOAD');
  }
  const result = await checkSite(storage, domain);
  const sig = await signResponse(result as unknown as Record<string, unknown>, DS_PRIVATE_KEY, DS_KEY_ID);
  return c.json({ ...result, ...sig });
});

// Paginated site directory listing. Read-only,
// unauthenticated; the underlying view excludes the email column so
// responses can't leak operator emails. Answers
// "all profiles from all polis" in polis's web app (which asks through
// /api/profiles).
app.get('/v1/sites/list', async (c) => {
  const rateLimited = await checkIPLimit(c.req.raw, 'sites-list', dsConfig.ipRateLimits.sitesList);
  if (rateLimited) return rateLimited;
  const result = await listSites(storage, {
    sort: c.req.query('sort'),
    limit: c.req.query('limit'),
    cursor: c.req.query('cursor'),
    search: c.req.query('search'),
    listing: c.req.query('listing'),
  });
  if ('error' in result) {
    return c.json({ error: result.error }, result.status as 400);
  }
  return c.json(result);
});

// A destination announcing it branched from a source (pub.polis.site.branched).
// Optional, and it changes nothing of the source's; see core/handlers/branch.ts.
app.post('/v1/sites/branched', async (c) => {
  const rateLimited = await checkIPLimit(c.req.raw, 'write-preauth', dsConfig.ipRateLimits.writePreauth);
  if (rateLimited) return rateLimited;
  const bodyOrError = await safeParseBody(c);
  if (!isBody(bodyOrError)) return bodyOrError as Response;
  const body = bodyOrError as unknown as SiteBranchedPayload;
  const domain = loggedDomain(body.domain);
  const result = await announceBranch(
    storage, body, dsConfig.domainRateLimits, undefined,
    witnessSigner(DS_PRIVATE_KEY, DS_KEY_ID, DS_PUBLIC_URL),
  );
  if ('error' in result) {
    logAction('api', 'site_branched', { domain }, 'error', result.error, c.get('requestId'));
    return c.json({ error: result.error }, result.status as 400);
  }
  logAction('api', 'site_branched', {
    domain,
    source_domain: loggedDomain(body.source_domain),
    witnessed: !!result.witness,
  }, 'success', undefined, c.get('requestId'));
  return c.json(result);
});

app.post('/v1/sites/keys/rotate', async (c) => {
  const rateLimited = await checkIPLimit(c.req.raw, 'write-preauth', dsConfig.ipRateLimits.writePreauth);
  if (rateLimited) return rateLimited;
  const bodyOrError = await safeParseBody(c);
  if (!isBody(bodyOrError)) return bodyOrError as Response;
  const body = bodyOrError as unknown as KeyRotatePayload;
  const domain = loggedDomain(body.domain);
  const result = await rotateKey(
    storage, body, dsConfig.domainRateLimits, undefined,
    witnessSigner(DS_PRIVATE_KEY, DS_KEY_ID, DS_PUBLIC_URL),
  );
  if ('error' in result) {
    logAction('api', 'key_rotate', { domain }, 'error', result.error, c.get('requestId'));
    return c.json({ error: result.error }, result.status as 400);
  }
  // Evict cached .well-known/polis so next auth fetch picks up the new key
  if (domain) {
    evictWellKnownCache(`https://${domain}/.well-known/polis`);
  }
  logAction('api', 'key_rotate', {
    domain,
    witnessed: !!result.witness,
    ...(result.witness ? { ds_key_id: result.witness.ds_key_id, witnessed_at: result.witness.witnessed_at } : {}),
  }, 'success', undefined, c.get('requestId'));
  return c.json(result);
});

// The key history the DS has WITNESSED for a domain.
//
// Read-only and unauthenticated, for the reason spelled out on
// getDomainKeyHistory: a site publishes its own chain in .well-known/polis and
// this endpoint is what lets anyone FALSIFY it. A witness nobody can consult
// is not a witness. Signed like /v1/sites/check so the contradiction itself is
// attributable to this DS rather than to whoever proxied it.
app.get('/v1/sites/keys/history', async (c) => {
  const rateLimited = await checkIPLimit(c.req.raw, 'sites-key-history', dsConfig.ipRateLimits.sitesKeyHistory);
  if (rateLimited) return rateLimited;
  const domain = c.req.query('domain');
  if (!domain) {
    return jsonErr(c, 400, 'domain query parameter required', 'INVALID_PAYLOAD');
  }
  const result = await getDomainKeyHistory(storage, domain);
  if ('error' in result) {
    return jsonErr(c, result.status, result.error, 'INVALID_PAYLOAD');
  }
  const sig = await signResponse(result as unknown as Record<string, unknown>, DS_PRIVATE_KEY, DS_KEY_ID);
  return c.json({ ...result, ...sig });
});

app.get('/v1/sites/public-key', async (c) => {
  const rateLimited = await checkIPLimit(c.req.raw, 'sites-public-key', 30);
  if (rateLimited) return rateLimited;
  const queryKeyId = c.req.query('key_id');
  if (queryKeyId) {
    // Specific key lookup (for verifying old attestations)
    const key = await storage.getDSKey(queryKeyId);
    if (!key) {
      return jsonErr(c, 404, 'Key not found', 'NOT_FOUND');
    }
    return c.json({ public_key: key.public_key, key_id: key.key_id });
  }
  // Current active key (backwards compatible)
  return c.json({ public_key: Deno.env.get('DISCOVERY_SERVICE_PUBLIC_KEY') || '', key_id: DS_KEY_ID });
});

// ============================================================================
// CONTENT ENDPOINTS
// ============================================================================

app.post('/v1/content', async (c) => {
  const rateLimited = await checkIPLimit(c.req.raw, 'write-preauth', dsConfig.ipRateLimits.writePreauth);
  if (rateLimited) return rateLimited;
  const bodyOrError = await safeParseBody(c);
  if (!isBody(bodyOrError)) return bodyOrError as Response;
  const body = bodyOrError as unknown as ContentRegisterPayload;
  const result = await registerContent(storage, body, dsConfig.domainRateLimits, DS_PRIVATE_KEY, DS_KEY_ID, DS_PUBLIC_URL, dsConfig.domainQuotas);
  if ('error' in result) {
    logAction('api', 'content_register', { url: body.url, type: body.type, signed_form: signedForm(body) }, 'error', result.error, c.get('requestId'));
    // A refusal the writer can retry (rate limit or the content quota) carries
    // the same retry-after as every other 429: header AND body field.
    if (result.retry_after_seconds !== undefined) {
      c.header('Retry-After', String(result.retry_after_seconds));
      return c.json(
        { ...errBody(result.error, result.code), retry_after_seconds: result.retry_after_seconds },
        result.status as 429,
      );
    }
    return c.json({ error: result.error }, result.status as 400);
  }
  logAction('api', 'content_register', {
    type: body.type,
    url: body.url,
    version: body.version,
    signed_form: signedForm(body),
    // Whether this registration was countersigned, and whether
    // the client sent a whole-artifact hash for the witness to bind.
    witnessed: !!result.witness,
    artifact_bound: !!result.witness?.artifact_hash,
    ...(body.metadata?.title ? { title: body.metadata.title } : {}),
    ...(body.metadata?.in_reply_to ? { in_reply_to: body.metadata.in_reply_to } : {}),
    ...(body.metadata?.root_post ? { root_post: body.metadata.root_post } : {}),
  }, 'success', undefined, c.get('requestId'));
  const status = result.status === 'created' ? 201 : 200;
  return c.json(result, status as 200);
});

app.post('/v1/content/unregister', async (c) => {
  const rateLimited = await checkIPLimit(c.req.raw, 'write-preauth', dsConfig.ipRateLimits.writePreauth);
  if (rateLimited) return rateLimited;
  const bodyOrError = await safeParseBody(c);
  if (!isBody(bodyOrError)) return bodyOrError as Response;
  const body = bodyOrError as unknown as ContentUnregisterPayload;
  const result = await unregisterContent(storage, body, dsConfig.domainRateLimits);
  if ('error' in result) {
    logAction('api', 'content_unregister', { type: body.type, url: body.url }, 'error', result.error, c.get('requestId'));
    return c.json({ error: result.error }, result.status as 400);
  }
  logAction('api', 'content_unregister', { type: body.type, url: body.url }, 'success', undefined, c.get('requestId'));
  return c.json(result);
});

app.post('/v1/content/unpublish', async (c) => {
  const rateLimited = await checkIPLimit(c.req.raw, 'write-preauth', dsConfig.ipRateLimits.writePreauth);
  if (rateLimited) return rateLimited;
  const bodyOrError = await safeParseBody(c);
  if (!isBody(bodyOrError)) return bodyOrError as Response;
  const body = bodyOrError as unknown as ContentUnregisterPayload;
  const result = await unpublishContent(storage, body, dsConfig.domainRateLimits);
  if ('error' in result) {
    logAction('api', 'content_unpublish', { type: body.type, url: body.url }, 'error', result.error, c.get('requestId'));
    return c.json({ error: result.error }, result.status as 400);
  }
  logAction('api', 'content_unpublish', { type: body.type, url: body.url }, 'success', undefined, c.get('requestId'));
  return c.json(result);
});

app.get('/v1/content/check', async (c) => {
  const rateLimited = await checkIPLimit(c.req.raw, 'content-check', dsConfig.ipRateLimits.contentCheck);
  if (rateLimited) return rateLimited;
  const type = c.req.query('type');
  const url = c.req.query('url');
  if (!type || !url) {
    return jsonErr(c, 400, 'type and url query parameters required', 'INVALID_PAYLOAD');
  }
  const result = await checkContent(storage, type, url);
  return c.json(result);
});

app.get('/v1/content', async (c) => {
  const rateLimited = await checkIPLimit(c.req.raw, 'content-query', dsConfig.ipRateLimits.contentQuery);
  if (rateLimited) return rateLimited;

  const auth = await parseAuth(c.req.raw);
  if (isResponse(auth)) return auth;

  const type = c.req.query('type');
  if (!type) {
    return jsonErr(c, 400, 'type query parameter required', 'INVALID_PAYLOAD');
  }

  const offset = parseNonNegativeInt(c.req.query('offset'), 0);
  if (offset === null || offset > dsConfig.queryLimits.maxOffset) {
    return jsonErr(c, 400, `offset must be a non-negative integer not exceeding ${dsConfig.queryLimits.maxOffset.toLocaleString()}`, 'INVALID_PAYLOAD');
  }

  const limit = parseNonNegativeInt(c.req.query('limit'), dsConfig.queryLimits.contentMaxLimit);
  if (limit === null || limit < 1) {
    return jsonErr(c, 400, 'limit must be a positive integer', 'INVALID_PAYLOAD');
  }

  // listing=listed: only records by the sites the operator lists (the
  // "all of polis" reads). The default, all, is every record.
  const contentListing = parseListingParam(c.req.query('listing'), 'all');
  if (typeof contentListing === 'object') {
    return jsonErr(c, 400, contentListing.error, 'INVALID_PAYLOAD');
  }

  const metadataFilters: Array<{ key: string; value: string }> = [];
  const queryParams = new URL(c.req.url).searchParams;
  for (const [key, value] of queryParams) {
    if (key.startsWith('metadata.')) {
      metadataFilters.push({ key: key.slice(9), value });
    }
  }

  const result = await queryContent(
    storage,
    {
      type,
      actor: c.req.query('actor'),
      limit: Math.min(limit, dsConfig.queryLimits.contentMaxLimit),
      offset,
      metadataFilters,
      search: c.req.query('search'),
      ...(contentListing === 'listed' && { listing: await loadListingFilter(storage) }),
    },
    auth,
  );
  if ('error' in result) {
    return jsonErr(c, result.status, result.error, 'INVALID_PAYLOAD');
  }
  const sig = await signResponse(result as unknown as Record<string, unknown>, DS_PRIVATE_KEY, DS_KEY_ID);
  return c.json({ ...result, ...sig });
});

// POST /v1/content/comments/counts
//
// Batch aggregate total comment counts for a set of post URLs. Public
// read — counts aggregate publicly listable data (GET /v1/content with
// type=pub.polis.comment is already unauthenticated). Powers the
// cross-tenant comment-count badge in the webapp's stream view.
//
// Request:  { "urls": ["https://...", ...] }      // max 50
// Response: { "counts": { "<url>": <total>, ... } } // non-zero only
app.post('/v1/content/comments/counts', async (c) => {
  const rateLimited = await checkIPLimit(c.req.raw, 'content-query', dsConfig.ipRateLimits.contentQuery);
  if (rateLimited) return rateLimited;
  const bodyOrError = await safeParseBody(c);
  if (!isBody(bodyOrError)) return bodyOrError as Response;

  const result = await getCommentCounts(storage, bodyOrError);
  if ('error' in result) {
    logAction('api', 'comments_counts', { url_count: Array.isArray((bodyOrError as { urls?: unknown }).urls) ? ((bodyOrError as { urls?: unknown[] }).urls as unknown[]).length : 0 }, 'error', result.error, c.get('requestId'));
    return jsonErr(c, 400, result.error, result.code);
  }
  logAction('api', 'comments_counts', {
    url_count: ((bodyOrError as { urls?: unknown[] }).urls as unknown[]).length,
    hit_count: Object.keys(result.counts).length,
  }, 'success', undefined, c.get('requestId'));
  return c.json(result);
});

// POST /v1/content/comments/latest
//
// Batch-resolve the single most-recent comment for a set of post URLs,
// regardless of blessing status. Public read — same posture as
// /comments/counts (it aggregates publicly listable pub.polis.comment data).
// Powers the webapp's stream read-focus mode, which shows exactly one comment
// per post and drives the full thread to the origin site.
//
// Request:  { "urls": ["https://...", ...] }   // max 50
// Response: { "latest": { "<post_url>": { url, author_domain, published, version }, ... } }
app.post('/v1/content/comments/latest', async (c) => {
  const rateLimited = await checkIPLimit(c.req.raw, 'content-query', dsConfig.ipRateLimits.contentQuery);
  if (rateLimited) return rateLimited;
  const bodyOrError = await safeParseBody(c);
  if (!isBody(bodyOrError)) return bodyOrError as Response;

  const result = await getLatestComments(storage, bodyOrError);
  if ('error' in result) {
    logAction('api', 'comments_latest', { url_count: Array.isArray((bodyOrError as { urls?: unknown }).urls) ? ((bodyOrError as { urls?: unknown[] }).urls as unknown[]).length : 0 }, 'error', result.error, c.get('requestId'));
    return jsonErr(c, 400, result.error, result.code);
  }
  logAction('api', 'comments_latest', {
    url_count: ((bodyOrError as { urls?: unknown[] }).urls as unknown[]).length,
    hit_count: Object.keys(result.latest).length,
  }, 'success', undefined, c.get('requestId'));
  return c.json(result);
});

// GET /v1/projections?source=<domain> | ?display=<https origin> | ?all=1
//
// The live projection claims this DS has witnessed: which display origins a
// source site has authorised, or which sites claim to be displayed at an
// origin. Public read (the records are public attestations). The DS never
// fetches the display origin; see core/handlers/projections.ts.
app.get('/v1/projections', async (c) => {
  const rateLimited = await checkIPLimit(c.req.raw, 'content-query', dsConfig.ipRateLimits.contentQuery);
  if (rateLimited) return rateLimited;
  const result = await getProjections(storage, { source: c.req.query('source'), display: c.req.query('display'), all: c.req.query('all') });
  if ('error' in result) {
    logAction('api', 'projections_list', {}, 'error', result.error, c.get('requestId'));
    return jsonErr(c, 400, result.error, result.code);
  }
  logAction('api', 'projections_list', {
    by: c.req.query('all') ? 'all' : c.req.query('source') ? 'source' : 'display',
    hit_count: result.projections.length,
  }, 'success', undefined, c.get('requestId'));
  c.header('Cache-Control', 'public, max-age=60');
  c.header('Access-Control-Allow-Origin', '*');
  return c.json(result);
});

// ============================================================================
// RELATIONSHIP ENDPOINTS
// ============================================================================

app.post('/v1/relationships', async (c) => {
  const rateLimited = await checkIPLimit(c.req.raw, 'write-preauth', dsConfig.ipRateLimits.writePreauth);
  if (rateLimited) return rateLimited;
  const bodyOrError = await safeParseBody(c);
  if (!isBody(bodyOrError)) return bodyOrError as Response;
  const body = bodyOrError as unknown as RelationshipUpdateInput;
  const result = await updateRelationship(storage, body, dsConfig.domainRateLimits, DS_PRIVATE_KEY, DS_KEY_ID, DS_PUBLIC_URL);
  if ('error' in result) {
    logAction('api', 'relationship_update', { type: body.type, action: body.action, target: body.target_url }, 'error', result.error, c.get('requestId'));
    return c.json({ error: result.error }, result.status as 400);
  }
  logAction('api', 'relationship_update', {
    type: body.type,
    action: body.action,
    target: body.target_url,
    source: body.source_url,
    ...(body.agent && { agent: body.agent, grant: body.grant, grant_state: result.grant_state }),
  }, 'success', undefined, c.get('requestId'));
  return c.json(result);
});

app.get('/v1/relationships', async (c) => {
  const rateLimited = await checkIPLimit(c.req.raw, 'relationship-query', dsConfig.ipRateLimits.relationshipQuery);
  if (rateLimited) return rateLimited;

  const auth = await parseAuth(c.req.raw);
  if (isResponse(auth)) return auth;

  const type = c.req.query('type');
  if (!type) {
    return jsonErr(c, 400, 'type query parameter required', 'INVALID_PAYLOAD');
  }

  const offset = parseNonNegativeInt(c.req.query('offset'), 0);
  if (offset === null || offset > dsConfig.queryLimits.maxOffset) {
    return jsonErr(c, 400, `offset must be a non-negative integer not exceeding ${dsConfig.queryLimits.maxOffset.toLocaleString()}`, 'INVALID_PAYLOAD');
  }

  const rLimit = parseNonNegativeInt(c.req.query('limit'), dsConfig.queryLimits.contentMaxLimit);
  if (rLimit === null || rLimit < 1) {
    return jsonErr(c, 400, 'limit must be a positive integer', 'INVALID_PAYLOAD');
  }

  const result = await queryRelationships(
    storage,
    {
      type,
      actor: c.req.query('actor'),
      status: c.req.query('status'),
      target_url: c.req.query('target_url'),
      source_url: c.req.query('source_url'),
      limit: Math.min(rLimit, dsConfig.queryLimits.contentMaxLimit),
      offset,
    },
    auth,
  );
  if ('error' in result) {
    return c.json({ error: result.error }, result.status as 400);
  }
  const sig = await signResponse(result as unknown as Record<string, unknown>, DS_PRIVATE_KEY, DS_KEY_ID);
  return c.json({ ...result, ...sig });
});

// GET /v1/relationships/followed?actor=<domain>
//
// Returns the distinct set of target domains an actor currently follows,
// computed across ds_events + ds_events_archive so follows whose announce
// aged past the retention window still count. Public read — the follow graph
// is public (same posture as GET /v1/stream type=pub.polis.follow.announced).
// Read by polis.pub's background jobs that check and re-announce follows, which must read
// the same durable set to avoid drift as follow events age out of the hot table.
//
// Response: { "targets": ["<domain>", ...], ds_signature, ds_key_id }
app.get('/v1/relationships/followed', async (c) => {
  const rateLimited = await checkIPLimit(c.req.raw, 'relationship-query', dsConfig.ipRateLimits.relationshipQuery);
  if (rateLimited) return rateLimited;

  const actor = c.req.query('actor');
  const result = await getFollowedTargets(storage, actor);
  if ('error' in result) {
    logAction('api', 'relationships_followed', { actor: actor ?? null }, 'error', result.error, c.get('requestId'));
    return jsonErr(c, 400, result.error, result.code);
  }
  logAction('api', 'relationships_followed', { actor, target_count: result.targets.length }, 'success', undefined, c.get('requestId'));
  const sig = await signResponse(result as unknown as Record<string, unknown>, DS_PRIVATE_KEY, DS_KEY_ID);
  return c.json({ ...result, ...sig });
});

// ============================================================================
// STREAM ENDPOINTS
// ============================================================================

app.get('/v1/stream', async (c) => {
  const rateLimited = await checkIPLimit(c.req.raw, 'stream', dsConfig.ipRateLimits.stream);
  if (rateLimited) return rateLimited;

  const auth = await parseAuth(c.req.raw);
  if (isResponse(auth)) return auth;

  const typesParam = c.req.query('type');
  const actorsParam = c.req.query('actor');
  const involvedParam = c.req.query('involved');

  // involved is mutually exclusive with target and source
  if (involvedParam && (c.req.query('target') || c.req.query('source'))) {
    return c.json({ error: 'Cannot combine "involved" with "target" or "source"' }, 400);
  }

  const since = parseStreamSince(c.req.query('since'));
  if (since === null) {
    return c.json({ error: 'since must be a non-negative integer' }, 400);
  }
  // order=newest: the latest events first, paged backwards with before=<the
  // previous page's cursor>. The default (oldest first from since) is the
  // order every site's sync relies on, and is unchanged.
  const order = c.req.query('order') ?? 'oldest';
  if (order !== 'oldest' && order !== 'newest') {
    return c.json({ error: 'order must be oldest or newest' }, 400);
  }
  const before = parseStreamSince(c.req.query('before'));
  if (before === null) {
    return c.json({ error: 'before must be a non-negative integer' }, 400);
  }
  if (c.req.query('before') && order !== 'newest') {
    return c.json({ error: 'before pages newest-first results: use it with order=newest' }, 400);
  }
  // listing=listed: only events by the sites the operator lists (the "all of
  // polis" reads). The default, all, is what every site's sync reads.
  const streamListing = parseListingParam(c.req.query('listing'), 'all');
  if (typeof streamListing === 'object') {
    return c.json({ error: streamListing.error }, 400);
  }

  const createdAfter = parseQueryTime(c.req.query('created_after'));
  if (createdAfter === null) {
    return c.json({ error: 'created_after must be an ISO 8601 time' }, 400);
  }

  const result = await queryStream(
    storage,
    {
      since,
      newestFirst: order === 'newest',
      before,
      limit: Math.min(parseNonNegativeInt(c.req.query('limit'), dsConfig.queryLimits.streamMaxLimit) ?? dsConfig.queryLimits.streamMaxLimit, dsConfig.queryLimits.streamMaxLimit),
      types: typesParam ? typesParam.split(',') : undefined,
      actors: actorsParam ? actorsParam.split(',') : undefined,
      targetDomain: c.req.query('target'),
      sourceDomain: c.req.query('source'),
      involvedDomain: involvedParam,
      createdAfter,
      ...(streamListing === 'listed' && { listing: await loadListingFilter(storage) }),
    },
    auth,
  );
  const sig = await signResponse(result as unknown as Record<string, unknown>, DS_PRIVATE_KEY, DS_KEY_ID);
  return c.json({ ...result, ...sig });
});

// PQL-native cross-tenant query endpoint. Accepts a
// PQL sentence on the path and maps it to a stream query. The DS resolves only
// PUBLIC scopes — owner-relative (first-person) scopes are rejected (the
// webapp/auth API resolves those against the authenticated owner). A missing
// from/about clause defaults to scope=all-polis (the DS is the cross-tenant
// index, so "all posts by date" means across all of polis). Returns the shared
// versioned envelope; `items` are stream events. See https://github.com/polis-sites/polis/blob/main/docs/general/reference/pql.md and
// docs/ds/developer/pql-json-api.md.
app.get('/pql/:sentence', async (c) => {
  const rateLimited = await checkIPLimit(c.req.raw, 'stream', dsConfig.ipRateLimits.stream);
  if (rateLimited) return rateLimited;

  const auth = await parseAuth(c.req.raw);
  if (isResponse(auth)) return auth;

  const pqlPath = new URL(c.req.url).pathname;
  const parsed = parsePQLPathWithReason(pqlPath, 'all-polis');
  if (!parsed.filter) {
    return c.json({ error: explainPQL(sentenceOfPath(pqlPath) ?? '', parsed.error), code: 'PQL_PARSE_ERROR' }, 400);
  }
  const filter = parsed.filter;

  const pqlSince = parseStreamSince(c.req.query('since') || c.req.query('cursor'));
  if (pqlSince === null) {
    return c.json({ error: 'since must be a non-negative integer' }, 400);
  }
  const mapped = pqlToStreamQueryFilters(filter, {
    since: pqlSince,
    limit: Math.min(
      parseNonNegativeInt(c.req.query('limit'), dsConfig.queryLimits.streamMaxLimit) ?? dsConfig.queryLimits.streamMaxLimit,
      dsConfig.queryLimits.streamMaxLimit,
    ),
  });
  if (isPQLMapError(mapped)) {
    return c.json({ error: mapped.error, code: mapped.code }, mapped.status as 400);
  }

  // ⭐ "All of polis" as this service answers it is what it promotes: only the
  // sites the operator lists. A site's own scope (@handle) is not limited.
  const pqlFilters = filter.scope === 'all-polis'
    ? { ...mapped, listing: await loadListingFilter(storage) }
    : mapped;
  const result = await queryStream(storage, pqlFilters, auth);
  const envelope = {
    version: 'pql.v1',
    query: composePQL(filter),
    parsed: filter,
    items: result.events,
    pagination: { next_cursor: result.cursor, has_more: result.has_more },
  };
  const sig = await signResponse(envelope as unknown as Record<string, unknown>, DS_PRIVATE_KEY, DS_KEY_ID);
  return c.json({ ...envelope, ...sig });
});

app.post('/v1/stream/batch', async (c) => {
  const rateLimited = await checkIPLimit(c.req.raw, 'stream', dsConfig.ipRateLimits.stream);
  if (rateLimited) return rateLimited;

  const auth = await parseAuth(c.req.raw);
  if (isResponse(auth)) return auth;

  const bodyOrError = await safeParseBody(c);
  if (!isBody(bodyOrError)) return bodyOrError as Response;

  const body = bodyOrError as unknown as StreamBatchRequest;
  if (!Array.isArray(body.queries) || body.queries.length === 0) {
    return c.json({ error: 'queries must be a non-empty array' }, 400);
  }
  if (body.queries.length > 5) {
    return c.json({ error: 'Maximum 5 queries per batch' }, 400);
  }

  // Every sub-query is checked before anything reaches storage.
  const queries: StreamQueryFilters[] = [];
  for (const [i, raw] of body.queries.entries()) {
    const query = parseBatchQuery(raw, dsConfig.queryLimits.streamMaxLimit);
    if ('error' in query) return c.json({ error: `queries[${i}]${query.error}` }, 400);
    queries.push(query);
  }

  const result = await queryStreamBatch(storage, queries, auth);
  const sig = await signResponse(result as unknown as Record<string, unknown>, DS_PRIVATE_KEY, DS_KEY_ID);
  return c.json({ ...result, ...sig });
});

app.get('/v1/stream/unified', async (c) => {
  const rateLimited = await checkIPLimit(c.req.raw, 'stream', dsConfig.ipRateLimits.stream);
  if (rateLimited) return rateLimited;

  const auth = await parseAuth(c.req.raw);
  if (isResponse(auth)) return auth;

  const typesParam = c.req.query('type');
  const actorsParam = c.req.query('actor');

  const unifiedSince = parseStreamSince(c.req.query('since'));
  if (unifiedSince === null) {
    return c.json({ error: 'since must be a non-negative integer' }, 400);
  }

  const result = await queryStreamUnified(
    storage,
    {
      since: unifiedSince,
      limit: Math.min(parseNonNegativeInt(c.req.query('limit'), dsConfig.queryLimits.streamMaxLimit) ?? dsConfig.queryLimits.streamMaxLimit, dsConfig.queryLimits.streamMaxLimit),
      types: typesParam ? typesParam.split(',') : undefined,
      involvedDomain: c.req.query('involved'),
      actors: actorsParam ? actorsParam.split(',') : undefined,
    },
    auth,
  );
  const sig = await signResponse(result as unknown as Record<string, unknown>, DS_PRIVATE_KEY, DS_KEY_ID);
  return c.json({ ...result, ...sig });
});

app.post('/v1/stream', async (c) => {
  const rateLimited = await checkIPLimit(c.req.raw, 'write-preauth', dsConfig.ipRateLimits.writePreauth);
  if (rateLimited) return rateLimited;
  const bodyOrError = await safeParseBody(c);
  if (!isBody(bodyOrError)) return bodyOrError as Response;
  const body = bodyOrError as unknown as StreamPublishPayload;
  const result = await publishToStream(storage, body, dsConfig.domainRateLimits);
  // Whether the event carried the time it was signed. The form without one is
  // refused once nothing sends it (STREAM_TIMESTAMP_REQUIRED).
  const timestamped = streamEventTimestamp(body.payload) !== '';
  if ('error' in result) {
    logAction('api', 'stream_publish', { domain: loggedDomain(body.actor), type: body.type, timestamped }, 'error', result.error, c.get('requestId'));
    return c.json({ error: result.error }, result.status as 400);
  }
  logAction('api', 'stream_publish', {
    domain: loggedDomain(body.actor),
    type: body.type,
    timestamped,
    ...(body.payload?.target_domain ? { target_domain: loggedDomain(body.payload.target_domain) } : {}),
    ...(body.payload?.url ? { url: body.payload.url } : {}),
    ...(body.payload?.title ? { title: body.payload.title } : {}),
    ...(body.payload?.source_domain ? { source_domain: loggedDomain(body.payload.source_domain) } : {}),
  }, 'success', undefined, c.get('requestId'));
  return c.json(result, 201);
});

app.get('/v1/stream/health', async (c) => {
  const rateLimited = await checkIPLimit(c.req.raw, 'stream-health', dsConfig.ipRateLimits.streamHealth);
  if (rateLimited) return rateLimited;
  const result = await getStreamHealth(storage);
  return c.json(result);
});

// ============================================================================
// ADMIN ENDPOINTS (operator auth required)
// ============================================================================

// ============================================================================
// STRUCTURED ACTION LOGGING
// ============================================================================

/** Emit a structured JSON log line for any notable action. */
function logAction(
  source: string,
  action: string,
  params: Record<string, unknown>,
  result: 'success' | 'error' | 'warning' | 'refused' | 'not_found',
  detail?: string,
  requestId?: string,
): void {
  console.log(logLine({
    ts: new Date().toISOString(),
    source,
    action,
    params,
    result,
    ...(detail ? { detail } : {}),
    ...(requestId ? { request_id: requestId } : {}),
  }));
}

const logAdminAction = createAdminAuditLogger({
  insertAuditLog: (entry) => storage.insertAuditLog(entry),
  log: logAction,
});

const checkOperatorKey = operatorKeyCheck({
  keys: () => Deno.env.get('OPERATOR_API_KEYS') ?? Deno.env.get('OPERATOR_API_KEY'),
  client: (req) => clientKey(getClientIP(req)),
  refused: async (req, client, keep) => {
    const params = { path: new URL(req.url).pathname, client };
    logAction('security', 'operator_key_refused', params, 'error');
    if (!keep) return;
    // The caller is not known to be the operator, so its hash is kept, not its address.
    await storage.insertAuditLog({ action: 'operator_key_refused', params, ip: client, result: 'refused' })
      .catch((err) => logAction('db', 'audit_insert_failed', { action: 'operator_key_refused' }, 'error', String(err)));
  },
});

const admin = new Hono();
// The per-IP limit (30/hour) BEFORE the operator key, so wrong keys count
// (admin-gate.ts says why).
guardAdmin(admin, {
  limit: (req) => checkIPLimit(req, 'admin', 30),
  auth: operatorAuth(checkOperatorKey),
});

// The routes themselves (policy CRUD, block/unblock, stream purge): admin-routes.ts.
admin.route('/', adminRoutes({
  storage,
  audit: logAdminAction,
  parseBody: safeParseBody,
  invalidate: invalidateDSPolicies,
  ownHost: new URL(DS_PUBLIC_URL).hostname,
  writes: writePause,
  deleteAccount: (domain) => storage.deleteAccountRecords(domain),
}));

// ── DS key handover ──────────────────────────────────────────────────
// The running DS signs, with the key it holds, a handover to the key the
// operator is about to install, and stores it staged. The next boot on that key
// publishes it in public_key_history. The operator calls this before changing
// any secret.

admin.post('/ds-keys/handover', async (c) => {
  const ip = getClientIP(c.req.raw);
  const bodyOrError = await safeParseBody(c);
  if (!isBody(bodyOrError)) return bodyOrError as Response;
  const body = bodyOrError;
  const result = await stageHandover(storage, { dsPrivateKey: DS_PRIVATE_KEY, dsPublicUrl: DS_PUBLIC_URL }, body);
  if (!result.ok) {
    await logAdminAction(c, 'ds_key_handover', { key_id: body.key_id }, ip, 'error', result.error);
    return c.json({ error: result.error }, result.status);
  }
  await logAdminAction(c, 'ds_key_handover', { key_id: result.entry.key_id, epoch: result.entry.epoch, from_key_id: DS_KEY_ID }, ip, 'success');
  return c.json({ staged: result.entry });
});

// Mount admin routes
app.route('/v1/admin', admin);

// ============================================================================
// HEALTH CHECK
// ============================================================================

// Diagnostics only for a valid operator key (health.ts says why).
app.route('/', healthRoutes({
  build: BUILD,
  storage,
  startedAt,
  checkKey: checkOperatorKey,
  // A request presenting a key is limited per IP (30/hour), so the key can't be
  // guessed here either; a keyless /health is never limited.
  limitKeyed: (req) => checkIPLimit(req, 'health-operator', 30),
}));

// ============================================================================
// READINESS PROBE
// ============================================================================

app.route('/', readyRoutes({
  check: () => storage.ping(),
  failed: (err) => logAction('system', 'database_check_failed', {}, 'error', String(err)),
}));

// ============================================================================
// RATE LIMIT CLEANUP
// ============================================================================

// Initial cleanup on boot to clear any backlog
try {
  const initialDeleted = await storage.cleanupRateLimits(dsConfig.rateLimitRetentionHours);
  if (initialDeleted > 0) {
    logAction('system', 'rate_limit_cleanup', { deleted: initialDeleted, phase: 'startup' }, 'success');
  }
} catch (err) {
  logAction('system', 'rate_limit_cleanup', { phase: 'startup' }, 'error', String(err));
}

// Rate limit cleanup every 15 minutes, so a row outlives its retention by at
// most that (core/config.ts, rateLimitRetentionHours, states the margin).
setInterval(async () => {
  try {
    const deleted = await storage.cleanupRateLimits(dsConfig.rateLimitRetentionHours);
    if (deleted > 0) {
      logAction('system', 'rate_limit_cleanup', { deleted }, 'success');
    }
  } catch (err) {
    logAction('system', 'rate_limit_cleanup', {}, 'error', String(err));
  }
}, 15 * 60 * 1000);

// ============================================================================
// EVENT ARCHIVAL
// ============================================================================

// Initial archival on boot
try {
  const archived = await storage.archiveEvents(dsConfig.eventArchiveAfterDays);
  if (archived > 0) {
    logAction('system', 'event_archival', { archived, phase: 'startup' }, 'success');
  }
} catch (err) {
  logAction('system', 'event_archival', { phase: 'startup' }, 'error', String(err));
}

// Daily event archival (separate from the rate limit cleanup)
setInterval(async () => {
  try {
    const archived = await storage.archiveEvents(dsConfig.eventArchiveAfterDays);
    if (archived > 0) {
      logAction('system', 'event_archival', { archived }, 'success');
    }
  } catch (err) {
    logAction('system', 'event_archival', {}, 'error', String(err));
  }
}, 24 * 60 * 60 * 1000);

// ============================================================================
// DB POOL + WELL-KNOWN CACHE STATS (every 15 minutes)
// ============================================================================

setInterval(() => {
  // Postgres pool pressure, as seen by the timed() storage operations. Logged
  // every interval, even when idle: a flat zero is the evidence of headroom.
  logAction('system', 'db_pool_stats', storage.poolStats(), 'success');

  const stats = getWellKnownCacheStats();
  if (stats.hits > 0 || stats.misses > 0) {
    logAction('system', 'cache_stats', {
      hits: stats.hits,
      misses: stats.misses,
      size: stats.size,
      hit_rate: Math.round(stats.hit_rate * 1000) / 1000,
    }, 'success');
    resetWellKnownCacheStats();
  }
}, 15 * 60 * 1000);

// ============================================================================
// PERIODIC CENSUS (every 6 hours)
// ============================================================================

setInterval(async () => {
  try {
    const siteCount = await storage.getSiteCount();
    const health = await storage.getStreamHealth();
    logAction('system', 'census', {
      registered_sites: siteCount,
      event_count: health.event_count,
      latest_cursor: health.latest_cursor,
    }, 'success');
  } catch (err) {
    logAction('system', 'census', {}, 'error', String(err));
  }
}, 6 * 60 * 60 * 1000);

// ============================================================================
// START SERVER
// ============================================================================

const port = parseInt(Deno.env.get('PORT') || '8080', 10);
const controller = new AbortController();
console.log(`Polis DS listening on :${port}`);

Deno.addSignalListener('SIGTERM', async () => {
  console.log('SIGTERM received, shutting down gracefully...');
  controller.abort();
  // Drain the Postgres pool so in-flight inserts (audit logs, events)
  // finish or get cleanly aborted within the 5s window before Fly sends
  // SIGKILL. Without this, the pool's idle connections + any in-progress
  // queries would dangle until forced termination.
  try {
    await storage.close();
    console.log('Postgres pool drained.');
  } catch (err) {
    console.error('Error draining Postgres pool:', err);
  }
});

// Bind to "::" (IPv6 wildcard) so Fly's internal 6PN networking can reach
// us. Deno.serve defaults to 0.0.0.0 (IPv4 only), which causes connection-
// refused on direct internal calls like polis-ds.internal:8080. Public
// HTTPS via Fly's edge proxy works regardless; this matters for app→app
// internal traffic from polis-hosted (provision auto-register, medic repair).
Deno.serve({ port, hostname: '::', signal: controller.signal }, app.fetch);

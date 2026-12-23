/**
 * Polis Discovery Service - Wake Callback
 *
 * Fire-and-forget GET to tenant sites after emitting events that affect them.
 * Triggers a sync cycle so tenants pick up new events promptly.
 *
 * The /v1/wake endpoint is hardcoded and safe to ignore. Self-hosted sites
 * that do not implement it will simply receive a 404 or connection refused,
 * which the DS silently discards. No data is transmitted — the call merely
 * signals "check your stream."
 *
 * Rate-limited: at most one wake per domain per 30 seconds.
 *
 * Who implements /v1/wake: polis.pub's hosted sites do, so its sites see new
 * comments and follows within seconds. Any other site may answer it or not; a
 * site that does not loses nothing but that promptness.
 * Fire-and-forget: failures are logged but never propagate.
 */

import type { LogFn } from './stream.ts';
import { fetchFromSite } from './outbound.ts';
import { validateDomainSafety } from './validation.ts';

/** In-memory rate limit: domain → last wake timestamp (ms). */
const _rateLimits = new Map<string, number>();

/** Rate limit cooldown in milliseconds. */
const COOLDOWN_MS = 30_000;

/** Fetch timeout in milliseconds. */
const FETCH_TIMEOUT_MS = 3_000;

/** Global killswitch. */
let _enabled = true;

/** Module-level default logger. */
let _defaultLogger: LogFn | undefined;

/** Set the default logger for wake operations. Called at server startup. */
export function setWakeLogger(logger: LogFn): void {
  _defaultLogger = logger;
}

/** Enable or disable wake callbacks globally. */
export function setWakeEnabled(enabled: boolean): void {
  _enabled = enabled;
}

/**
 * Prune rate-limit entries older than 60 seconds.
 * Called periodically to prevent unbounded map growth.
 */
export function cleanupWakeRateLimits(): void {
  const cutoff = Date.now() - 60_000;
  for (const [domain, ts] of _rateLimits) {
    if (ts < cutoff) {
      _rateLimits.delete(domain);
    }
  }
}

/**
 * Fire-and-forget wake call to a tenant domain.
 *
 * Synchronous at call site — spawns an async fetch without awaiting.
 * Checks in-memory rate limit (30s cooldown per domain).
 *
 * SSRF defense (2026-05-18). The `domain` argument
 * flows from `extractDomain(payload.in_reply_to)` in the
 * content-register handler — tenant-controlled input. Pre-fix a
 * comment with `in_reply_to: "https://169.254.169.254/anything"`
 * would coerce the DS server into firing a GET at Fly's internal
 * mesh, the cloud metadata service, or any private hostname. We
 * now run `validateDomainSafety` (the same gate used by every
 * other outbound fetch) before dispatching.
 *
 * The same defense polis applies to DM delivery and reply-context fetches.
 */
export function wakeDomain(domain: string, logger?: LogFn): void {
  if (!_enabled) return;

  const log = logger || _defaultLogger;

  // Refuse to wake unsafe targets.
  const safety = validateDomainSafety(domain);
  if (!safety.safe) {
    if (log) {
      log('wake', 'wake_blocked', { domain, reason: safety.reason }, 'error');
    }
    return;
  }

  const now = Date.now();
  const lastWake = _rateLimits.get(domain);

  if (lastWake !== undefined && now - lastWake < COOLDOWN_MS) {
    return; // Rate-limited, skip
  }

  _rateLimits.set(domain, now);
  _doWake(domain, log);
}

/**
 * Perform the actual wake GET request.
 * Failures are logged but never propagate.
 */
async function _doWake(domain: string, log?: LogFn): Promise<void> {
  const url = `https://${domain}/v1/wake`;
  try {
    // No redirects: a site that implements this answers at this address.
    const response = await fetchFromSite(url, { timeoutMs: FETCH_TIMEOUT_MS, maxRedirects: 0 });
    await response.body?.cancel().catch(() => {});
    if (log) {
      log('wake', 'wake_sent', { domain, status: response.status }, 'success');
    }
  } catch (err) {
    if (log) {
      log('wake', 'wake_failed', { domain, error: String(err) }, 'error');
    }
  }
}

// Export internals for testing
export const _internals = {
  rateLimits: _rateLimits,
  doWake: _doWake,
};

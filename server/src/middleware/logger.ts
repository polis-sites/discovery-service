import type { Context, Next } from 'jsr:@hono/hono@4.13.8';

import { isValidDomain } from '../../../core/validation.ts';

/**
 * Request logging middleware — emits one structured JSON line per request.
 * Format matches polis-hosted so Axiom queries work consistently.
 *
 * Skips /ready (Fly health probe every 10s — too noisy).
 *
 * ⛔ It carries NO client address, and must not start to: one row per request
 * is a reading history of every caller. `agent` is the User-Agent, plain and
 * bounded, as on polis.pub's own `source: http` rows: it names software, not a
 * person, and lets a refusal be traced to the caller that drew it.
 */
export async function requestLoggerMiddleware(c: Context, next: Next) {
  // Read or generate X-Request-Id for cross-boundary correlation
  const requestId = requestIdFrom(c.req.header('X-Request-Id'));
  c.set('requestId', requestId);

  const start = Date.now();
  await next();

  const path = new URL(c.req.url).pathname;
  if (path === '/ready') return;

  const duration_ms = Date.now() - start;
  const domain = domainForLog(c.req.header('X-Polis-Domain'));

  const log: Record<string, unknown> = {
    ts: new Date().toISOString(),
    source: 'http',
    request_id: requestId,
    method: c.req.method,
    path: cut(path),
    host: c.req.header('host') || '',
    status: c.res.status,
    duration_ms,
  };

  if (domain) log.actor = domain;
  const agent = userAgentForLog(c.req.header('User-Agent'));
  if (agent) log.agent = agent;

  console.log(JSON.stringify(log));
}

/** The caller's request id when it is shaped like one, else a new one. It goes into every log line. */
export function requestIdFrom(header: string | undefined): string {
  return header !== undefined && /^[A-Za-z0-9._-]{1,64}$/.test(header) ? header : crypto.randomUUID();
}

/** A domain a caller claims, for a log line: the name if it is one, `invalid` if not, undefined when absent. */
export function domainForLog(header: string | null | undefined): string | undefined {
  if (!header) return undefined;
  return isValidDomain(header) ? header.toLowerCase() : 'invalid';
}

/** The most characters of any one text in a log line. */
export const MAX_LOGGED_TEXT = 512;

/** The most characters of an action's `params` in a log line. */
export const MAX_LOGGED_PARAMS = 8192;

const cut = (text: string) => text.length > MAX_LOGGED_TEXT ? text.slice(0, MAX_LOGGED_TEXT) + '…' : text;

/**
 * An action's log line, bounded: a caller chooses some of what is in it, and may send 64 KB before any check. Each text
 * is cut, and `params` still too long after that (a list or an object where a text belongs) are left out.
 */
export function logLine(entry: Record<string, unknown>): string {
  const bounded = (v: unknown) => JSON.stringify(v, (_name, x) => typeof x === 'string' ? cut(x) : x);
  const params = bounded(entry.params);
  return bounded(params !== undefined && params.length > MAX_LOGGED_PARAMS ? { ...entry, params: { omitted_length: params.length } } : entry);
}

/** The most bytes of a User-Agent a log row carries (polis.pub's bound). */
export const MAX_LOGGED_AGENT = 256;

/**
 * The User-Agent, trimmed and cut to MAX_LOGGED_AGENT bytes (at a character
 * boundary) with an ellipsis. It is client-controlled and unbounded on the
 * wire; a megabyte header should cost a truncated log line, not a pipeline.
 */
export function userAgentForLog(header: string | undefined): string {
  const ua = (header ?? '').trim();
  const bytes = new TextEncoder().encode(ua);
  if (bytes.length <= MAX_LOGGED_AGENT) return ua;
  let end = MAX_LOGGED_AGENT;
  while (end > 0 && (bytes[end] & 0xc0) === 0x80) end--; // never split a character
  return new TextDecoder().decode(bytes.subarray(0, end)) + '…';
}

/**
 * The admin audit trail: every admin action goes to stdout and, best-effort,
 * to admin_audit_log.
 *
 * Each entry records WHICH operator key authenticated the request, as
 * `operator_key_index` (its position in OPERATOR_API_KEYS, never the key).
 * During a key rotation both keys work, and the index is how an operator
 * tells whether the old one is still in use before removing it.
 */

import type { Context } from 'jsr:@hono/hono@4.13.8';
import type {} from './middleware/operator.ts'; // the operatorKeyIndex context variable

/**
 * What an admin action came to. `refused` is an invalid request (400) and
 * `not_found` a write aimed at a row that does not exist (404): both changed
 * nothing. `error` is anything else that failed.
 */
export type AdminAuditResult = 'success' | 'refused' | 'not_found' | 'error';

export type AdminLogFn = (
  source: string,
  action: string,
  params: Record<string, unknown>,
  result: AdminAuditResult,
  detail?: string,
  requestId?: string,
) => void;

export interface AdminAuditDeps {
  insertAuditLog(entry: {
    action: string;
    params: Record<string, unknown>;
    ip: string;
    result: AdminAuditResult;
    detail?: string;
  }): Promise<void>;
  log: AdminLogFn;
  /**
   * Bound the DB insert — a stalled Postgres would otherwise pile up
   * awaiting promises and exhaust the connection pool, cascading into request
   * timeouts on healthy paths. The stdout log is authoritative.
   */
  insertTimeoutMs?: number;
}

export type AdminAuditLogger = (
  c: Context,
  action: string,
  params: Record<string, unknown>,
  ip: string,
  result: AdminAuditResult,
  detail?: string,
) => Promise<void>;

export function createAdminAuditLogger(deps: AdminAuditDeps): AdminAuditLogger {
  const timeoutMs = deps.insertTimeoutMs ?? 2000;
  return async (c, action, rawParams, ip, result, detail) => {
    const requestId = c.get('requestId');
    const keyIndex = c.get('operatorKeyIndex');
    const params = keyIndex === undefined ? rawParams : { ...rawParams, operator_key_index: keyIndex };

    deps.log('admin', action, { ...params, ip }, result, detail, requestId);

    try {
      let timer: ReturnType<typeof setTimeout> | undefined;
      const timeout = new Promise<never>((_, reject) => {
        timer = setTimeout(
          () => reject(new Error(`audit log insert timed out after ${timeoutMs}ms`)),
          timeoutMs,
        );
      });
      try {
        await Promise.race([
          deps.insertAuditLog({ action, params, ip, result, detail }),
          timeout,
        ]);
      } finally {
        if (timer) clearTimeout(timer);
      }
    } catch (err) {
      deps.log('system', 'audit_log_insert', {}, 'error', String(err), requestId);
    }
  };
}

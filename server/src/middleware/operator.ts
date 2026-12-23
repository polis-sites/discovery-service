/**
 * Operator API key authentication middleware.
 *
 * Supports multiple keys via comma-separated OPERATOR_API_KEYS env var
 * (or legacy single OPERATOR_API_KEY). Records which key index matched;
 * admin-audit.ts writes it to every audit entry (never the key itself).
 */

import { Context, Next } from 'jsr:@hono/hono@4.13.8';
import type { OperatorKeyCheck } from '../operator-key.ts';

declare module 'jsr:@hono/hono@4.13.8' {
  interface ContextVariableMap {
    /** Position in OPERATOR_API_KEYS of the key that authenticated; read by admin-audit.ts. */
    operatorKeyIndex: number;
  }
}

export function operatorAuth(check: OperatorKeyCheck) {
  return async (c: Context, next: Next) => {
    const result = await check(c.req.raw);
    if (!result.valid) {
      return result.blocked
        ? c.json({ error: 'Too many wrong operator keys. Try again next hour.' }, 429)
        : c.json({ error: 'Unauthorized: invalid or missing operator API key' }, 401);
    }

    // Which key authenticated, for the audit trail (admin-audit.ts)
    if (result.keyIndex !== undefined) {
      c.set('operatorKeyIndex', result.keyIndex);
    }

    await next();
  };
}

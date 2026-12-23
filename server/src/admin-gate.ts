/**
 * The gate in front of /v1/admin: the per-IP limit, THEN the operator key.
 *
 * ⛔ THE ORDER IS THE POINT. With the key checked first, a wrong key was
 * refused before the limiter ever saw it, so the limiter counted only callers
 * who already held the key and guesses at it were unlimited. The limiter now
 * counts every request, a refused key included.
 *
 * Kept apart from index.ts so the order can be tested without booting the
 * service (admin-gate_test.ts).
 */

import type { Context, Hono, MiddlewareHandler, Next } from 'jsr:@hono/hono@4.13.8';

export interface AdminGateDeps {
  /** The per-IP limit: a 429 response when the caller is over it, else null. */
  limit: (req: Request) => Promise<Response | null>;
  /** The operator-key check (middleware/operator.ts). */
  auth: MiddlewareHandler;
}

export function guardAdmin(app: Hono, deps: AdminGateDeps): void {
  app.use('*', async (c: Context, next: Next) => {
    const limited = await deps.limit(c.req.raw);
    if (limited) return limited;
    await next();
  });
  app.use('*', deps.auth);
}

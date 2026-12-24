/**
 * GET /ready: whether this machine can do its work, which means whether it can
 * read its own tables. The platform sends no requests to a machine that says no.
 *
 * Every failure is reported to `failed`, so an operator's monitoring can count
 * them. A check that hangs is a failure too: it is given up on before a
 * platform's own few-second limit, which would otherwise end the request with
 * nothing logged.
 *
 * Kept apart from index.ts so it can be tested without booting the service
 * (ready_test.ts).
 */

import { Hono } from 'jsr:@hono/hono@4.13.8';

import { errBody } from '../../core/error_response.ts';

export interface ReadyDeps {
  /** Rejects when the database can't be used. */
  check: () => Promise<void>;
  failed: (err: unknown) => void;
  timeoutMs?: number;
}

export function readyRoutes({ check, failed, timeoutMs = 2500 }: ReadyDeps): Hono {
  const app = new Hono();
  app.get('/ready', async (c) => {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const tooLong = new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(new Error(`no answer from the database in ${timeoutMs} ms`)), timeoutMs);
    });
    try {
      await Promise.race([check(), tooLong]);
      return c.json({ status: 'ready' });
    } catch (err) {
      failed(err);
      return c.json({ status: 'not_ready', ...errBody('Database is not responding', 'DB_UNAVAILABLE') }, 503);
    } finally {
      clearTimeout(timer);
    }
  });
  return app;
}

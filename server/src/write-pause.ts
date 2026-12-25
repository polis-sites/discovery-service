/**
 * The write pause: the operator stops every public write at once, with no
 * restart, and reads stay up. For a flood no per-domain or per-client limit
 * holds, where the other choice is stopping the service and its reads with it.
 *
 * The state is one row (ds_write_pause: the row is there = paused), so it
 * holds across machines and restarts. The machine that takes the change applies
 * it at once; any other within PAUSE_CACHE_MS.
 *
 * ⭐ PAUSED IS THE DEFAULT FOR A NEW ROUTE. The gate refuses every request that
 * isn't a GET, HEAD or OPTIONS, except the admin API and the reads named in
 * READ_POSTS. A new write is covered with nothing to remember, and a new POST
 * that only reads must be named here.
 *
 * ⛔ The gate runs before the body is read, so before any rate-limit row,
 * signature check or outbound fetch: a refused write costs a map lookup.
 */

import type { Context, Next } from 'jsr:@hono/hono@4.13.8';

import { errBody } from '../../core/error_response.ts';

export type WritePauseState = { paused: false } | { paused: true; reason: string; since: string };

export interface WritePauseStorage {
  getWritePause(): Promise<WritePauseState>;
  pauseWrites(reason: string): Promise<void>;
  resumeWrites(): Promise<boolean>;
}

/** How long a machine may go on with the state it last read. */
export const PAUSE_CACHE_MS = 2000;

/** What a refused write is told to wait. */
export const PAUSE_RETRY_AFTER_SECONDS = 300;

/** POSTs that only read: a query too large for an address. */
export const READ_POSTS: ReadonlySet<string> = new Set([
  '/v1/content/comments/counts',
  '/v1/content/comments/latest',
  '/v1/stream/batch',
]);

export interface WritePauseOptions {
  /** Told when the state can't be read. */
  failed?: (err: unknown) => void;
  now?: () => number;
  /** How long a write waits for the state before going by the last one read. */
  readTimeoutMs?: number;
}

export class WritePause {
  private state: WritePauseState = { paused: false };
  private readAt = -Infinity;
  private reading: Promise<void> | null = null;
  private changes = 0;

  constructor(private readonly storage: WritePauseStorage, private readonly opts: WritePauseOptions = {}) {}

  private now(): number {
    return (this.opts.now ?? Date.now)();
  }

  /**
   * The state, at most PAUSE_CACHE_MS old. ⚠️ When it can't be read (the
   * database is down or stalled, which is when a flood does its harm) the last
   * state read stands: a pause already seen holds, and a write that isn't
   * paused fails on the database by itself.
   */
  async current(): Promise<WritePauseState> {
    if (this.now() - this.readAt < PAUSE_CACHE_MS) return this.state;
    this.reading ??= this.read().finally(() => {
      this.reading = null;
    });
    let timer: ReturnType<typeof setTimeout> | undefined;
    const waited = new Promise<void>((resolve) => {
      timer = setTimeout(resolve, this.opts.readTimeoutMs ?? 1000);
    });
    await Promise.race([this.reading, waited]);
    clearTimeout(timer);
    return this.state;
  }

  private async read(): Promise<void> {
    const before = this.changes;
    try {
      const state = await this.storage.getWritePause();
      // A change made here while this was being read is newer than it.
      if (before === this.changes) this.state = state;
    } catch (err) {
      this.opts.failed?.(err);
    }
    this.readAt = this.now();
  }

  /** The state as the database holds it, for the operator: a failure to read it is an error. */
  async stored(): Promise<WritePauseState> {
    return await this.storage.getWritePause();
  }

  async pause(reason: string): Promise<WritePauseState> {
    await this.storage.pauseWrites(reason);
    return await this.changed();
  }

  /** `changed` is false when writes were not paused. */
  async resume(): Promise<{ changed: boolean }> {
    const changed = await this.storage.resumeWrites();
    await this.changed();
    return { changed };
  }

  private async changed(): Promise<WritePauseState> {
    this.changes++;
    this.state = await this.storage.getWritePause();
    this.readAt = this.now();
    return this.state;
  }

  /** The gate, mounted ahead of every route. */
  middleware = async (c: Context, next: Next): Promise<Response | void> => {
    if (isPublicWrite(c.req.method, c.req.path) && (await this.current()).paused) {
      c.header('Retry-After', String(PAUSE_RETRY_AFTER_SECONDS));
      return c.json(
        errBody('This discovery service is not taking writes for now, so please try again later.', 'WRITES_PAUSED'),
        503,
      );
    }
    await next();
  };
}

/** Whether a request is one the pause refuses. */
export function isPublicWrite(method: string, path: string): boolean {
  if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') return false;
  if (path.startsWith('/v1/admin/')) return false;
  return !READ_POSTS.has(path);
}

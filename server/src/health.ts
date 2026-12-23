/**
 * GET /health: liveness and what is running for everyone, diagnostics for the
 * operator.
 *
 * ⭐ EVERY CALLER GETS `{status, service, version, source}`. `source` names,
 * for each folder the image is built from (`core`, `schema`, `server`), its git
 * TREE hash at the deployed commit, so a reader can check it against a
 * checkout of the public repository with plain git:
 *
 *     git rev-parse <commit>:core
 *
 * A tree hash is used, not a commit id, because a folder whose files are
 * identical has the same tree hash in any repository, whatever its commits.
 * `version` is this service's own version (version.txt at the deployed
 * commit). Both are stamped at image build by scripts/deploy.sh
 * (DS_BUILD_VERSION, DS_SOURCE_TREES); a DS built
 * any other way answers `version: "unstamped"`, `source: null`. ⚠️ This is the
 * operator's statement of what runs, and nothing outside can prove it matches.
 *
 * ⛔ THE DIAGNOSTICS (uptime, site and
 * event counts, latest cursor, database latency) GO ONLY TO A REQUEST CARRYING
 * A VALID OPERATOR API KEY (`Authorization: Bearer <key>`), the same key the
 * admin API takes. The old test, a `Fly-Forwarded-Port` header, was inverted:
 * Fly's proxy adds that header to every request from outside, so everyone got
 * the full answer. Nothing a request can claim about where it came from is a
 * safe test; the key is.
 *
 * No platform check reads the diagnostics: Fly's health check is `/ready`.
 *
 * Kept apart from index.ts so it can be tested without booting the service
 * (health_test.ts).
 */

import { Hono, type Context } from 'jsr:@hono/hono@4.13.8';

import type { StorageAdapter } from '../../core/storage.ts';
import type { OperatorKeyCheck } from './operator-key.ts';

/** What the running DS was built from, as /health reports it. */
export interface BuildInfo {
  version: string;
  /** Folder name → git tree hash at the deployed commit; null when unstamped. */
  source: Record<string, string> | null;
}

/** The folders the image is built from (server/Dockerfile copies these three). */
export const SOURCE_FOLDERS = ['core', 'schema', 'server'] as const;

/**
 * Reads the build stamp. Unset is a DS built outside the deploy script
 * (local runs, tests): `unstamped`. ⛔ A stamp that is set but malformed is
 * refused (throws), rather than published as something a reader cannot check.
 */
export function parseBuildInfo(version: string | undefined, trees: string | undefined): BuildInfo {
  const v = (version ?? '').trim();
  const t = (trees ?? '').trim();
  if (v === '' && t === '') return { version: 'unstamped', source: null };
  if (!/^[0-9]+\.[0-9]+\.[0-9]+$/.test(v)) {
    throw new Error('DS_BUILD_VERSION must be a release number like 1.0.0');
  }
  const source: Record<string, string> = {};
  for (const part of t.split(',')) {
    const [name, hash, ...extra] = part.split('=');
    if (extra.length || name in source || !(SOURCE_FOLDERS as readonly string[]).includes(name) || !/^[0-9a-f]{40}$/.test(hash ?? '')) {
      throw new Error('DS_SOURCE_TREES must be core=<tree>,schema=<tree>,server=<tree> (40-hex git tree hashes)');
    }
    source[name] = hash;
  }
  if (Object.keys(source).length !== SOURCE_FOLDERS.length) {
    throw new Error('DS_SOURCE_TREES must name core, schema and server once each');
  }
  return { version: v, source };
}

export interface HealthDeps {
  /** What is running (parseBuildInfo); every caller gets it. */
  build?: BuildInfo;
  storage: Pick<StorageAdapter, 'getSiteCount' | 'getStreamHealth' | 'ping'>;
  /** When the service started (ms since the epoch). */
  startedAt: number;
  /** The operator-key check (operator-key.ts), the one the admin API uses. */
  checkKey: OperatorKeyCheck;
  /**
   * The per-IP limit for a request that presents a key, right or wrong: a 429
   * response when over it, else null. ⛔ A keyless request never reaches it,
   * so the liveness answer stays free.
   */
  limitKeyed?: (req: Request) => Promise<Response | null>;
}

export function healthRoutes(deps: HealthDeps): Hono {
  const app = new Hono();

  app.get('/health', async (c: Context) => {
    const authHeader = c.req.header('Authorization') ?? null;
    if (authHeader !== null && deps.limitKeyed) {
      const limited = await deps.limitKeyed(c.req.raw);
      if (limited) return limited;
    }
    const isOperator = authHeader !== null && (await deps.checkKey(c.req.raw)).valid;

    const running = deps.build ?? { version: 'unstamped', source: null };
    const minimal = { status: 'ok', service: 'polis-ds', version: running.version, source: running.source };
    if (!isOperator) {
      return c.json(minimal);
    }

    const resp: Record<string, unknown> = {
      ...minimal,
      uptime_seconds: Math.floor((Date.now() - deps.startedAt) / 1000),
    };

    try {
      resp.registered_sites = await deps.storage.getSiteCount();
    } catch {
      resp.registered_sites = -1;
    }

    try {
      const health = await deps.storage.getStreamHealth();
      resp.stream = {
        event_count: health.event_count,
        latest_cursor: health.latest_cursor,
      };
    } catch {
      resp.stream = { event_count: -1, latest_cursor: '-1' };
    }

    try {
      const pingStart = Date.now();
      await deps.storage.ping();
      resp.db_latency_ms = Date.now() - pingStart;
    } catch {
      resp.db_latency_ms = -1;
    }

    return c.json(resp);
  });

  return app;
}

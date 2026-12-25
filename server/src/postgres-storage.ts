/**
 * Polis Discovery Service - Postgres Storage Adapter
 *
 * Implements StorageAdapter using postgres.js for the Fly.io deployment.
 */

import { parseQueryTime } from './query-input.ts';
import postgres from 'https://deno.land/x/postgresjs@v3.4.4/mod.js';
import type {
  StorageAdapter,
  NewSiteInput,
  NewContentInput,
  ContentRegistrationState,
  NewRelationshipInput,
  NewEventInput,
  LatestComment,
  ProjectionClaim,
  CustodyGrantRow,
} from '../../core/storage.ts';
import { REGISTRATION_SIGNED_EVENTS } from '../../core/stream.ts';
import type { DSKeyHistoryRow, DSKeyHistoryStore } from '../../core/ds_key_history.ts';
import type {
  ContentRecord,
  RelationshipRecord,
  StreamEvent,
  RegisteredSiteRow,
  KeyHistoryRecord,
  WitnessedKeyRecord,
  RateLimitResult,
  ContentQueryFilters,
  RelationshipQueryFilters,
  StreamQueryFilters,
  StreamUnifiedFilters,
  SiteListFilters,
  SiteListResult,
  SiteListRow,
  ListingFilter,
} from '../../core/types.ts';
import type { OperatorPolicy, OperatorPolicyChanges, PolicyPlacement } from '../../core/handlers/admin.ts';
import { UnknownPolicyError } from '../../core/handlers/admin.ts';
import type { WritePauseState } from './write-pause.ts';

/** Slow query threshold in milliseconds. */
const SLOW_QUERY_MS = 100;

// SITE_HANDLE_SQL is a site's handle, the part of its domain a person is
// known by: without the top-level label, and for a domain of three labels or
// more without the last two as well (alice.polis.pub → alice, example.com →
// example, blog.example.org → blog). The shared hosting suffix never matches.
const SITE_HANDLE_SQL = `(CASE WHEN array_length(string_to_array(domain, '.'), 1) >= 3
    THEN regexp_replace(LOWER(domain), '\\.[^.]+\\.[^.]+$', '')
    ELSE regexp_replace(LOWER(domain), '\\.[^.]+$', '') END)`;

// searchWordPatterns turns a search into one Postgres regex per word (at most
// eight), each matching only at the start of a word. The words are the
// caller's, escaped, so no character of theirs is read as regex.
export function searchWordPatterns(search: string): string[] | null {
  const words = search.toLowerCase().split(/\s+/).filter(Boolean).slice(0, 8);
  if (words.length === 0) return null;
  return words.map((w) => '(^|[^[:alnum:]])' + w.replace(/[\\^$.*+?()[\]{}|-]/g, '\\$&'));
}

/** What deleteAccountRecords removed, table by table (row counts). */
export interface AccountDeletion {
  registration: number;
  key_history: number;
  content: number;
  blessings: number;
  events: number;
  archived_events: number;
  rate_limits: number;
}

export class PostgresStorage implements StorageAdapter, DSKeyHistoryStore {
  private sql: ReturnType<typeof postgres>;
  private poolMax: number;
  // In-flight operations wrapped in timed(), and the most seen at once since
  // the last poolStats() reset. Pool saturation is the DS's first bottleneck;
  // this is how close to poolMax the timed operations run. It does not see
  // queries that bypass timed().
  private inFlight = 0;
  private peakInFlight = 0;

  /** `options` overrides the pool settings; tests use it for a single-connection pool. */
  constructor(databaseUrl: string, options: Record<string, unknown> = {}) {
    const settings = {
      max: 20,
      idle_timeout: 30,
      max_lifetime: 300,
      connect_timeout: 10,
      ...options,
    };
    this.poolMax = Number(settings.max);
    this.sql = postgres(databaseUrl, settings);
  }

  /**
   * In-flight timed() operations now, the peak since the last call, and the
   * pool size. Resets the peak, so each call reports its own interval.
   */
  poolStats(): { in_flight: number; peak_in_flight: number; pool_max: number } {
    const stats = { in_flight: this.inFlight, peak_in_flight: this.peakInFlight, pool_max: this.poolMax };
    this.peakInFlight = this.inFlight;
    return stats;
  }

  /** Drain in-flight queries and close the connection pool. The 5s timeout
   *  matches Fly's typical SIGTERM→SIGKILL grace window; longer in-flight
   *  queries get aborted rather than blocking shutdown indefinitely. */
  async close(): Promise<void> {
    await this.sql.end({ timeout: 5 });
  }

  /** Time a database operation and log if it exceeds the threshold. */
  private async timed<T>(label: string, fn: () => Promise<T>): Promise<T> {
    const start = Date.now();
    this.inFlight++;
    if (this.inFlight > this.peakInFlight) this.peakInFlight = this.inFlight;
    let result: T;
    try {
      result = await fn();
    } finally {
      this.inFlight--;
    }
    const duration_ms = Date.now() - start;
    if (duration_ms > SLOW_QUERY_MS) {
      console.log(JSON.stringify({
        ts: new Date().toISOString(),
        source: 'db',
        query: label,
        duration_ms,
      }));
    }
    return result;
  }

  /**
   * Run the full schema SQL to ensure all tables, indexes, triggers, and
   * functions exist. The schema is fully idempotent (IF NOT EXISTS / OR REPLACE)
   * so this is safe to call on every startup.
   */
  async migrate(schemaPath: string): Promise<void> {
    const schemaSql = await Deno.readTextFile(schemaPath);
    await this.sql.unsafe(schemaSql);
  }

  // ── Sites ────────────────────────────────────────────────────────────

  async getSiteByDomain(domain: string): Promise<RegisteredSiteRow | null> {
    return this.timed('getSiteByDomain', async () => {
      const rows = await this.sql`
        SELECT * FROM ds_registered_sites
        WHERE domain = ${domain.toLowerCase()}
        LIMIT 1
      `;
      return rows.length > 0 ? this.mapSiteRow(rows[0]) : null;
    });
  }

  async upsertSite(site: NewSiteInput): Promise<RegisteredSiteRow> {
    const rows = await this.sql`
      INSERT INTO ds_registered_sites (
        domain, registry_url, email, author_name, description,
        registration_version, registration_payload, owner_signature, service_attestation
      ) VALUES (
        ${site.domain}, ${site.registry_url},
        ${site.email}, ${site.author_name}, ${site.description},
        ${site.registration_version}, ${this.sql.json(site.registration_payload)},
        ${site.owner_signature}, ${site.service_attestation}
      )
      ON CONFLICT (domain) DO UPDATE SET
        registry_url = EXCLUDED.registry_url,
        email = EXCLUDED.email,
        author_name = EXCLUDED.author_name,
        description = EXCLUDED.description,
        registration_version = EXCLUDED.registration_version,
        registration_payload = EXCLUDED.registration_payload,
        owner_signature = EXCLUDED.owner_signature,
        service_attestation = EXCLUDED.service_attestation,
        updated_at = NOW()
      RETURNING *
    `;
    return this.mapSiteRow(rows[0]);
  }

  async deleteSite(domain: string): Promise<void> {
    await this.sql`
      DELETE FROM ds_registered_sites WHERE domain = ${domain.toLowerCase()}
    `;
  }

  /**
   * Deletes everything the discovery service holds that a site DID, for an
   * account deletion (the operator's `POST /v1/admin/sites/delete`), in one
   * transaction, and keeps what others did. The rule and its table are on the
   * public page docs/ds/what-it-knows.md; ⛔ change both together.
   *
   * Deleted: its registration and key history; every content row it
   * registered (posts, comments, tags, attestations), and any row signed under
   * its keys, which is what lets the key history go (content refers to it;
   * unregistering, which keeps the content, keeps the history too); every
   * blessing row whose target is its post (its decisions, and the
   * requests waiting on it); a blessing request of its own that nobody decided;
   * its stream events, in ds_events AND ds_events_archive; and the rate-limit
   * counters keyed by its domain.
   *
   * Kept: other sites' content (their comments on its posts included), a
   * decision another site made on one of its comments (granted or denied), and
   * other sites' events (their follows of it included). ds_operator_policies
   * rows naming it are the operator's and stay.
   */
  async deleteAccountRecords(domain: string): Promise<AccountDeletion> {
    const d = domain.toLowerCase();
    return await this.sql.begin(async (sql: ReturnType<typeof postgres>) => {
      const host = (col: 'source_url' | 'target_url') =>
        sql`lower(substring(${sql.unsafe(col)} from '^[A-Za-z][A-Za-z0-9+.-]*://(?:[^@/?#]*@)?([^/:?#]+)'))`;
      const blessings = await sql`
        DELETE FROM ds_relationship_metadata
        WHERE ${host('target_url')} = ${d}
           OR (lower(actor) = ${d} AND COALESCE(status, '') NOT IN ('granted', 'denied'))
           OR (${host('source_url')} = ${d} AND COALESCE(status, '') NOT IN ('granted', 'denied'))
        RETURNING id
      `;
      const content = await sql`
        DELETE FROM ds_content_metadata
        WHERE lower(actor) = ${d}
           OR key_id IN (SELECT id FROM ds_key_history WHERE domain = ${d})
        RETURNING id
      `;
      const events = await sql`DELETE FROM ds_events WHERE lower(actor) = ${d} RETURNING id`;
      const archived = await sql`DELETE FROM ds_events_archive WHERE lower(actor) = ${d} RETURNING id`;
      const keys = await sql`DELETE FROM ds_key_history WHERE domain = ${d} RETURNING id`;
      const site = await sql`DELETE FROM ds_registered_sites WHERE domain = ${d} RETURNING id`;
      const rateLimits = await sql`DELETE FROM admin_rate_limits WHERE domain = ${d} RETURNING domain`;
      return {
        registration: site.length,
        key_history: keys.length,
        content: content.length,
        blessings: blessings.length,
        events: events.length,
        archived_events: archived.length,
        rate_limits: rateLimits.length,
      };
    });
  }

  async getSiteCount(): Promise<number> {
    const rows = await this.sql`SELECT COUNT(*)::int as count FROM ds_registered_sites`;
    return rows[0].count as number;
  }

  /**
   * listingSQL limits a query to the domains the operator lists
   * (core/listing.ts): `TRUE` when no filter is given. `col` is a fixed
   * column name from this file, never input.
   */
  private listingSQL(col: 'domain' | 'actor', f: ListingFilter | undefined) {
    const c = this.sql.unsafe(col);
    if (!f) return this.sql`TRUE`;
    if ('only' in f) return this.sql`LOWER(${c}) = ANY(${f.only}::text[])`;
    if (!f.except_under) return this.sql`NOT (LOWER(${c}) = ANY(${f.except}::text[]))`;
    return this.sql`(NOT (LOWER(${c}) = ANY(${f.except}::text[]))
      AND (LOWER(${c}) = ANY(${f.still_listed ?? []}::text[]) OR NOT EXISTS (
        SELECT 1 FROM unnest(${f.except_under}::text[]) AS u(parent)
        WHERE LOWER(${c}) = u.parent OR RIGHT(LOWER(${c}), LENGTH(u.parent) + 1) = '.' || u.parent)))`;
  }

  /**
   * Paginated site directory listing. Reads from
   * the ds_sites_with_activity view (canonical schema +
   * migrations/016_sites_with_activity_view.sql).
   *
   * Cursor encoding:
   *   sort=name:
   *     base64url(JSON({ name: <author_name|''>, domain: <domain> }))
   *     Cursor is stable across writes because (author_name, domain)
   *     rarely changes mid-session.
   *   sort=activity:
   *     base64url(JSON({ snapshot: <ISO>, last_active: <ISO|null>,
   *                       domain: <domain> }))
   *     The first request captures NOW() as snapshot; subsequent pages
   *     pass it back to filter rows older than the snapshot. This
   *     keeps the page boundary stable even if an actor publishes
   *     between page-1 and page-2.
   *
   * Search: each word begins a word of author_name or the handle, or begins
   * the domain (searchWordPatterns, SITE_HANDLE_SQL); an exact handle first.
   * Empty/whitespace search is treated as no filter.
   *
   * Privacy: the view excludes the `email` column at the source so
   * site-list responses can never leak it (defense in depth).
   */
  async listSites(filters: SiteListFilters): Promise<SiteListResult> {
    const limit = Math.max(1, Math.min(filters.limit, 100));
    // Only the sites the operator lists, when asked (core/listing.ts).
    const listed = this.listingSQL('domain', filters.listing);
    const search = (filters.search || '').trim();
    // ⭐ A search matches at the START of a word, never inside one, and never
    // the shared hosting suffix: every word of it must begin a word of the
    // author's name or of the site's handle (siteHandleSQL). So 'go' finds
    // 'Go Gopher' and not 'Hugo', and 'polis' does not return every
    // *.polis.pub site.
    const patterns = searchWordPatterns(search);
    const searchPattern = patterns !== null;
    // A site whose handle IS the search (one word) comes first, on the first
    // page only, and is left out of every page's main query, so it is never
    // listed twice.
    const exact = patterns !== null && patterns.length === 1 ? search.toLowerCase() : '';
    const handle = this.sql.unsafe(SITE_HANDLE_SQL);
    // A word may also begin the whole domain, so 'alice.polis.pub' finds alice.
    const words = search.toLowerCase().split(/\s+/).filter(Boolean).slice(0, 8);
    const match = this.sql`(NOT EXISTS (
            SELECT 1 FROM unnest(${patterns ?? []}::text[], ${words}::text[]) AS w(re, word)
            WHERE NOT (LOWER(COALESCE(author_name, '')) ~ w.re OR ${handle} ~ w.re
                       OR starts_with(LOWER(domain), w.word)))
          AND ${handle} <> ${exact})`;

    // Parse cursor (opaque to callers). Failure → start at the beginning.
    type NameCursor = { name: string; domain: string };
    type ActivityCursor = { snapshot: string; last_active: string | null; domain: string };
    let nameCursor: NameCursor | null = null;
    let activityCursor: ActivityCursor | null = null;
    if (filters.cursor) {
      try {
        const raw = atob(filters.cursor.replace(/-/g, '+').replace(/_/g, '/'));
        const parsed = JSON.parse(raw);
        if (filters.sort === 'name' && typeof parsed.domain === 'string') {
          nameCursor = { name: typeof parsed.name === 'string' ? parsed.name : '', domain: parsed.domain };
        } else if (filters.sort === 'activity' && typeof parsed.domain === 'string') {
          activityCursor = {
            snapshot: parsed.snapshot,
            last_active: parsed.last_active ?? null,
            domain: parsed.domain,
          };
          const isTime = (v: unknown) => typeof v === 'string' && !!parseQueryTime(v);
          if (!isTime(parsed.snapshot) || (parsed.last_active != null && !isTime(parsed.last_active))) activityCursor = null;
        }
        if (raw.includes('\\u0000')) nameCursor = activityCursor = null;
      } catch {
        // Malformed cursor → ignore, start at the beginning. Don't 400 —
        // the cursor is opaque and a fresh client may pass garbage.
      }
    }

    // Snapshot for sort=activity stability. New on first page (no
    // cursor); preserved across pages by carrying it through the cursor.
    const snapshot = activityCursor?.snapshot || new Date().toISOString();

    let rows: SiteListRow[];
    // postgres.js doesn't accept the same tag-template fragment in
    // arbitrary positions, so each sort branch builds its own query.
    if (filters.sort === 'name') {
      // ORDER BY (author_name | domain) ASC, domain ASC for tiebreak.
      // COALESCE so rows with NULL author_name sort under their domain.
      // Fetch limit+1 to detect "is there another page".
      if (nameCursor && searchPattern) {
        rows = await this.sql<SiteListRow[]>`
          SELECT id, domain, registry_url, author_name, description,
                 created_at, updated_at, last_active_at, post_count,
                 recent_post_url, recent_post_title, recent_post_published_at
          FROM ds_sites_with_activity
          WHERE ${listed} AND ${match}
            AND (LOWER(COALESCE(author_name, domain)), domain)
                > (LOWER(${nameCursor.name}), ${nameCursor.domain})
          ORDER BY LOWER(COALESCE(author_name, domain)) ASC, domain ASC
          LIMIT ${limit + 1}
        `;
      } else if (nameCursor) {
        rows = await this.sql<SiteListRow[]>`
          SELECT id, domain, registry_url, author_name, description,
                 created_at, updated_at, last_active_at, post_count,
                 recent_post_url, recent_post_title, recent_post_published_at
          FROM ds_sites_with_activity
          WHERE ${listed} AND (LOWER(COALESCE(author_name, domain)), domain)
                > (LOWER(${nameCursor.name}), ${nameCursor.domain})
          ORDER BY LOWER(COALESCE(author_name, domain)) ASC, domain ASC
          LIMIT ${limit + 1}
        `;
      } else if (searchPattern) {
        rows = await this.sql<SiteListRow[]>`
          SELECT id, domain, registry_url, author_name, description,
                 created_at, updated_at, last_active_at, post_count,
                 recent_post_url, recent_post_title, recent_post_published_at
          FROM ds_sites_with_activity
          WHERE ${listed} AND ${match}
          ORDER BY LOWER(COALESCE(author_name, domain)) ASC, domain ASC
          LIMIT ${limit + 1}
        `;
      } else {
        rows = await this.sql<SiteListRow[]>`
          SELECT id, domain, registry_url, author_name, description,
                 created_at, updated_at, last_active_at, post_count,
                 recent_post_url, recent_post_title, recent_post_published_at
          FROM ds_sites_with_activity
          WHERE ${listed}
          ORDER BY LOWER(COALESCE(author_name, domain)) ASC, domain ASC
          LIMIT ${limit + 1}
        `;
      }
    } else {
      // sort=activity: ORDER BY last_active_at DESC NULLS LAST, domain ASC.
      // Pin snapshot so rows with last_active_at > snapshot are excluded
      // (they're "newer than what page-1 saw" and would shift later pages).
      if (activityCursor && searchPattern) {
        rows = await this.sql<SiteListRow[]>`
          SELECT id, domain, registry_url, author_name, description,
                 created_at, updated_at, last_active_at, post_count,
                 recent_post_url, recent_post_title, recent_post_published_at
          FROM ds_sites_with_activity
          WHERE ${listed} AND (last_active_at IS NULL OR last_active_at <= ${snapshot})
            AND ${match}
            AND (
              (last_active_at IS NULL AND ${activityCursor.last_active}::timestamptz IS NULL
                AND domain > ${activityCursor.domain})
              OR (last_active_at IS NOT NULL AND ${activityCursor.last_active}::timestamptz IS NOT NULL
                AND (last_active_at, domain) < (${activityCursor.last_active}::timestamptz, ${activityCursor.domain}))
              OR (last_active_at IS NULL AND ${activityCursor.last_active}::timestamptz IS NOT NULL)
            )
          ORDER BY last_active_at DESC NULLS LAST, domain ASC
          LIMIT ${limit + 1}
        `;
      } else if (activityCursor) {
        rows = await this.sql<SiteListRow[]>`
          SELECT id, domain, registry_url, author_name, description,
                 created_at, updated_at, last_active_at, post_count,
                 recent_post_url, recent_post_title, recent_post_published_at
          FROM ds_sites_with_activity
          WHERE ${listed} AND (last_active_at IS NULL OR last_active_at <= ${snapshot})
            AND (
              (last_active_at IS NULL AND ${activityCursor.last_active}::timestamptz IS NULL
                AND domain > ${activityCursor.domain})
              OR (last_active_at IS NOT NULL AND ${activityCursor.last_active}::timestamptz IS NOT NULL
                AND (last_active_at, domain) < (${activityCursor.last_active}::timestamptz, ${activityCursor.domain}))
              OR (last_active_at IS NULL AND ${activityCursor.last_active}::timestamptz IS NOT NULL)
            )
          ORDER BY last_active_at DESC NULLS LAST, domain ASC
          LIMIT ${limit + 1}
        `;
      } else if (searchPattern) {
        rows = await this.sql<SiteListRow[]>`
          SELECT id, domain, registry_url, author_name, description,
                 created_at, updated_at, last_active_at, post_count,
                 recent_post_url, recent_post_title, recent_post_published_at
          FROM ds_sites_with_activity
          WHERE ${listed} AND (last_active_at IS NULL OR last_active_at <= ${snapshot})
            AND ${match}
          ORDER BY last_active_at DESC NULLS LAST, domain ASC
          LIMIT ${limit + 1}
        `;
      } else {
        rows = await this.sql<SiteListRow[]>`
          SELECT id, domain, registry_url, author_name, description,
                 created_at, updated_at, last_active_at, post_count,
                 recent_post_url, recent_post_title, recent_post_published_at
          FROM ds_sites_with_activity
          WHERE ${listed} AND (last_active_at IS NULL OR last_active_at <= ${snapshot})
          ORDER BY last_active_at DESC NULLS LAST, domain ASC
          LIMIT ${limit + 1}
        `;
      }
    }

    // Detect whether more pages exist by overfetching by 1.
    let nextCursor: string | null = null;
    if (exact && !filters.cursor) {
      const first = await this.sql<SiteListRow[]>`
        SELECT id, domain, registry_url, author_name, description,
               created_at, updated_at, last_active_at, post_count,
               recent_post_url, recent_post_title, recent_post_published_at
        FROM ds_sites_with_activity
        WHERE ${listed} AND ${handle} = ${exact}
        ORDER BY domain ASC
        LIMIT 1
      `;
      if (first.length > 0) rows = [first[0], ...rows];
    }
    if (rows.length > limit) {
      rows = rows.slice(0, limit);
      const last = rows[rows.length - 1];
      const cursorPayload =
        filters.sort === 'name'
          ? { name: last.author_name || last.domain, domain: last.domain }
          : { snapshot, last_active: last.last_active_at, domain: last.domain };
      nextCursor = btoa(JSON.stringify(cursorPayload))
        .replace(/\+/g, '-')
        .replace(/\//g, '_')
        .replace(/=+$/, '');
    }

    return { rows, next_cursor: nextCursor };
  }

  async ping(): Promise<void> {
    // A real table, not a bare SELECT 1: a connection set to another schema
    // answers that, and then fails every query the service makes.
    await this.sql`SELECT 1 FROM ds_registered_sites LIMIT 1`;
  }

  // ── Key History ────────────────────────────────────────────────────

  async insertKeyHistory(domain: string, publicKey: string, validFrom: Date, transitionSig: string | null): Promise<number> {
    const rows = await this.sql`
      INSERT INTO ds_key_history (domain, public_key, valid_from, transition_sig)
      VALUES (${domain.toLowerCase()}, ${publicKey}, ${validFrom}, ${transitionSig})
      RETURNING id
    `;
    return rows[0].id as number;
  }

  async getCurrentKey(domain: string): Promise<KeyHistoryRecord | null> {
    const rows = await this.sql`
      SELECT * FROM ds_key_history
      WHERE domain = ${domain.toLowerCase()} AND valid_until IS NULL
      LIMIT 1
    `;
    return rows.length > 0 ? this.mapKeyHistoryRow(rows[0]) : null;
  }

  async keyKnownElsewhere(publicKey: string, domain: string): Promise<boolean> {
    // By the key itself: the text is as the site published it, with any comment
    // and spacing. Every Ed25519 key is this prefix and 43 characters more.
    const key = 'AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43}';
    const rows = await this.sql`
      SELECT 1 FROM ds_key_history
      WHERE substring(public_key from ${key}) = substring(${publicKey} from ${key})
        AND domain <> ${domain.toLowerCase()}
      LIMIT 1
    `;
    return rows.length > 0;
  }

  async getKeyHistory(domain: string): Promise<WitnessedKeyRecord[]> {
    // Named columns, not SELECT *: this feeds a public endpoint, and what is
    // never selected cannot be served.
    const rows = await this.sql`
      SELECT public_key, valid_from, valid_until, transition_sig, created_at
      FROM ds_key_history
      WHERE domain = ${domain.toLowerCase()}
      ORDER BY valid_from ASC
    `;
    return rows.map((r: Record<string, unknown>) => ({
      public_key: r.public_key as string,
      valid_from: this.toISO(r.valid_from),
      valid_until: r.valid_until ? this.toISO(r.valid_until) : null,
      transition_sig: r.transition_sig as string | null,
      created_at: this.toISO(r.created_at),
    }));
  }

  async closeKey(keyId: number, validUntil: Date): Promise<void> {
    await this.sql`
      UPDATE ds_key_history SET valid_until = ${validUntil} WHERE id = ${keyId}
    `;
  }

  async rotateKey(oldKeyId: number, domain: string, newPublicKey: string, now: Date, transitionSig: string): Promise<number | null> {
    return await this.sql.begin(async (sql: ReturnType<typeof postgres>) => {
      // Only while the old key is still the open one: of two rotations sent at
      // once, the second finds it closed and changes nothing.
      const closed = await sql`
        UPDATE ds_key_history SET valid_until = ${now}
        WHERE id = ${oldKeyId} AND valid_until IS NULL
        RETURNING id
      `;
      if (closed.length === 0) return null;
      // created_at is stamped with `now` rather than the column default so it is
      // the same instant the rotation's witness signs as witnessed_at
      // — one observation, one date, identical in both places.
      const rows = await sql`
        INSERT INTO ds_key_history (domain, public_key, valid_from, transition_sig, created_at)
        VALUES (${domain.toLowerCase()}, ${newPublicKey}, ${now}, ${transitionSig}, ${now})
        RETURNING id
      `;
      return rows[0].id as number;
    });
  }

  // ── Content ──────────────────────────────────────────────────────────

  async getContentByTypeAndUrl(type: string, url: string): Promise<ContentRecord | null> {
    const rows = await this.sql`
      SELECT * FROM ds_content_metadata
      WHERE type = ${type} AND url = ${url}
      LIMIT 1
    `;
    return rows.length > 0 ? this.mapContentRow(rows[0]) : null;
  }

  async queryContent(filters: ContentQueryFilters): Promise<ContentRecord[]> {
    return this.timed('queryContent', async () => {
      const fragments = [
        this.sql`type = ${filters.type}`,
        this.sql`status = 'active'`,
      ];

      if (filters.actor) {
        fragments.push(this.sql`actor = ${filters.actor}`);
      }
      if (filters.listing) {
        fragments.push(this.listingSQL('actor', filters.listing));
      }

      for (const mf of filters.metadataFilters) {
        fragments.push(this.sql`metadata->>${ mf.key } = ${ mf.value }`);
      }

      // A title search: every word must begin a word of the title, as the
      // site directory's search matches names (searchWordPatterns).
      const patterns = searchWordPatterns(filters.search ?? '');
      if (patterns !== null) {
        fragments.push(this.sql`NOT EXISTS (
          SELECT 1 FROM unnest(${patterns}::text[]) AS w(re)
          WHERE NOT (LOWER(COALESCE(metadata->>'title', '')) ~ w.re))`);
      }

      const where = fragments.reduce((a, b) => this.sql`${a} AND ${b}`);

      const rows = await this.sql`
        SELECT * FROM ds_content_metadata
        WHERE ${where}
        ORDER BY updated_at DESC, id DESC -- id breaks ties, so offset paging (Clerk) never overlaps or skips
        LIMIT ${filters.limit} OFFSET ${filters.offset}
      `;
      return rows.map((r: Record<string, unknown>) => this.mapContentRow(r));
    });
  }

  async upsertContent(content: NewContentInput): Promise<ContentRecord | null> {
    const signedAt = content.signed_at ?? null;
    const rows = await this.sql`
      INSERT INTO ds_content_metadata (
        type, url, version, actor, author, signature,
        signature_verified, key_id, metadata,
        service_attestation, attestation_key_id, attested_at, last_signed_at
      ) VALUES (
        ${content.type}, ${content.url}, ${content.version},
        ${content.actor}, ${content.author}, ${content.signature},
        ${content.signature_verified}, ${content.key_id},
        ${this.sql.json(content.metadata)},
        ${content.service_attestation ?? null}, ${content.attestation_key_id ?? null},
        ${content.attested_at ?? null}, ${signedAt}
      )
      ON CONFLICT (type, url) DO UPDATE SET
        version = EXCLUDED.version,
        author = EXCLUDED.author,
        signature = EXCLUDED.signature,
        signature_verified = EXCLUDED.signature_verified,
        key_id = EXCLUDED.key_id,
        metadata = EXCLUDED.metadata,
        service_attestation = EXCLUDED.service_attestation,
        attestation_key_id = EXCLUDED.attestation_key_id,
        attested_at = EXCLUDED.attested_at,
        last_signed_at = COALESCE(EXCLUDED.last_signed_at, ds_content_metadata.last_signed_at),
        status = 'active',
        removed_at = NULL,
        updated_at = NOW()
      WHERE CASE
        WHEN EXCLUDED.last_signed_at IS NULL THEN ds_content_metadata.status = 'active'
        ELSE ds_content_metadata.last_signed_at IS NULL
          OR EXCLUDED.last_signed_at > ds_content_metadata.last_signed_at
      END
      RETURNING *
    `;
    return rows.length > 0 ? this.mapContentRow(rows[0]) : null;
  }

  async getContentRegistrationState(type: string, url: string): Promise<ContentRegistrationState | null> {
    const rows = await this.sql`
      SELECT status, signature, last_signed_at, service_attestation, attestation_key_id, attested_at
      FROM ds_content_metadata WHERE type = ${type} AND url = ${url}
    `;
    if (rows.length === 0) return null;
    const r = rows[0];
    return {
      status: r.status as string,
      signature: r.signature as string,
      last_signed_at: r.last_signed_at ? this.toISO(r.last_signed_at) : null,
      service_attestation: r.service_attestation as string | null,
      attestation_key_id: r.attestation_key_id as string | null,
      attested_at: r.attested_at as string | null,
    };
  }

  async listRegistrationSignatures(actor: string, url: string): Promise<string[]> {
    // Compared in code, not in SQL: one signature can be written as many
    // different texts that all verify (sameSignature).
    const rows = await this.sql`
      SELECT signature FROM ds_events
      WHERE actor = ${actor} AND type = ANY(${[...REGISTRATION_SIGNED_EVENTS]}) AND payload->>'url' = ${url}
      UNION
      SELECT signature FROM ds_events_archive
      WHERE actor = ${actor} AND type = ANY(${[...REGISTRATION_SIGNED_EVENTS]}) AND payload->>'url' = ${url}
    `;
    return rows.map((r: Record<string, unknown>) => r.signature as string);
  }

  async listSiteRegistrationSignatures(domain: string): Promise<string[]> {
    const types = ['pub.polis.site.registered', 'pub.polis.site.reregistered'];
    const rows = await this.sql`
      SELECT signature FROM ds_events WHERE actor = ${domain} AND type = ANY(${types})
      UNION
      SELECT signature FROM ds_events_archive WHERE actor = ${domain} AND type = ANY(${types})
    `;
    return rows.map((r: Record<string, unknown>) => r.signature as string);
  }

  async deleteContent(type: string, url: string): Promise<void> {
    await this.sql`
      DELETE FROM ds_content_metadata WHERE type = ${type} AND url = ${url}
    `;
  }

  async softDeleteContent(type: string, url: string, signedAt: string): Promise<boolean> {
    const rows = await this.sql`
      UPDATE ds_content_metadata
      SET status = 'removed', removed_at = NOW(), last_signed_at = ${signedAt}
      WHERE type = ${type} AND url = ${url}
        AND (last_signed_at IS NULL OR last_signed_at <= ${signedAt})
      RETURNING id
    `;
    return rows.length > 0;
  }

  async unpublishContent(type: string, url: string, signedAt: string): Promise<boolean> {
    const rows = await this.sql`
      UPDATE ds_content_metadata
      SET status = 'unpublished', removed_at = NOW(), last_signed_at = ${signedAt}
      WHERE type = ${type} AND url = ${url}
        AND (last_signed_at IS NULL OR last_signed_at <= ${signedAt})
      RETURNING id
    `;
    return rows.length > 0;
  }

  async orphanBlessingsForPost(postUrl: string): Promise<{ orphaned: number; denied: number }> {
    const orphanedResult = await this.sql`
      UPDATE ds_relationship_metadata
      SET status = 'orphaned', updated_at = NOW()
      WHERE type = 'pub.polis.comment.blessing'
        AND target_url = ${postUrl}
        AND status = 'granted'
    `;
    const deniedResult = await this.sql`
      UPDATE ds_relationship_metadata
      SET status = 'denied', updated_at = NOW()
      WHERE type = 'pub.polis.comment.blessing'
        AND target_url = ${postUrl}
        AND status = 'pending'
    `;
    return {
      orphaned: orphanedResult.count,
      denied: deniedResult.count,
    };
  }

  async resetCommentBlessing(commentUrl: string): Promise<void> {
    await this.sql`
      UPDATE ds_relationship_metadata
      SET status = 'pending', updated_at = NOW()
      WHERE type = 'pub.polis.comment.blessing'
        AND source_url = ${commentUrl}
    `;
  }

  // ── Relationships ────────────────────────────────────────────────────

  async getRelationship(
    type: string,
    sourceUrl: string,
    targetUrl: string,
  ): Promise<(RelationshipRecord & { last_signed_at?: string | null }) | null> {
    const rows = await this.sql`
      SELECT * FROM ds_relationship_metadata
      WHERE type = ${type} AND source_url = ${sourceUrl} AND target_url = ${targetUrl}
      LIMIT 1
    `;
    if (rows.length === 0) return null;
    return {
      ...this.mapRelationshipRow(rows[0]),
      last_signed_at: rows[0].last_signed_at ? this.toISO(rows[0].last_signed_at) : null,
    };
  }

  async queryRelationships(filters: RelationshipQueryFilters): Promise<RelationshipRecord[]> {
    return this.timed('queryRelationships', async () => {
      const fragments = [this.sql`type = ${filters.type}`];

      if (filters.actor) fragments.push(this.sql`actor = ${filters.actor}`);
      if (filters.status) fragments.push(this.sql`status = ${filters.status}`);
      if (filters.target_url) fragments.push(this.sql`target_url = ${filters.target_url}`);
      if (filters.source_url) fragments.push(this.sql`source_url = ${filters.source_url}`);
      if (filters.scope_domain) {
        // relationshipVisibleTo (core/handlers/relationships.ts), in SQL and before
        // LIMIT/OFFSET. The host is the authority minus userinfo and port,
        // lowercased, as URL.hostname gives it.
        const d = filters.scope_domain;
        fragments.push(this.sql`(
          status = 'granted'
          OR actor = ${d}
          OR lower(substring(source_url from '^[A-Za-z][A-Za-z0-9+.-]*://(?:[^@/?#]*@)?([^/:?#]+)')) = ${d}
          OR lower(substring(target_url from '^[A-Za-z][A-Za-z0-9+.-]*://(?:[^@/?#]*@)?([^/:?#]+)')) = ${d}
        )`);
      }

      const where = fragments.reduce((a, b) => this.sql`${a} AND ${b}`);

      const rows = await this.sql`
        SELECT * FROM ds_relationship_metadata
        WHERE ${where}
        ORDER BY updated_at DESC, id DESC -- id breaks ties, so pages never overlap or skip
        LIMIT ${filters.limit} OFFSET ${filters.offset}
      `;
      return rows.map((r: Record<string, unknown>) => this.mapRelationshipRow(r));
    });
  }

  async upsertRelationship(rel: NewRelationshipInput): Promise<RelationshipRecord> {
    const rows = await this.sql`
      INSERT INTO ds_relationship_metadata (
        type, source_url, target_url, actor, status, signature, metadata
      ) VALUES (
        ${rel.type}, ${rel.source_url}, ${rel.target_url},
        ${rel.actor}, ${rel.status}, ${rel.signature},
        ${this.sql.json(rel.metadata)}
      )
      ON CONFLICT (type, source_url, target_url) DO UPDATE SET
        status = EXCLUDED.status,
        signature = EXCLUDED.signature,
        metadata = EXCLUDED.metadata,
        updated_at = NOW()
      WHERE EXCLUDED.status IS DISTINCT FROM 'pending'
         OR ds_relationship_metadata.status NOT IN ('granted', 'denied')
      RETURNING *
    `;
    if (rows.length > 0) return this.mapRelationshipRow(rows[0]);
    const decided = await this.sql`
      SELECT * FROM ds_relationship_metadata
      WHERE type = ${rel.type} AND source_url = ${rel.source_url} AND target_url = ${rel.target_url}
    `;
    return this.mapRelationshipRow(decided[0]);
  }

  async updateRelationshipStatus(
    type: string,
    sourceUrl: string,
    targetUrl: string,
    status: string,
    signature: string,
    signedAt: string,
    expectedStatus?: string,
  ): Promise<RelationshipRecord | null> {
    const rows = await this.sql`
      UPDATE ds_relationship_metadata
      SET status = ${status}, signature = ${signature}, last_signed_at = ${signedAt}::timestamptz, updated_at = NOW()
      WHERE type = ${type} AND source_url = ${sourceUrl} AND target_url = ${targetUrl}
        AND (${expectedStatus ?? null}::text IS NULL OR status = ${expectedStatus ?? null})
        AND (last_signed_at IS NULL OR last_signed_at < ${signedAt}::timestamptz)
      RETURNING *
    `;
    return rows.length > 0 ? this.mapRelationshipRow(rows[0]) : null;
  }

  async deleteRelationshipsForContent(url: string): Promise<void> {
    await this.sql`
      DELETE FROM ds_relationship_metadata
      WHERE source_url = ${url} OR target_url = ${url}
    `;
  }

  async getCommentCounts(urls: string[]): Promise<Map<string, number>> {
    if (urls.length === 0) return new Map();
    return this.timed('getCommentCounts', async () => {
      const rows = await this.sql`
        SELECT
          metadata->>'in_reply_to' AS post_url,
          COUNT(*) AS total
        FROM ds_content_metadata
        WHERE type = 'pub.polis.comment'
          AND status = 'active'
          AND metadata ? 'in_reply_to'
          AND metadata->>'in_reply_to' = ANY(${urls})
        GROUP BY metadata->>'in_reply_to'
      `;
      const map = new Map<string, number>();
      for (const r of rows) {
        map.set(r.post_url as string, Number(r.total));
      }
      return map;
    });
  }

  async getLatestComments(urls: string[]): Promise<Map<string, LatestComment>> {
    if (urls.length === 0) return new Map();
    return this.timed('getLatestComments', async () => {
      // DISTINCT ON collapses to one row per post; the ORDER BY picks the
      // most-recent comment by published timestamp (created_at tiebreaker).
      // Served by the composite partial index
      // idx_ds_content_metadata_latest_comment as an index scan with no sort.
      const rows = await this.sql`
        SELECT DISTINCT ON (metadata->>'in_reply_to')
          metadata->>'in_reply_to' AS post_url,
          url,
          actor,
          version,
          metadata->>'timestamp' AS published
        FROM ds_content_metadata
        WHERE type = 'pub.polis.comment'
          AND status = 'active'
          AND metadata ? 'in_reply_to'
          AND metadata->>'in_reply_to' = ANY(${urls})
        ORDER BY
          metadata->>'in_reply_to',
          (metadata->>'timestamp') DESC NULLS LAST,
          created_at DESC
      `;
      const map = new Map<string, LatestComment>();
      for (const r of rows) {
        map.set(r.post_url as string, {
          url: r.url as string,
          author_domain: r.actor as string,
          published: (r.published as string | null) ?? null,
          version: r.version as string,
        });
      }
      return map;
    });
  }

  async listProjections(filter: { source?: string; display?: string; all?: boolean }): Promise<ProjectionClaim[]> {
    return this.timed('listProjections', async () => {
      const all = filter.all === true;
      const bySource = filter.source !== undefined;
      const value = (bySource ? filter.source : filter.display) ?? '';
      // Served by idx_ds_content_metadata_projection_display (by display) and
      // the (type, actor) access path (by source). A withdrawal is its own
      // attestation row whose subject is the withdrawn record's URL.
      const rows = await this.sql`
        SELECT p.actor, p.url, p.version, p.metadata->>'subject' AS display,
               p.created_at, p.service_attestation
        FROM ds_content_metadata p
        WHERE p.type = 'pub.polis.attestation'
          AND p.status = 'active'
          AND p.metadata->>'predicate' = 'pub.polis.attestation.projection'
          AND ${all ? this.sql`TRUE` : bySource ? this.sql`p.actor = ${value}` : this.sql`p.metadata->>'subject' = ${value}`}
          AND NOT EXISTS (
            SELECT 1 FROM ds_content_metadata w
            WHERE w.type = 'pub.polis.attestation'
              AND w.status = 'active'
              AND w.actor = p.actor
              AND w.metadata->>'predicate' = 'pub.polis.attestation.withdrawal'
              AND w.metadata->>'subject' = p.url
          )
        ORDER BY p.created_at DESC
        LIMIT ${all ? 1000 : 100}
      `;
      return rows.map((r: Record<string, unknown>) => ({
        source: r.actor as string,
        display: r.display as string,
        url: r.url as string,
        version: r.version as string,
        registered_at: r.created_at instanceof Date ? r.created_at.toISOString() : String(r.created_at),
        service_attestation: (r.service_attestation as string | null) ?? null,
      }));
    });
  }

  // ── Stream / Events ──────────────────────────────────────────────────

  async queryEvents(filters: StreamQueryFilters): Promise<StreamEvent[]> {
    return this.timed('queryEvents', async () => {
      // Build parameterized query using postgres.js tagged template fragments
      const fragments = [];

      if (filters.since && filters.since !== '0') {
        fragments.push(this.sql`id > ${parseInt(filters.since, 10)}`);
      }
      if (filters.newestFirst && filters.before && filters.before !== '0') {
        fragments.push(this.sql`id < ${parseInt(filters.before, 10)}`);
      }
      if (filters.types && filters.types.length > 0) {
        fragments.push(this.sql`type = ANY(${filters.types})`);
      }
      if (filters.actors && filters.actors.length > 0) {
        fragments.push(this.sql`actor = ANY(${filters.actors})`);
      }
      if (filters.listing) {
        fragments.push(this.listingSQL('actor', filters.listing));
      }
      if (filters.targetDomain) {
        fragments.push(this.sql`payload->>'target_domain' = ${filters.targetDomain}`);
      }
      if (filters.sourceDomain) {
        fragments.push(this.sql`actor = ${filters.sourceDomain}`);
      }
      if (filters.involvedDomain) {
        fragments.push(this.sql`(
          payload->>'target_domain' = ${filters.involvedDomain}
          OR actor = ${filters.involvedDomain}
        )`);
      }

      if (filters.createdAfter) {
        fragments.push(this.sql`created_at >= ${filters.createdAfter}`);
      }

      // Denial visibility: exclude pub.polis.comment.blessing.denied unless caller is involved
      if (filters.visibleDenialsDomain) {
        fragments.push(this.sql`(
          type != 'pub.polis.comment.blessing.denied' OR (
            payload->>'target_domain' = ${filters.visibleDenialsDomain} OR
            payload->>'source_domain' = ${filters.visibleDenialsDomain}
          )
        )`);
      } else if (filters.visibleDenialsDomain === null) {
        // Unauthenticated: exclude all denials
        fragments.push(this.sql`type != 'pub.polis.comment.blessing.denied'`);
      }

      const where = fragments.length > 0
        ? this.sql`WHERE ${fragments.reduce((a, b) => this.sql`${a} AND ${b}`)}`
        : this.sql``;

      // Newest first is the latest events, paged backwards with `before`;
      // otherwise oldest first from `since`, the order every sync relies on.
      const rows = filters.newestFirst
        ? await this.sql`
          SELECT * FROM ds_events
          ${where}
          ORDER BY id DESC
          LIMIT ${filters.limit}
        `
        : await this.sql`
          SELECT * FROM ds_events
          ${where}
          ORDER BY id ASC
          LIMIT ${filters.limit}
        `;
      return rows.map((r: Record<string, unknown>) => this.mapEventRow(r));
    });
  }

  async queryEventsUnified(filters: StreamUnifiedFilters): Promise<StreamEvent[]> {
    return this.timed('queryEventsUnified', async () => {
      const andFragments = [];
      const orFragments = [];

      // AND clauses: since, types, denial visibility
      if (filters.since && filters.since !== '0') {
        andFragments.push(this.sql`id > ${parseInt(filters.since, 10)}`);
      }
      if (filters.types && filters.types.length > 0) {
        andFragments.push(this.sql`type = ANY(${filters.types})`);
      }

      // OR clauses: involved domain + followed actors
      if (filters.involvedDomain) {
        orFragments.push(this.sql`payload->>'target_domain' = ${filters.involvedDomain}`);
        orFragments.push(this.sql`actor = ${filters.involvedDomain}`);
      }
      if (filters.actors && filters.actors.length > 0) {
        orFragments.push(this.sql`actor = ANY(${filters.actors})`);
      }

      // Combine OR fragments
      if (orFragments.length > 0) {
        const orClause = orFragments.reduce((a, b) => this.sql`${a} OR ${b}`);
        andFragments.push(this.sql`(${orClause})`);
      }

      // Denial visibility
      if (filters.visibleDenialsDomain) {
        andFragments.push(this.sql`(
          type != 'pub.polis.comment.blessing.denied' OR (
            payload->>'target_domain' = ${filters.visibleDenialsDomain} OR
            payload->>'source_domain' = ${filters.visibleDenialsDomain}
          )
        )`);
      } else if (filters.visibleDenialsDomain === null) {
        andFragments.push(this.sql`type != 'pub.polis.comment.blessing.denied'`);
      }

      const where = andFragments.length > 0
        ? this.sql`WHERE ${andFragments.reduce((a, b) => this.sql`${a} AND ${b}`)}`
        : this.sql``;

      const rows = await this.sql`
        SELECT * FROM ds_events
        ${where}
        ORDER BY id ASC
        LIMIT ${filters.limit}
      `;
      return rows.map((r: Record<string, unknown>) => this.mapEventRow(r));
    });
  }

  async insertEvent(event: NewEventInput): Promise<StreamEvent | null> {
    return this.timed('insertEvent', async () => {
      // No catch: a failure (a schema mismatch, say) must reach emitEvent, which
      // logs `db`/`event_insert_failed` — the request still succeeds, because a
      // primary operation never fails over stream health (see the ⛔ block in
      // core/stream.ts). Returning null here once dropped every event without a
      // log line, and that silence is what this exists to prevent.
      const rows = await this.sql`
        INSERT INTO ds_events (type, actor, signature, payload, signed_by, principal, authority)
        VALUES (${event.type}, ${event.actor}, ${event.signature}, ${this.sql.json(event.payload)},
                ${event.signed_by}, ${event.principal}, ${event.authority})
        RETURNING *
      `;
      return rows.length > 0 ? this.mapEventRow(rows[0]) : null;
    });
  }

  async findCustodyGrant(principal: string, agent: string): Promise<CustodyGrantRow | null> {
    return this.timed('findCustodyGrant', async () => {
      // Registration rows only: a grant's signature was verified when
      // it was registered, and a withdrawal is itself a registered row. No fetch,
      // no cache — and no chain verification.
      const subject = `https://${agent.toLowerCase()}`;
      const rows = await this.sql`
        SELECT g.url,
               EXISTS (
                 SELECT 1 FROM ds_content_metadata w
                 WHERE w.type = 'pub.polis.attestation'
                   AND w.actor = g.actor
                   AND w.status = 'active'
                   AND w.metadata->>'predicate' = 'pub.polis.attestation.withdrawal'
                   AND w.metadata->>'subject' = g.url
               ) AS withdrawn
        FROM ds_content_metadata g
        WHERE g.type = 'pub.polis.attestation'
          AND g.actor = ${principal.toLowerCase()}
          AND g.status = 'active'
          AND g.metadata->>'predicate' = 'pub.polis.attestation.custody-grant'
          AND g.metadata->>'subject' IN (${subject}, ${subject + '/'})
        ORDER BY withdrawn ASC, g.created_at DESC
        LIMIT 1
      `;
      if (rows.length === 0) return null;
      return { url: rows[0].url as string, withdrawn: rows[0].withdrawn as boolean };
    });
  }

  async findAgentGrant(principal: string, grantUrl: string): Promise<{ url: string; withdrawn: boolean } | null> {
    return this.timed('findAgentGrant', async () => {
      // Registration rows only (the shape of findCustodyGrant): the
      // grant's signature was verified when it was registered, and a withdrawal
      // is itself a registered row naming the grant's URL as its subject.
      const rows = await this.sql`
        SELECT g.url,
               EXISTS (
                 SELECT 1 FROM ds_content_metadata w
                 WHERE w.type = 'pub.polis.attestation'
                   AND w.actor = g.actor
                   AND w.status = 'active'
                   AND w.metadata->>'predicate' = 'pub.polis.attestation.withdrawal'
                   AND w.metadata->>'subject' = g.url
               ) AS withdrawn
        FROM ds_content_metadata g
        WHERE g.type = 'pub.polis.attestation'
          AND g.url = ${grantUrl}
          AND g.actor = ${principal.toLowerCase()}
          AND g.status = 'active'
          AND g.metadata->>'predicate' = 'pub.polis.attestation.grant'
        LIMIT 1
      `;
      if (rows.length === 0) return null;
      return { url: rows[0].url as string, withdrawn: rows[0].withdrawn as boolean };
    });
  }

  async getStreamHealth(): Promise<{
    latest_cursor: string;
    oldest_cursor: string;
    event_count: number;
  }> {
    // Two queries: cursors come from indexed MAX/MIN on a small subset
    // (Postgres can short-circuit via index scan), event_count uses
    // pg_class.reltuples to avoid a full table scan. Previous COUNT(*)
    // ran on every Fly internal /health probe (~6×/min × 24h = thousands
    // of full scans/day on a growing ds_events table). reltuples is an
    // estimate maintained by ANALYZE/autovacuum — accurate enough for
    // health-display purposes and O(1) regardless of table size. May
    // return -1 if ANALYZE has never run; we coerce that to 0.
    const cursorRows = await this.sql`
      SELECT
        COALESCE(MAX(id), 0) as latest,
        COALESCE(MIN(id), 0) as oldest
      FROM ds_events
    `;
    const countRows = await this.sql`
      SELECT GREATEST(reltuples::bigint, 0)::int as count
      FROM pg_class
      WHERE relname = 'ds_events'
    `;
    return {
      latest_cursor: String(cursorRows[0].latest),
      oldest_cursor: String(cursorRows[0].oldest),
      event_count: countRows[0]?.count ?? 0,
    };
  }

  async purgeEvents(filters: {
    actor?: string;
    type?: string;
    before?: string;
  }): Promise<number> {
    const fragments = [];
    if (filters.actor) fragments.push(this.sql`actor = ${filters.actor}`);
    if (filters.type) fragments.push(this.sql`type = ${filters.type}`);
    if (filters.before) fragments.push(this.sql`created_at < ${filters.before}`);

    if (fragments.length === 0) return 0;

    const where = fragments.reduce((a, b) => this.sql`${a} AND ${b}`);
    const result = await this.sql`
      DELETE FROM ds_events WHERE ${where}
    `;
    return result.count;
  }

  // ── Admin / Operator Policies ────────────────────────────────────────

  // Evaluation order: position ascending, ties by id. A row with no position
  // (older than the column, or written by an older instance mid-deploy) reads
  // as position = id, the order it always had.
  private mapOperatorPolicy(r: Record<string, unknown>): OperatorPolicy {
    return {
      id: Number(r.id),
      position: Number(r.position),
      active: r.active as boolean,
      policy: r.policy as string,
      reason: (r.reason as string) || null,
      created_at: String(r.created_at),
      updated_at: String(r.updated_at),
    };
  }

  async getOperatorPolicies(): Promise<OperatorPolicy[]> {
    const rows = await this.sql`
      SELECT id, COALESCE(position, id) AS position, active, policy, reason, created_at, updated_at
      FROM ds_operator_policies
      ORDER BY COALESCE(position, id), id
    `;
    return rows.map((r: Record<string, unknown>) => this.mapOperatorPolicy(r));
  }

  async listOperatorPolicies(opts: { limit: number; after?: { position: number; id: number } }): Promise<OperatorPolicy[]> {
    const after = opts.after;
    const rows = after
      ? await this.sql`
        SELECT id, COALESCE(position, id) AS position, active, policy, reason, created_at, updated_at
        FROM ds_operator_policies
        WHERE (COALESCE(position, id), id) > (${after.position}, ${after.id})
        ORDER BY COALESCE(position, id), id
        LIMIT ${opts.limit}
      `
      : await this.sql`
        SELECT id, COALESCE(position, id) AS position, active, policy, reason, created_at, updated_at
        FROM ds_operator_policies
        ORDER BY COALESCE(position, id), id
        LIMIT ${opts.limit}
      `;
    return rows.map((r: Record<string, unknown>) => this.mapOperatorPolicy(r));
  }

  /**
   * The position a row placed at `placement` takes, making room for it.
   * Runs inside the caller's transaction, after it has locked the table, so
   * two placements cannot interleave. `moving` is the row being moved (it is
   * left out of the arithmetic). Throws UnknownPolicyError for a `before` id
   * that does not exist.
   */
  private async placePolicy(
    sql: ReturnType<typeof postgres>,
    placement: PolicyPlacement,
    moving?: number,
  ): Promise<number> {
    const except = moving ?? 0;
    // Make every position explicit first, so the arithmetic below sees one order.
    await sql`UPDATE ds_operator_policies SET position = id WHERE position IS NULL`;
    if ('before' in placement) {
      const target = await sql`SELECT position FROM ds_operator_policies WHERE id = ${placement.before}`;
      if (target.length === 0) throw new UnknownPolicyError(placement.before);
      const p = Number(target[0].position);
      if (placement.before === moving) return p;
      await sql`
        UPDATE ds_operator_policies SET position = position + 1
        WHERE position >= ${p} AND id <> ${except}
      `;
      return p;
    }
    if (placement.at === 'first') {
      const r = await sql`SELECT MIN(position) AS p FROM ds_operator_policies WHERE id <> ${except}`;
      return r[0].p === null ? 1 : Number(r[0].p) - 1;
    }
    const r = await sql`SELECT MAX(position) AS p FROM ds_operator_policies WHERE id <> ${except}`;
    return r[0].p === null ? 1 : Number(r[0].p) + 1;
  }

  async addOperatorPolicy(
    policy: string,
    reason?: string,
    placement: PolicyPlacement = { at: 'last' },
  ): Promise<{ id: number; position: number }> {
    return await this.sql.begin(async (sql: ReturnType<typeof postgres>) => {
      await sql`LOCK TABLE ds_operator_policies IN SHARE ROW EXCLUSIVE MODE`;
      const position = await this.placePolicy(sql, placement);
      const rows = await sql`
        INSERT INTO ds_operator_policies (policy, reason, position)
        VALUES (${policy}, ${reason ?? null}, ${position})
        RETURNING id
      `;
      return { id: Number(rows[0].id), position };
    });
  }

  async removeOperatorPolicy(id: number): Promise<boolean> {
    const result = await this.sql`DELETE FROM ds_operator_policies WHERE id = ${id}`;
    return result.count > 0;
  }

  async removeOperatorPoliciesByRule(rule: string): Promise<number> {
    const result = await this.sql`
      DELETE FROM ds_operator_policies WHERE LOWER(policy) = ${rule.toLowerCase()}
    `;
    return result.count;
  }

  async updateOperatorPolicy(id: number, changes: OperatorPolicyChanges): Promise<boolean> {
    return await this.sql.begin(async (sql: ReturnType<typeof postgres>) => {
      await sql`LOCK TABLE ds_operator_policies IN SHARE ROW EXCLUSIVE MODE`;
      const found = await sql`SELECT id FROM ds_operator_policies WHERE id = ${id}`;
      if (found.length === 0) return false;
      if (changes.placement) {
        const position = await this.placePolicy(sql, changes.placement, id);
        await sql`UPDATE ds_operator_policies SET position = ${position} WHERE id = ${id}`;
      }
      if (changes.active !== undefined) {
        await sql`UPDATE ds_operator_policies SET active = ${changes.active} WHERE id = ${id}`;
      }
      if (changes.policy !== undefined) {
        await sql`UPDATE ds_operator_policies SET policy = ${changes.policy} WHERE id = ${id}`;
      }
      if (changes.reason !== undefined) {
        await sql`UPDATE ds_operator_policies SET reason = ${changes.reason} WHERE id = ${id}`;
      }
      return true;
    });
  }

  // ── Write pause (write-pause.ts) ─────────────────────────────────────

  async getWritePause(): Promise<WritePauseState> {
    const rows = await this.sql`SELECT reason, paused_at FROM ds_write_pause`;
    if (rows.length === 0) return { paused: false };
    return { paused: true, reason: rows[0].reason as string, since: new Date(rows[0].paused_at).toISOString() };
  }

  /** Pause writes, or change the reason of a pause already on (which keeps its start). */
  async pauseWrites(reason: string): Promise<void> {
    await this.sql`
      INSERT INTO ds_write_pause (reason) VALUES (${reason})
      ON CONFLICT (only_row) DO UPDATE SET reason = EXCLUDED.reason
    `;
  }

  /** Resume writes. False when they were not paused. */
  async resumeWrites(): Promise<boolean> {
    return (await this.sql`DELETE FROM ds_write_pause`).count > 0;
  }

  // ── Rate Limiting ────────────────────────────────────────────────────

  async checkRateLimit(
    domain: string,
    endpoint: string,
    limit: number,
    windowSeconds: number,
  ): Promise<RateLimitResult> {
    const rows = await this.sql`
      SELECT increment_rate_limit(${domain}, ${endpoint}, ${limit}, ${windowSeconds}) as result
    `;
    const result = rows[0].result;
    return {
      allowed: result.allowed,
      current_count: result.current_count,
      limit: result.limit,
      retry_after_seconds: result.retry_after_seconds,
    };
  }

  async checkContentQuota(actor: string, limit: number, windowDays: number): Promise<RateLimitResult> {
    // Every status counts (an unpublished row still occupies the index). Rows
    // are numbered oldest-first; at count n >= limit, row n - limit + 1 is the
    // one whose ageing out brings the count to limit - 1, so its expiry is the
    // honest retry-after. Read-only: counts rows, never a counter that drifts.
    const rows = await this.sql`
      WITH w AS (
        SELECT created_at,
               ROW_NUMBER() OVER (ORDER BY created_at ASC) AS rn,
               COUNT(*) OVER () AS n
        FROM ds_content_metadata
        WHERE actor = ${actor}
          AND created_at > NOW() - (${windowDays}::int * INTERVAL '1 day')
      )
      SELECT
        COALESCE(MAX(n), 0)::int AS current_count,
        MAX(CEIL(EXTRACT(EPOCH FROM (created_at + (${windowDays}::int * INTERVAL '1 day') - NOW()))))
          FILTER (WHERE rn = n - ${limit}::int + 1)::int AS retry_after_seconds
      FROM w
    `;
    const count = rows[0].current_count as number;
    if (count < limit) {
      return { allowed: true, current_count: count, limit };
    }
    const retry = rows[0].retry_after_seconds as number | null;
    return {
      allowed: false,
      current_count: count,
      limit,
      retry_after_seconds: Math.max(1, retry ?? windowDays * 86400),
    };
  }

  async cleanupRateLimits(retentionHours: number): Promise<number> {
    const rows = await this.sql`
      SELECT cleanup_rate_limits(${retentionHours}) as deleted_count
    `;
    return rows[0].deleted_count;
  }

  async archiveEvents(archiveAfterDays: number): Promise<number> {
    const rows = await this.sql`
      SELECT archive_events(${archiveAfterDays}) as archived_count
    `;
    return rows[0].archived_count;
  }

  async followedTargets(actor: string): Promise<string[]> {
    return this.timed('followedTargets', async () => {
      // Union hot + archive so follows whose announce aged past the 90-day
      // retention window still count. archive_events moves rows (DELETE +
      // INSERT), so every event id lives in exactly one table — UNION ALL
      // never counts one twice. ⛔ The LATEST event for a target decides, never a
      // sum of announcements and removals: under a sum, an announcement sent
      // twice outlives the unfollow. publishToStream refuses a follow event
      // signed before the last one it took, so the latest received is also the
      // latest signed. Index-backed via idx_ds_events_type_actor (inherited by
      // the archive table through LIKE ... INCLUDING ALL).
      // Domains are case-insensitive: following.json normalizes to lowercase
      // and the follower projection lowercases target_domain, so a follow
      // announced under two casings (e.g. "Vdibart.polis.pub" and
      // "vdibart.polis.pub") is ONE edge. Group + return the lowercased form so
      // the count matches following.json and dual-cased duplicates collapse.
      const rows = await this.sql`
        SELECT target FROM (
          SELECT DISTINCT ON (lower(payload->>'target_domain')) lower(payload->>'target_domain') AS target, type
          FROM (
            SELECT id, type, actor, payload FROM ds_events
            UNION ALL
            SELECT id, type, actor, payload FROM ds_events_archive
          ) e
          WHERE actor = ${actor}
            AND type IN ('pub.polis.follow.announced', 'pub.polis.follow.removed')
            AND payload->>'target_domain' IS NOT NULL
          ORDER BY lower(payload->>'target_domain'), id DESC
        ) t
        WHERE type = 'pub.polis.follow.announced'
      `;
      return rows.map((r: Record<string, unknown>) => r.target as string);
    });
  }

  async listEventSignatures(actor: string, type: string, payload?: Record<string, unknown>): Promise<string[]> {
    const same = payload === undefined ? this.sql`TRUE` : this.sql`payload = ${this.sql.json(payload)}::jsonb`;
    const rows = await this.sql`
      SELECT signature FROM ds_events WHERE actor = ${actor} AND type = ${type} AND ${same}
      UNION ALL
      SELECT signature FROM ds_events_archive WHERE actor = ${actor} AND type = ${type} AND ${same}
    `;
    return rows.map((r: Record<string, unknown>) => r.signature as string);
  }

  async lastFollowSignedAt(actor: string, target: string): Promise<string | null> {
    // The recent table alone: a request is refused five minutes after it was
    // signed, so nothing archived can be newer than one that got this far.
    const rows = await this.sql`
      SELECT payload->>'timestamp' AS signed_at FROM ds_events
      WHERE actor = ${actor}
        AND type IN ('pub.polis.follow.announced', 'pub.polis.follow.removed')
        AND lower(payload->>'target_domain') = ${target.toLowerCase()}
      ORDER BY id DESC LIMIT 1
    `;
    return (rows[0]?.signed_at as string | undefined) ?? null;
  }

  async insertAuditLog(entry: {
    action: string;
    params: Record<string, unknown>;
    ip: string;
    result: 'success' | 'refused' | 'not_found' | 'error';
    detail?: string;
  }): Promise<void> {
    await this.sql`
      INSERT INTO admin_audit_log (action, params, ip, result, detail)
      VALUES (${entry.action}, ${this.sql.json(entry.params)}, ${entry.ip}, ${entry.result}, ${entry.detail ?? null})
    `;
  }

  // ── DS Key Management ──────────────────────────────────────────────

  async getDSKey(keyId: string): Promise<{ key_id: string; public_key: string; active: boolean } | null> {
    const rows = await this.sql`
      SELECT key_id, public_key, active FROM admin_ds_keys WHERE key_id = ${keyId}
    `;
    if (rows.length === 0) return null;
    return {
      key_id: rows[0].key_id as string,
      public_key: rows[0].public_key as string,
      active: rows[0].active as boolean,
    };
  }

  async insertDSKey(keyId: string, publicKey: string): Promise<void> {
    await this.sql`
      INSERT INTO admin_ds_keys (key_id, public_key, active)
      VALUES (${keyId}, ${publicKey}, true)
      ON CONFLICT (key_id) DO UPDATE SET public_key = EXCLUDED.public_key, active = true
    `;
  }

  /** When admin_ds_keys first recorded this key, as an ISO string; null if never. */
  async getDSKeyCreatedAt(keyId: string): Promise<string | null> {
    const rows = await this.sql`SELECT created_at FROM admin_ds_keys WHERE key_id = ${keyId}`;
    if (rows.length === 0) return null;
    return new Date(rows[0].created_at as string).toISOString();
  }

  // ── DS key history (core/ds_key_history.ts DSKeyHistoryStore) ─────────

  async listDSKeyHistory(): Promise<DSKeyHistoryRow[]> {
    const rows = await this.sql`
      SELECT epoch, key_id, public_key, valid_from, transition_sig, staged
      FROM admin_ds_key_history ORDER BY epoch ASC
    `;
    return rows.map((r: Record<string, unknown>) => ({
      epoch: Number(r.epoch),
      key_id: r.key_id as string,
      public_key: r.public_key as string,
      valid_from: r.valid_from as string,
      transition_sig: (r.transition_sig as string | null) ?? null,
      staged: r.staged as boolean,
    }));
  }

  async insertDSKeyHistoryRow(row: DSKeyHistoryRow): Promise<void> {
    await this.sql`
      INSERT INTO admin_ds_key_history (epoch, key_id, public_key, valid_from, transition_sig, staged)
      VALUES (${row.epoch}, ${row.key_id}, ${row.public_key}, ${row.valid_from}, ${row.transition_sig}, ${row.staged})
    `;
  }

  async deleteStagedDSKeyHistory(): Promise<void> {
    await this.sql`DELETE FROM admin_ds_key_history WHERE staged = true`;
  }

  async unstageDSKeyHistory(epoch: number): Promise<void> {
    await this.sql`UPDATE admin_ds_key_history SET staged = false WHERE epoch = ${epoch} AND staged = true`;
  }

  async deactivateDSKey(keyId: string): Promise<void> {
    await this.sql`
      UPDATE admin_ds_keys SET active = false WHERE key_id = ${keyId}
    `;
  }

  async setAttestationKeyId(domain: string, keyId: string): Promise<void> {
    await this.sql`
      UPDATE ds_registered_sites SET attestation_key_id = ${keyId} WHERE domain = ${domain}
    `;
  }

  async registerSiteAtomic(
    site: NewSiteInput,
    publicKey: string,
    dsKeyId: string,
    isNew: boolean,
  ): Promise<RegisteredSiteRow> {
    return await this.sql.begin(async (sql: ReturnType<typeof postgres>) => {
      // attestation_key_id is folded into the upsert so registration is one
      // round-trip instead of UPSERT + UPDATE. The trailing UPDATE used to
      // run unconditionally inside the same transaction, which was a wasted
      // round-trip on every registration (a hot path during onboarding).
      const rows = await sql`
        INSERT INTO ds_registered_sites (
          domain, registry_url, email, author_name, description,
          registration_version, registration_payload, owner_signature, service_attestation,
          attestation_key_id
        ) VALUES (
          ${site.domain}, ${site.registry_url},
          ${site.email}, ${site.author_name}, ${site.description},
          ${site.registration_version}, ${sql.json(site.registration_payload)},
          ${site.owner_signature}, ${site.service_attestation},
          ${dsKeyId}
        )
        ON CONFLICT (domain) DO UPDATE SET
          registry_url = EXCLUDED.registry_url,
          email = EXCLUDED.email,
          author_name = EXCLUDED.author_name,
          description = EXCLUDED.description,
          registration_version = EXCLUDED.registration_version,
          registration_payload = EXCLUDED.registration_payload,
          owner_signature = EXCLUDED.owner_signature,
          service_attestation = EXCLUDED.service_attestation,
          attestation_key_id = EXCLUDED.attestation_key_id,
          updated_at = NOW()
        RETURNING *
      `;

      if (isNew) {
        // A site that was here before left its key history. The same key is that
        // key still; a new one closes it, with no signed handover between them.
        const now = new Date();
        await sql`
          UPDATE ds_key_history SET valid_until = ${now}
          WHERE domain = ${site.domain} AND valid_until IS NULL AND public_key <> ${publicKey}
        `;
        await sql`
          INSERT INTO ds_key_history (domain, public_key, valid_from, transition_sig)
          SELECT ${site.domain}, ${publicKey}, ${now}, ${null}
          WHERE NOT EXISTS (
            SELECT 1 FROM ds_key_history WHERE domain = ${site.domain} AND valid_until IS NULL
          )
        `;
      }

      return this.mapSiteRow(rows[0]);
    });
  }

  // ── Helpers ──────────────────────────────────────────────────────────

  /** Convert a Postgres timestamp value to ISO 8601 string. */
  private toISO(value: unknown): string {
    if (value instanceof Date) return value.toISOString();
    return String(value);
  }

  private mapSiteRow(row: Record<string, unknown>): RegisteredSiteRow {
    return {
      id: row.id as number,
      domain: row.domain as string,
      registry_url: row.registry_url as string,
      email: row.email as string | null,
      author_name: row.author_name as string | null,
      description: row.description as string | null,
      registration_version: row.registration_version as number,
      registration_payload: row.registration_payload as object,
      owner_signature: row.owner_signature as string,
      service_attestation: row.service_attestation as string,
      attestation_key_id: (row.attestation_key_id as string) ?? null,
      created_at: this.toISO(row.created_at),
      updated_at: this.toISO(row.updated_at),
    };
  }

  private mapContentRow(row: Record<string, unknown>): ContentRecord {
    return {
      id: row.id as number,
      type: row.type as string,
      url: row.url as string,
      version: row.version as string,
      actor: row.actor as string,
      author: row.author as string,
      signature: row.signature as string,
      signature_verified: row.signature_verified as boolean,
      key_id: row.key_id as number,
      metadata: (row.metadata || {}) as Record<string, unknown>,
      status: row.status as string,
      removed_at: row.removed_at ? this.toISO(row.removed_at) : null,
      created_at: this.toISO(row.created_at),
      updated_at: this.toISO(row.updated_at),
    };
  }

  private mapKeyHistoryRow(row: Record<string, unknown>): KeyHistoryRecord {
    return {
      id: row.id as number,
      domain: row.domain as string,
      public_key: row.public_key as string,
      valid_from: this.toISO(row.valid_from),
      valid_until: row.valid_until ? this.toISO(row.valid_until) : null,
      transition_sig: row.transition_sig as string | null,
      created_at: this.toISO(row.created_at),
      updated_at: this.toISO(row.updated_at),
    };
  }

  private mapRelationshipRow(row: Record<string, unknown>): RelationshipRecord {
    return {
      id: row.id as number,
      type: row.type as string,
      source_url: row.source_url as string,
      target_url: row.target_url as string,
      actor: row.actor as string,
      status: row.status as string | null,
      signature: row.signature as string | null,
      metadata: (row.metadata || {}) as Record<string, unknown>,
      created_at: this.toISO(row.created_at),
      updated_at: this.toISO(row.updated_at),
    };
  }

  private mapEventRow(row: Record<string, unknown>): StreamEvent {
    return {
      id: row.id as number,
      type: row.type as string,
      created_at: this.toISO(row.created_at),
      actor: row.actor as string,
      signature: row.signature as string,
      payload: (row.payload || {}) as Record<string, unknown>,
      // Omitted, never defaulted, on a row written before they were
      // recorded — absent means "not recorded", and must not read as `self`.
      ...(row.signed_by != null && { signed_by: row.signed_by as string }),
      ...(row.principal != null && { principal: row.principal as string }),
      ...(row.authority != null && { authority: row.authority as string }),
    };
  }
}

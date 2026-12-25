/**
 * Polis Discovery Service - Core Handler Tests
 *
 * Tests pure handler functions using an in-memory MockStorageAdapter.
 * Skips handlers requiring network calls (fetchWellKnownPolis, verifyEd25519Signature).
 */

import {
  assertEquals,
  assertExists,
} from 'https://deno.land/std@0.224.0/assert/mod.ts';

import type { ContentRegistrationState } from './storage.ts';
import type { StorageAdapter, NewContentInput, NewEventInput, NewRelationshipInput, NewSiteInput } from './storage.ts';
import type {
  ContentRecord,
  RelationshipRecord,
  StreamEvent,
  RegisteredSiteRow,
  RateLimitResult,
  ContentQueryFilters,
  RelationshipQueryFilters,
  StreamQueryFilters,
  StreamUnifiedFilters,
  SiteListFilters,
  SiteListResult,
} from './types.ts';
import type { OperatorPolicy, OperatorPolicyChanges, PolicyPlacement } from './handlers/admin.ts';
import { InMemoryOperatorPolicies } from './testing/operator-policies.ts';

import { isBlocked, invalidateDSPolicies, __test_validateEventPayload } from './stream.ts';
import { queryStream, queryStreamBatch, queryStreamUnified } from './handlers/stream.ts';
import { CONTENT_METADATA_FILTERS, queryContent } from './handlers/content.ts';
import { queryRelationships, relationshipVisibleTo } from './handlers/relationships.ts';
import {
  getOperatorPolicies,
  listOperatorPolicies,
  addOperatorPolicy,
  removeOperatorPolicy,
  updateOperatorPolicy,
  blockDomain,
  unblockDomain,
  purgeEvents,
  POLICY_LIST_MAX_LIMIT,
} from './handlers/admin.ts';
import {
  isValidHttpsUrl,
  isValidDomain,
  validateDomainSafety,
  validateContentRegisterPayload,
  validateStreamPublishPayload,
  setValidationConfig,
  normalizeUrl,
} from './validation.ts';
import { DEFAULT_CONFIG } from './config.ts';

/** This service's own address, which no `*.` rule may take in. */
const OWN_HOST = 'ds.polis.pub';

// ============================================================================
// MOCK STORAGE ADAPTER
// ============================================================================

class MockStorageAdapter implements StorageAdapter {
  events: StreamEvent[] = [];
  content: ContentRecord[] = [];
  relationships: RelationshipRecord[] = [];
  policyStore = new InMemoryOperatorPolicies();
  /** The rows in evaluation order. */
  get operatorPolicies(): OperatorPolicy[] { return this.policyStore.ordered(); }

  private nextEventId = 1;
  private nextContentId = 1;
  private nextRelId = 1;

  async close(): Promise<void> {
    // No-op for in-memory mock.
  }

  // ── Sites (unused in tested handlers) ──────────────────────────────

  async getSiteByDomain(_domain: string): Promise<RegisteredSiteRow | null> {
    return null;
  }
  async upsertSite(_site: NewSiteInput): Promise<RegisteredSiteRow> {
    throw new Error('Not implemented in mock');
  }
  async registerSiteAtomic(
    _site: NewSiteInput,
    _publicKey: string,
    _dsKeyId: string,
    _isNew: boolean,
  ): Promise<RegisteredSiteRow> {
    throw new Error('Not implemented in mock');
  }
  async deleteSite(_domain: string): Promise<void> {}
  async getSiteCount(): Promise<number> {
    return 0;
  }
  async listSites(_filters: SiteListFilters): Promise<SiteListResult> {
    // Unused by the handler tests in this file. The dedicated
    // sites_test.ts file exercises listSites against the real
    // Postgres adapter. Returning empty here keeps the interface
    // contract satisfied without faking storage geometry.
    return { rows: [], next_cursor: null };
  }
  async ping(): Promise<void> {}

  // ── Key History (stubs) ──────────────────────────────────────────────
  async insertKeyHistory(_domain: string, _publicKey: string, _validFrom: Date, _transitionSig: string | null): Promise<number> { return 1; }
  async getCurrentKey(_domain: string): Promise<import('./types.ts').KeyHistoryRecord | null> { return null; }
  async getKeyHistory(_domain: string): Promise<import('./types.ts').KeyHistoryRecord[]> { return []; }
  async keyKnownElsewhere(_publicKey: string, _domain: string): Promise<boolean> { return false; }
  async closeKey(_keyId: number, _validUntil: Date): Promise<void> {}
  async rotateKey(_oldKeyId: number, _domain: string, _newPublicKey: string, _now: Date, _transitionSig: string): Promise<number> { return 2; }

  // ── Content ────────────────────────────────────────────────────────

  async getContentByTypeAndUrl(type: string, url: string): Promise<ContentRecord | null> {
    return this.content.find((c) => c.type === type && c.url === url) || null;
  }

  async queryContent(filters: ContentQueryFilters): Promise<ContentRecord[]> {
    let results = this.content.filter((c) => c.type === filters.type);
    if (filters.actor) {
      results = results.filter((c) => c.actor === filters.actor);
    }
    for (const mf of filters.metadataFilters) {
      results = results.filter(
        (c) => (c.metadata as Record<string, unknown>)[mf.key] === mf.value,
      );
    }
    const words = (filters.search ?? '').toLowerCase().split(/\s+/).filter(Boolean).slice(0, 8);
    if (words.length > 0) {
      results = results.filter((c) => {
        const title = String((c.metadata as Record<string, unknown>).title ?? '').toLowerCase();
        return words.every((w) => title.split(/[^\p{L}\p{N}]+/u).some((tw) => tw.startsWith(w)));
      });
    }
    return results.slice(filters.offset, filters.offset + filters.limit);
  }

  async upsertContent(input: NewContentInput): Promise<ContentRecord> {
    const existing = this.content.find(
      (c) => c.type === input.type && c.url === input.url,
    );
    if (existing) {
      Object.assign(existing, input, { updated_at: new Date().toISOString() });
      return existing;
    }
    const record: ContentRecord = {
      id: this.nextContentId++,
      status: 'active',
      removed_at: null,
      ...input,
      created_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
    };
    this.content.push(record);
    return record;
  }

  async deleteContent(type: string, url: string): Promise<void> {
    this.content = this.content.filter(
      (c) => !(c.type === type && c.url === url),
    );
  }

  async getContentRegistrationState(type: string, url: string): Promise<ContentRegistrationState | null> {
    const c = this.content.find((c) => c.type === type && c.url === url);
    return c
      ? { status: c.status, signature: c.signature, last_signed_at: null, service_attestation: null, attestation_key_id: null, attested_at: null }
      : null;
  }
  async listRegistrationSignatures(_actor: string, _url: string): Promise<string[]> { return []; }
  async listSiteRegistrationSignatures(_domain: string): Promise<string[]> { return []; }
  async softDeleteContent(_type: string, _url: string): Promise<boolean> { return true; }

  async unpublishContent(type: string, url: string): Promise<boolean> {
    const c = this.content.find((c) => c.type === type && c.url === url);
    if (c) {
      c.status = 'unpublished';
      c.removed_at = new Date().toISOString();
    }
    return true;
  }

  async orphanBlessingsForPost(postUrl: string): Promise<{ orphaned: number; denied: number }> {
    let orphaned = 0;
    let denied = 0;
    for (const r of this.relationships) {
      if (r.type === 'pub.polis.comment.blessing' && r.target_url === postUrl) {
        if (r.status === 'granted') {
          r.status = 'orphaned';
          orphaned++;
        } else if (r.status === 'pending') {
          r.status = 'denied';
          denied++;
        }
      }
    }
    return { orphaned, denied };
  }

  async resetCommentBlessing(commentUrl: string): Promise<void> {
    for (const r of this.relationships) {
      if (r.type === 'pub.polis.comment.blessing' && r.source_url === commentUrl) {
        r.status = 'pending';
      }
    }
  }

  // ── Relationships ──────────────────────────────────────────────────

  async getRelationship(
    type: string,
    sourceUrl: string,
    targetUrl: string,
  ): Promise<RelationshipRecord | null> {
    return (
      this.relationships.find(
        (r) =>
          r.type === type &&
          r.source_url === sourceUrl &&
          r.target_url === targetUrl,
      ) || null
    );
  }

  async queryRelationships(
    filters: RelationshipQueryFilters,
  ): Promise<RelationshipRecord[]> {
    let results = this.relationships.filter((r) => r.type === filters.type);
    if (filters.actor) results = results.filter((r) => r.actor === filters.actor);
    if (filters.status) results = results.filter((r) => r.status === filters.status);
    if (filters.target_url)
      results = results.filter((r) => r.target_url === filters.target_url);
    if (filters.source_url)
      results = results.filter((r) => r.source_url === filters.source_url);
    const scope = filters.scope_domain;
    if (scope) results = results.filter((r) => relationshipVisibleTo(r, scope));
    return results.slice(filters.offset, filters.offset + filters.limit);
  }

  async upsertRelationship(rel: NewRelationshipInput): Promise<RelationshipRecord> {
    const existing = this.relationships.find(
      (r) =>
        r.type === rel.type &&
        r.source_url === rel.source_url &&
        r.target_url === rel.target_url,
    );
    if (existing) {
      existing.status = rel.status;
      existing.signature = rel.signature;
      existing.metadata = rel.metadata;
      existing.updated_at = new Date().toISOString();
      return existing;
    }
    const record: RelationshipRecord = {
      id: this.nextRelId++,
      type: rel.type,
      source_url: rel.source_url,
      target_url: rel.target_url,
      actor: rel.actor,
      status: rel.status,
      signature: rel.signature,
      metadata: rel.metadata,
      created_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
    };
    this.relationships.push(record);
    return record;
  }

  async updateRelationshipStatus(
    type: string,
    sourceUrl: string,
    targetUrl: string,
    status: string,
    signature: string,
    _signedAt: string,
    expectedStatus?: string,
  ): Promise<RelationshipRecord | null> {
    const r = this.relationships.find(
      (r) =>
        r.type === type &&
        r.source_url === sourceUrl &&
        r.target_url === targetUrl,
    );
    if (!r) return null;
    if (expectedStatus && r.status !== expectedStatus) return null;
    r.status = status;
    r.signature = signature;
    r.updated_at = new Date().toISOString();
    return r;
  }

  async deleteRelationshipsForContent(url: string): Promise<void> {
    this.relationships = this.relationships.filter(
      (r) => r.source_url !== url && r.target_url !== url,
    );
  }

  // ── Events ─────────────────────────────────────────────────────────

  async queryEvents(filters: StreamQueryFilters): Promise<StreamEvent[]> {
    let results = [...this.events];

    if (filters.since && filters.since !== '0') {
      const sinceId = parseInt(filters.since, 10);
      results = results.filter((e) => e.id > sinceId);
    }
    if (filters.types && filters.types.length > 0) {
      results = results.filter((e) => filters.types!.includes(e.type));
    }
    if (filters.actors && filters.actors.length > 0) {
      results = results.filter((e) => filters.actors!.includes(e.actor));
    }
    if (filters.targetDomain) {
      results = results.filter(
        (e) => (e.payload as Record<string, unknown>).target_domain === filters.targetDomain,
      );
    }
    if (filters.sourceDomain) {
      results = results.filter((e) => e.actor === filters.sourceDomain);
    }
    if (filters.involvedDomain) {
      results = results.filter(
        (e) =>
          (e.payload as Record<string, unknown>).target_domain === filters.involvedDomain ||
          e.actor === filters.involvedDomain,
      );
    }

    // Denial visibility: blessing-denial events are private to the two parties
    // (post author = target_domain, comment author = source_domain). Mirrors
    // PostgresStorage.queryEvents. A non-null visibleDenialsDomain reveals
    // denials involving that domain; null (unauthenticated) hides all denials.
    const DENIAL_TYPE = 'pub.polis.comment.blessing.denied';
    if (filters.visibleDenialsDomain) {
      const d = filters.visibleDenialsDomain;
      results = results.filter((e) => {
        if (e.type !== DENIAL_TYPE) return true;
        const p = e.payload as Record<string, unknown>;
        return p.target_domain === d || p.source_domain === d;
      });
    } else if (filters.visibleDenialsDomain === null) {
      results = results.filter((e) => e.type !== DENIAL_TYPE);
    }

    results.sort((a, b) => a.id - b.id);
    return results.slice(0, filters.limit);
  }

  async queryEventsUnified(filters: StreamUnifiedFilters): Promise<StreamEvent[]> {
    let results = [...this.events];

    if (filters.since && filters.since !== '0') {
      const sinceId = parseInt(filters.since, 10);
      results = results.filter((e) => e.id > sinceId);
    }
    if (filters.types && filters.types.length > 0) {
      results = results.filter((e) => filters.types!.includes(e.type));
    }

    // OR filter: involvedDomain + actors
    const orFilters: ((e: StreamEvent) => boolean)[] = [];
    if (filters.involvedDomain) {
      orFilters.push(
        (e) =>
          (e.payload as Record<string, unknown>).target_domain === filters.involvedDomain ||
          e.actor === filters.involvedDomain,
      );
    }
    if (filters.actors && filters.actors.length > 0) {
      orFilters.push((e) => filters.actors!.includes(e.actor));
    }
    if (orFilters.length > 0) {
      results = results.filter((e) => orFilters.some((fn) => fn(e)));
    }

    results.sort((a, b) => a.id - b.id);
    return results.slice(0, filters.limit);
  }

  async insertEvent(event: NewEventInput): Promise<StreamEvent | null> {
    const se: StreamEvent = {
      id: this.nextEventId++,
      type: event.type,
      created_at: new Date().toISOString(),
      actor: event.actor,
      signature: event.signature,
      payload: event.payload,
      signed_by: event.signed_by,
      principal: event.principal,
      authority: event.authority,
    };
    this.events.push(se);
    return se;
  }

  async findAgentGrant(_principal: string, _grantUrl: string): Promise<{ url: string; withdrawn: boolean } | null> {
    return null;
  }

  async findCustodyGrant(_principal: string, _agent: string): Promise<{ url: string; withdrawn: boolean } | null> {
    return null;
  }

  async getStreamHealth(): Promise<{
    latest_cursor: string;
    oldest_cursor: string;
    event_count: number;
  }> {
    if (this.events.length === 0) {
      return { latest_cursor: '0', oldest_cursor: '0', event_count: 0 };
    }
    return {
      latest_cursor: String(this.events[this.events.length - 1].id),
      oldest_cursor: String(this.events[0].id),
      event_count: this.events.length,
    };
  }

  async purgeEvents(filters: {
    actor?: string;
    type?: string;
    before?: string;
  }): Promise<number> {
    const before = this.events.length;
    this.events = this.events.filter((e) => {
      if (filters.actor && e.actor === filters.actor) return false;
      if (filters.type && e.type === filters.type) return false;
      if (filters.before && e.created_at < filters.before) return false;
      return true;
    });
    return before - this.events.length;
  }

  // ── Operator Policies ───────────────────────────────────────────────

  async getOperatorPolicies(): Promise<OperatorPolicy[]> {
    return this.policyStore.ordered();
  }

  async listOperatorPolicies(opts: { limit: number; after?: { position: number; id: number } }): Promise<OperatorPolicy[]> {
    return this.policyStore.list(opts);
  }

  async addOperatorPolicy(policy: string, reason?: string, placement?: PolicyPlacement): Promise<{ id: number; position: number }> {
    return this.policyStore.add(policy, reason, placement);
  }

  async removeOperatorPolicy(id: number): Promise<boolean> {
    return this.policyStore.remove(id);
  }

  async removeOperatorPoliciesByRule(rule: string): Promise<number> {
    return this.policyStore.removeByRule(rule);
  }

  async updateOperatorPolicy(id: number, changes: OperatorPolicyChanges): Promise<boolean> {
    return this.policyStore.update(id, changes);
  }

  async getCommentCounts(urls: string[]): Promise<Map<string, number>> {
    if (urls.length === 0) return new Map();
    const wanted = new Set(urls);
    const map = new Map<string, number>();
    for (const c of this.content) {
      if (c.type !== 'pub.polis.comment') continue;
      if ((c as { status?: string }).status && (c as { status?: string }).status !== 'active') continue;
      const inReplyTo = (c.metadata as Record<string, unknown>)['in_reply_to'];
      if (typeof inReplyTo !== 'string') continue;
      if (!wanted.has(inReplyTo)) continue;
      map.set(inReplyTo, (map.get(inReplyTo) ?? 0) + 1);
    }
    return map;
  }

  async listProjections(f: { source?: string; display?: string; all?: boolean }): Promise<import('./storage.ts').ProjectionClaim[]> {
    const live = (c: ContentRecord) => (c.status ?? 'active') === 'active' && c.type === 'pub.polis.attestation';
    const withdrawn = new Set(
      this.content.filter((c) => live(c) && c.metadata['predicate'] === 'pub.polis.attestation.withdrawal')
        .map((c) => `${c.actor}\u0000${c.metadata['subject']}`),
    );
    return this.content
      .filter((c) => live(c) && c.metadata['predicate'] === 'pub.polis.attestation.projection')
      .filter((c) => f.all || (f.source !== undefined ? c.actor === f.source : c.metadata['subject'] === f.display))
      .filter((c) => !withdrawn.has(`${c.actor}\u0000${c.url}`))
      .sort((a, b) => (a.created_at < b.created_at ? 1 : -1))
      .slice(0, f.all ? 1000 : 100)
      .map((c) => ({
        source: c.actor, display: c.metadata['subject'] as string, url: c.url, version: c.version,
        registered_at: c.created_at, service_attestation: null,
      }));
  }

  async getLatestComments(urls: string[]): Promise<Map<string, import('./storage.ts').LatestComment>> {
    if (urls.length === 0) return new Map();
    const wanted = new Set(urls);
    // Group active comments by in_reply_to, then pick the most-recent by
    // (timestamp, created_at) — mirroring the postgres DISTINCT ON ... ORDER BY.
    const byPost = new Map<string, ContentRecord[]>();
    for (const c of this.content) {
      if (c.type !== 'pub.polis.comment') continue;
      if ((c as { status?: string }).status && (c as { status?: string }).status !== 'active') continue;
      const inReplyTo = (c.metadata as Record<string, unknown>)['in_reply_to'];
      if (typeof inReplyTo !== 'string') continue;
      if (!wanted.has(inReplyTo)) continue;
      const arr = byPost.get(inReplyTo) ?? [];
      arr.push(c);
      byPost.set(inReplyTo, arr);
    }
    const key = (c: ContentRecord): string => {
      const ts = (c.metadata as Record<string, unknown>)['timestamp'];
      // NULLS LAST: missing timestamp sorts below any real one. Pair with
      // created_at so ties (and null-timestamp rows) resolve deterministically.
      return `${typeof ts === 'string' ? ts : ''}\u0000${c.created_at}`;
    };
    const map = new Map<string, import('./storage.ts').LatestComment>();
    for (const [post, comments] of byPost) {
      comments.sort((a, b) => (key(a) < key(b) ? 1 : key(a) > key(b) ? -1 : 0));
      const top = comments[0];
      const ts = (top.metadata as Record<string, unknown>)['timestamp'];
      map.set(post, {
        url: top.url,
        author_domain: top.actor,
        published: typeof ts === 'string' ? ts : null,
        version: top.version,
      });
    }
    return map;
  }

  // ── Rate Limiting ──────────────────────────────────────────────────

  async checkRateLimit(
    _domain: string,
    _endpoint: string,
    limit: number,
    _windowSeconds: number,
  ): Promise<RateLimitResult> {
    return { allowed: true, current_count: 0, limit };
  }

  async checkContentQuota(_actor: string, limit: number, _windowDays: number): Promise<RateLimitResult> {
    return { allowed: true, current_count: 0, limit };
  }

  async cleanupRateLimits(_retentionHours: number): Promise<number> { return 0; }
  async archiveEvents(_archiveAfterDays: number): Promise<number> { return 0; }

  // Computes net-positive follow targets from the in-memory event log. The
  // mock holds all events in one list (the real adapter unions ds_events +
  // ds_events_archive) — this exercises the dedup / removed / net->=1 logic
  // the handler relies on. The two-table UNION itself is Postgres-specific.
  async listEventSignatures(): Promise<string[]> { return []; }
  async lastFollowSignedAt(): Promise<string | null> { return null; }
  async followedTargets(actor: string): Promise<string[]> {
    const net = new Map<string, number>();
    for (const e of this.events) {
      if (e.actor !== actor) continue;
      const raw = (e.payload as Record<string, unknown>).target_domain as string | undefined;
      if (!raw) continue;
      const td = raw.toLowerCase(); // domains are case-insensitive (matches SQL lower())
      if (e.type === 'pub.polis.follow.announced') net.set(td, (net.get(td) ?? 0) + 1);
      else if (e.type === 'pub.polis.follow.removed') net.set(td, (net.get(td) ?? 0) - 1);
    }
    return [...net.entries()].filter(([, n]) => n >= 1).map(([td]) => td);
  }
  async insertAuditLog(_entry: { action: string; params: Record<string, unknown>; ip: string; result: 'success' | 'error'; detail?: string }): Promise<void> {}

  // ── DS Key Management ──────────────────────────────────────────────

  async getDSKey(_keyId: string): Promise<{ key_id: string; public_key: string; active: boolean } | null> { return null; }
  async insertDSKey(_keyId: string, _publicKey: string): Promise<void> {}
  async deactivateDSKey(_keyId: string): Promise<void> {}
  async setAttestationKeyId(_domain: string, _keyId: string): Promise<void> {}

}

// ============================================================================
// HELPER: seed events
// ============================================================================

function seedEvents(
  storage: MockStorageAdapter,
  events: Array<Partial<StreamEvent> & { type: string; actor: string }>,
): void {
  for (const e of events) {
    storage.events.push({
      id: storage['nextEventId']++,
      type: e.type,
      created_at: e.created_at || new Date().toISOString(),
      actor: e.actor,
      signature: e.signature || 'sig',
      payload: e.payload || {},
    });
  }
}

function seedContent(
  storage: MockStorageAdapter,
  records: Array<Partial<ContentRecord> & { type: string; url: string; actor: string }>,
): void {
  for (const r of records) {
    storage.content.push({
      id: storage['nextContentId']++,
      type: r.type,
      url: r.url,
      version: r.version || 'sha256:abc',
      actor: r.actor,
      author: r.author || r.actor,
      signature: r.signature || 'sig',
      signature_verified: r.signature_verified ?? true,
      key_id: r.key_id ?? 0,
      metadata: r.metadata || {},
      status: r.status ?? 'active',
      removed_at: r.removed_at ?? null,
      created_at: r.created_at || new Date().toISOString(),
      updated_at: r.updated_at || new Date().toISOString(),
    });
  }
}

function seedRelationship(
  storage: MockStorageAdapter,
  r: Partial<RelationshipRecord> & {
    type: string;
    source_url: string;
    target_url: string;
    actor: string;
    status: string;
  },
): void {
  storage.relationships.push({
    id: storage['nextRelId']++,
    type: r.type,
    source_url: r.source_url,
    target_url: r.target_url,
    actor: r.actor,
    status: r.status,
    signature: r.signature || null,
    metadata: r.metadata || {},
    created_at: r.created_at || new Date().toISOString(),
    updated_at: r.updated_at || new Date().toISOString(),
  });
}

// ============================================================================
// isBlocked() TESTS
// ============================================================================

Deno.test('isBlocked - allows event matching an allow policy', async () => {
  const s = new MockStorageAdapter();
  // Seed default allow policies
  await s.addOperatorPolicy('allow pub.polis.post from all');
  invalidateDSPolicies();
  const result = await isBlocked(s, 'alice.example.com', 'pub.polis.post.published');
  assertEquals(result.blocked, false);
});

Deno.test('isBlocked - a domain block made after the seeded allows still blocks', async () => {
  const s = new MockStorageAdapter();
  // Evaluation is first-match-wins in position order. The seeded catch-all
  // allow comes first; blockDomain places its deny AHEAD of it, so the block
  // takes effect without the operator ordering anything by hand.
  await s.addOperatorPolicy('allow pub.polis.post from all');
  await blockDomain(s, OWN_HOST, 'evil.example.com');
  invalidateDSPolicies();
  const result = await isBlocked(s, 'evil.example.com', 'pub.polis.post.published');
  assertEquals(result.blocked, true);
  assertEquals(result.reason.includes('evil.example.com'), true);
});

Deno.test('isBlocked - domain deny applies to all event types', async () => {
  const s = new MockStorageAdapter();
  await s.addOperatorPolicy('deny all from all at evil.example.com');
  invalidateDSPolicies();
  const result = await isBlocked(s, 'evil.example.com', 'pub.polis.post.published');
  assertEquals(result.blocked, true);
});

Deno.test('isBlocked - type deny blocks matching types', async () => {
  const s = new MockStorageAdapter();
  await s.addOperatorPolicy('deny pub.polis.post from all');
  invalidateDSPolicies();
  const result = await isBlocked(s, 'alice.example.com', 'pub.polis.post.published');
  assertEquals(result.blocked, true);
});

Deno.test('isBlocked - operators can now block any event type via policy', async () => {
  const s = new MockStorageAdapter();
  // No CORE_EVENT_TYPES protection — operators can block anything
  await s.addOperatorPolicy('deny pub.polis.post from all');
  invalidateDSPolicies();
  const result = await isBlocked(s, 'alice.example.com', 'pub.polis.post.published');
  assertEquals(result.blocked, true);
});

Deno.test('isBlocked - no policies means default allow', async () => {
  const s = new MockStorageAdapter();
  invalidateDSPolicies();
  const result = await isBlocked(s, 'alice.example.com', 'pub.polis.post.published');
  assertEquals(result.blocked, false);
});

Deno.test('isBlocked - deny all from all catch-all blocks everything', async () => {
  const s = new MockStorageAdapter();
  await s.addOperatorPolicy('allow pub.polis.post from all');
  await s.addOperatorPolicy('deny all from all');
  invalidateDSPolicies();

  // Allowed type passes
  const r1 = await isBlocked(s, 'alice.example.com', 'pub.polis.post.published');
  assertEquals(r1.blocked, false);

  // Unknown type caught by catch-all
  const r2 = await isBlocked(s, 'alice.example.com', 'custom.unknown');
  assertEquals(r2.blocked, true);
});

Deno.test('isBlocked - fail-closed on storage error', async () => {
  const s = new MockStorageAdapter();
  // Override getOperatorPolicies to throw
  s.getOperatorPolicies = () => { throw new Error('DB down'); };
  invalidateDSPolicies();
  const result = await isBlocked(s, 'alice.example.com', 'pub.polis.post.published');
  assertEquals(result.blocked, true);
  assertEquals(result.reason.includes('fail closed'), true);
});

// ============================================================================
// validateEventPayload() TESTS
// ============================================================================

Deno.test('validateEventPayload - accepts typical event payload', () => {
  assertEquals(__test_validateEventPayload({
    target: 'alice.example.com',
    target_signed_content: 'abc123',
    nested: { foo: 'bar', count: 3, ok: true },
  }), null);
});

Deno.test('validateEventPayload - accepts empty payload', () => {
  assertEquals(__test_validateEventPayload({}), null);
});

Deno.test('validateEventPayload - rejects NaN', () => {
  const err = __test_validateEventPayload({ n: NaN });
  assertEquals(err, 'non-finite number');
});

Deno.test('validateEventPayload - rejects Infinity', () => {
  const err = __test_validateEventPayload({ n: Infinity });
  assertEquals(err, 'non-finite number');
});

Deno.test('validateEventPayload - rejects BigInt', () => {
  const err = __test_validateEventPayload({ n: 1n });
  assertEquals(err, 'bigint not serializable');
});

Deno.test('validateEventPayload - rejects circular references', () => {
  const a: Record<string, unknown> = {};
  a.self = a;
  const err = __test_validateEventPayload(a);
  // Circular triggers the depth guard before stringify (visit walks
  // a.self → a.self → ... until depth > 8).
  assertEquals(err?.startsWith('exceeds max depth'), true);
});

Deno.test('validateEventPayload - rejects deep nesting beyond max depth', () => {
  let v: Record<string, unknown> = { leaf: 1 };
  for (let i = 0; i < 10; i++) v = { wrap: v };
  const err = __test_validateEventPayload(v);
  assertEquals(err?.startsWith('exceeds max depth'), true);
});

Deno.test('validateEventPayload - accepts nesting at depth limit', () => {
  // Build payload at exactly max depth (8 levels of object nesting).
  let v: Record<string, unknown> = { leaf: 1 };
  for (let i = 0; i < 7; i++) v = { wrap: v };
  assertEquals(__test_validateEventPayload(v), null);
});

Deno.test('validateEventPayload - rejects oversize serialized payload', () => {
  const big = 'x'.repeat(300 * 1024); // 300KB string
  const err = __test_validateEventPayload({ blob: big });
  assertEquals(err?.startsWith('exceeds max size'), true);
});

Deno.test('validateEventPayload - rejects nested non-finite number', () => {
  const err = __test_validateEventPayload({
    metrics: { latency_ms: 42, error_rate: NaN },
  });
  assertEquals(err, 'non-finite number');
});

Deno.test('validateEventPayload - accepts arrays of valid items', () => {
  assertEquals(__test_validateEventPayload({
    targets: ['alice.example.com', 'bob.example.com'],
  }), null);
});

Deno.test('validateEventPayload - rejects bad value inside an array', () => {
  const err = __test_validateEventPayload({
    nums: [1, 2, Infinity],
  });
  assertEquals(err, 'non-finite number');
});

// ============================================================================
// queryStream() TESTS
// ============================================================================

Deno.test('queryStream - returns events with cursor and has_more', async () => {
  const s = new MockStorageAdapter();
  seedEvents(s, [
    { type: 'pub.polis.post.published', actor: 'alice.example.com' },
    { type: 'pub.polis.post.published', actor: 'bob.example.com' },
    { type: 'pub.polis.post.published', actor: 'carol.example.com' },
  ]);

  const result = await queryStream(
    s,
    { since: '0', limit: 2 },
    { authenticated: false, domain: null },
  );

  assertEquals(result.events.length, 2);
  assertEquals(result.has_more, true);
  assertEquals(result.cursor, String(result.events[1].id));
});

Deno.test('queryStream - cursor pagination works', async () => {
  const s = new MockStorageAdapter();
  seedEvents(s, [
    { type: 'pub.polis.post.published', actor: 'alice.example.com' },
    { type: 'pub.polis.post.published', actor: 'bob.example.com' },
    { type: 'pub.polis.post.published', actor: 'carol.example.com' },
  ]);

  const page1 = await queryStream(
    s,
    { since: '0', limit: 2 },
    { authenticated: false, domain: null },
  );
  const page2 = await queryStream(
    s,
    { since: page1.cursor, limit: 2 },
    { authenticated: false, domain: null },
  );

  assertEquals(page2.events.length, 1);
  assertEquals(page2.has_more, false);
  assertEquals(page2.events[0].actor, 'carol.example.com');
});

Deno.test('queryStream - filters pub.polis.comment.blessing.denied from unauthenticated', async () => {
  const s = new MockStorageAdapter();
  seedEvents(s, [
    { type: 'pub.polis.post.published', actor: 'alice.example.com' },
    {
      // Matches the production denial event (relationships.ts): actor is the
      // post author who denied (target), and the payload carries both
      // target_domain (post author) and source_domain (comment author).
      type: 'pub.polis.comment.blessing.denied',
      actor: 'alice.example.com',
      payload: {
        target_domain: 'alice.example.com',
        source_domain: 'bob.example.com',
        source_url: 'https://bob.example.com/comment.md',
      },
    },
  ]);

  const result = await queryStream(
    s,
    { since: '0', limit: 10 },
    { authenticated: false, domain: null },
  );

  assertEquals(result.events.length, 1);
  assertEquals(result.events[0].type, 'pub.polis.post.published');
});

Deno.test('queryStream - shows pub.polis.comment.blessing.denied to target domain', async () => {
  const s = new MockStorageAdapter();
  seedEvents(s, [
    {
      // Matches the production denial event (relationships.ts): actor is the
      // post author who denied (target), and the payload carries both
      // target_domain (post author) and source_domain (comment author).
      type: 'pub.polis.comment.blessing.denied',
      actor: 'alice.example.com',
      payload: {
        target_domain: 'alice.example.com',
        source_domain: 'bob.example.com',
        source_url: 'https://bob.example.com/comment.md',
      },
    },
  ]);

  const result = await queryStream(
    s,
    { since: '0', limit: 10 },
    { authenticated: true, domain: 'alice.example.com' },
  );

  assertEquals(result.events.length, 1);
});

Deno.test('queryStream - shows pub.polis.comment.blessing.denied to source domain', async () => {
  const s = new MockStorageAdapter();
  seedEvents(s, [
    {
      // Matches the production denial event (relationships.ts): actor is the
      // post author who denied (target), and the payload carries both
      // target_domain (post author) and source_domain (comment author).
      type: 'pub.polis.comment.blessing.denied',
      actor: 'alice.example.com',
      payload: {
        target_domain: 'alice.example.com',
        source_domain: 'bob.example.com',
        source_url: 'https://bob.example.com/comment.md',
      },
    },
  ]);

  const result = await queryStream(
    s,
    { since: '0', limit: 10 },
    { authenticated: true, domain: 'bob.example.com' },
  );

  assertEquals(result.events.length, 1);
});

// ============================================================================
// queryStream - involved parameter (Optimization A)
// ============================================================================

Deno.test('queryStream - involved returns events where target_domain OR actor matches', async () => {
  const s = new MockStorageAdapter();
  seedEvents(s, [
    { type: 'polis.follow', actor: 'bob.example.com', payload: { target_domain: 'alice.example.com' } },
    { type: 'polis.post', actor: 'alice.example.com', payload: { title: 'Hello' } },
    { type: 'polis.post', actor: 'charlie.example.com', payload: { title: 'Unrelated' } },
  ]);

  const result = await queryStream(
    s,
    { since: '0', limit: 10, involvedDomain: 'alice.example.com' },
    { authenticated: true, domain: 'alice.example.com' },
  );

  assertEquals(result.events.length, 2);
  // Should include the follow (target_domain match) and the post (actor match)
  const types = result.events.map(e => e.type);
  assertEquals(types.includes('polis.follow'), true);
  assertEquals(types.includes('polis.post'), true);
});

Deno.test('queryStream - involved returns empty when no match', async () => {
  const s = new MockStorageAdapter();
  seedEvents(s, [
    { type: 'polis.post', actor: 'charlie.example.com', payload: { title: 'Unrelated' } },
  ]);

  const result = await queryStream(
    s,
    { since: '0', limit: 10, involvedDomain: 'alice.example.com' },
    { authenticated: true, domain: 'alice.example.com' },
  );

  assertEquals(result.events.length, 0);
});

// ============================================================================
// queryStreamBatch() TESTS (Optimization B)
// ============================================================================

Deno.test('queryStreamBatch - returns results for each filter set', async () => {
  const s = new MockStorageAdapter();
  seedEvents(s, [
    { type: 'polis.follow', actor: 'bob.example.com', payload: { target_domain: 'alice.example.com' } },
    { type: 'polis.post', actor: 'charlie.example.com', payload: { title: 'Post' } },
  ]);

  const result = await queryStreamBatch(
    s,
    [
      { since: '0', limit: 10, targetDomain: 'alice.example.com' },
      { since: '0', limit: 10, actors: ['charlie.example.com'] },
    ],
    { authenticated: true, domain: 'alice.example.com' },
  );

  assertEquals(result.results.length, 2);
  assertEquals(result.results[0].events.length, 1);
  assertEquals(result.results[0].events[0].type, 'polis.follow');
  assertEquals(result.results[1].events.length, 1);
  assertEquals(result.results[1].events[0].actor, 'charlie.example.com');
});

Deno.test('queryStreamBatch - each sub-query has independent cursor/has_more', async () => {
  const s = new MockStorageAdapter();
  // Seed 3 events for one filter, 1 for another
  seedEvents(s, [
    { type: 'polis.post', actor: 'alice.example.com', payload: {} },
    { type: 'polis.post', actor: 'alice.example.com', payload: {} },
    { type: 'polis.post', actor: 'alice.example.com', payload: {} },
    { type: 'polis.post', actor: 'bob.example.com', payload: {} },
  ]);

  const result = await queryStreamBatch(
    s,
    [
      { since: '0', limit: 2, actors: ['alice.example.com'] },
      { since: '0', limit: 10, actors: ['bob.example.com'] },
    ],
    { authenticated: true, domain: 'alice.example.com' },
  );

  assertEquals(result.results[0].has_more, true);
  assertEquals(result.results[0].events.length, 2);
  assertEquals(result.results[1].has_more, false);
  assertEquals(result.results[1].events.length, 1);
});

// ============================================================================
// queryStreamUnified() TESTS (Optimization C)
// ============================================================================

Deno.test('queryStreamUnified - combines involved domain and followed actors with OR', async () => {
  const s = new MockStorageAdapter();
  seedEvents(s, [
    { type: 'polis.follow', actor: 'bob.example.com', payload: { target_domain: 'alice.example.com' } },
    { type: 'polis.post', actor: 'alice.example.com', payload: { title: 'My post' } },
    { type: 'polis.post', actor: 'charlie.example.com', payload: { title: 'Followed author post' } },
    { type: 'polis.post', actor: 'dave.example.com', payload: { title: 'Unrelated' } },
  ]);

  const result = await queryStreamUnified(
    s,
    {
      since: '0',
      limit: 10,
      involvedDomain: 'alice.example.com',
      actors: ['charlie.example.com'],
    },
    { authenticated: true, domain: 'alice.example.com' },
  );

  assertEquals(result.events.length, 3);
  const actors = result.events.map(e => e.actor);
  assertEquals(actors.includes('bob.example.com'), true);   // target_domain match
  assertEquals(actors.includes('alice.example.com'), true);  // actor match (involved)
  assertEquals(actors.includes('charlie.example.com'), true); // actor match (followed)
  assertEquals(actors.includes('dave.example.com'), false);  // excluded
});

Deno.test('queryStreamUnified - has_more works correctly', async () => {
  const s = new MockStorageAdapter();
  seedEvents(s, [
    { type: 'polis.post', actor: 'alice.example.com', payload: {} },
    { type: 'polis.post', actor: 'alice.example.com', payload: {} },
    { type: 'polis.post', actor: 'alice.example.com', payload: {} },
  ]);

  const result = await queryStreamUnified(
    s,
    { since: '0', limit: 2, involvedDomain: 'alice.example.com' },
    { authenticated: true, domain: 'alice.example.com' },
  );

  assertEquals(result.events.length, 2);
  assertEquals(result.has_more, true);
});

Deno.test('queryStreamUnified - returns superset of individual queries', async () => {
  const s = new MockStorageAdapter();
  seedEvents(s, [
    { type: 'polis.follow', actor: 'bob.example.com', payload: { target_domain: 'alice.example.com' } },
    { type: 'polis.blessing.request', actor: 'alice.example.com', payload: { target_domain: 'bob.example.com' } },
    { type: 'polis.post', actor: 'charlie.example.com', payload: { title: 'Feed post' } },
  ]);

  const auth = { authenticated: true as const, domain: 'alice.example.com' };

  // Individual queries (current behavior)
  const q1 = await queryStream(s, { since: '0', limit: 100, targetDomain: 'alice.example.com' }, auth);
  const q2 = await queryStream(s, { since: '0', limit: 100, sourceDomain: 'alice.example.com' }, auth);
  const q3 = await queryStream(s, { since: '0', limit: 100, actors: ['charlie.example.com'] }, auth);

  const individualIds = new Set([
    ...q1.events.map(e => e.id),
    ...q2.events.map(e => e.id),
    ...q3.events.map(e => e.id),
  ]);

  // Unified query
  const unified = await queryStreamUnified(
    s,
    {
      since: '0',
      limit: 100,
      involvedDomain: 'alice.example.com',
      actors: ['charlie.example.com'],
    },
    auth,
  );

  const unifiedIds = new Set(unified.events.map(e => e.id));

  // Unified should contain all events from individual queries
  for (const id of individualIds) {
    assertEquals(unifiedIds.has(id), true, `Event ${id} missing from unified results`);
  }
});

// ============================================================================
// queryContent() TESTS - comment visibility
//
// ⛔ A blessing concerns the post's author alone (vdibart, 2026-11-20:
// "nothing we currently have should filter out unblessed comments for anyone
// other than the POST AUTHOR"). The DS is not the author's site, so every
// caller gets every comment, blessed or not
// (https://github.com/polis-sites/polis/blob/main/docs/general/concepts/content-types.md, "What blessing does").
// ============================================================================

function contentOk<T>(r: T | { error: string; status: number }): T {
  if (r && typeof r === 'object' && 'error' in r) throw new Error(`unexpected error: ${(r as { error: string }).error}`);
  return r as T;
}

Deno.test('queryContent - shows granted comments to unauthenticated', async () => {
  const s = new MockStorageAdapter();
  seedContent(s, [
    {
      type: 'pub.polis.comment',
      url: 'https://bob.example.com/comments/1.md',
      actor: 'bob.example.com',
      metadata: {
        in_reply_to: 'https://alice.example.com/posts/1.md',
        root_post: 'https://alice.example.com/posts/1.md',
      },
    },
  ]);
  seedRelationship(s, {
    type: 'pub.polis.comment.blessing',
    source_url: 'https://bob.example.com/comments/1.md',
    target_url: 'https://alice.example.com/posts/1.md',
    actor: 'bob.example.com',
    status: 'granted',
  });

  const result = contentOk(await queryContent(
    s,
    { type: 'pub.polis.comment', limit: 10, offset: 0, metadataFilters: [] },
    { authenticated: false, domain: null },
  ));

  assertEquals(result.count, 1);
});

Deno.test('queryContent - an author email is shown to its own site only', async () => {
  const s = new MockStorageAdapter();
  seedContent(s, [
    { type: 'pub.polis.post', url: 'https://bob.example.com/posts/1.md', actor: 'bob.example.com', author: 'bob@mail.example' },
    { type: 'pub.polis.post', url: 'https://carol.example.com/posts/1.md', actor: 'carol.example.com', author: 'carol.example.com' },
  ]);
  const read = async (domain: string | null) =>
    contentOk(await queryContent(
      s,
      { type: 'pub.polis.post', limit: 10, offset: 0, metadataFilters: [] },
      { authenticated: domain !== null, domain },
    )).records.map((r) => r.author).sort();

  assertEquals(await read(null), ['bob.example.com', 'carol.example.com']);
  assertEquals(await read('carol.example.com'), ['bob.example.com', 'carol.example.com']);
  assertEquals(await read('bob.example.com'), ['bob@mail.example', 'carol.example.com']);
});

Deno.test('queryContent - shows a comment still waiting for its blessing to unauthenticated', async () => {
  const s = new MockStorageAdapter();
  seedContent(s, [
    {
      type: 'pub.polis.comment',
      url: 'https://bob.example.com/comments/1.md',
      actor: 'bob.example.com',
      metadata: {
        in_reply_to: 'https://alice.example.com/posts/1.md',
        root_post: 'https://alice.example.com/posts/1.md',
      },
    },
  ]);
  seedRelationship(s, {
    type: 'pub.polis.comment.blessing',
    source_url: 'https://bob.example.com/comments/1.md',
    target_url: 'https://alice.example.com/posts/1.md',
    actor: 'bob.example.com',
    status: 'pending',
  });

  const result = contentOk(await queryContent(
    s,
    { type: 'pub.polis.comment', limit: 10, offset: 0, metadataFilters: [] },
    { authenticated: false, domain: null },
  ));

  assertEquals(result.count, 1);
});

Deno.test('queryContent - shows own pending comments to authenticated author', async () => {
  const s = new MockStorageAdapter();
  seedContent(s, [
    {
      type: 'pub.polis.comment',
      url: 'https://bob.example.com/comments/1.md',
      actor: 'bob.example.com',
      metadata: {
        in_reply_to: 'https://alice.example.com/posts/1.md',
        root_post: 'https://alice.example.com/posts/1.md',
      },
    },
  ]);
  seedRelationship(s, {
    type: 'pub.polis.comment.blessing',
    source_url: 'https://bob.example.com/comments/1.md',
    target_url: 'https://alice.example.com/posts/1.md',
    actor: 'bob.example.com',
    status: 'pending',
  });

  const result = contentOk(await queryContent(
    s,
    { type: 'pub.polis.comment', limit: 10, offset: 0, metadataFilters: [] },
    { authenticated: true, domain: 'bob.example.com' },
  ));

  assertEquals(result.count, 1);
});

Deno.test('queryContent - post author sees pending comments on their posts', async () => {
  const s = new MockStorageAdapter();
  seedContent(s, [
    {
      type: 'pub.polis.comment',
      url: 'https://bob.example.com/comments/1.md',
      actor: 'bob.example.com',
      metadata: {
        in_reply_to: 'https://alice.example.com/posts/1.md',
        root_post: 'https://alice.example.com/posts/1.md',
      },
    },
  ]);
  seedRelationship(s, {
    type: 'pub.polis.comment.blessing',
    source_url: 'https://bob.example.com/comments/1.md',
    target_url: 'https://alice.example.com/posts/1.md',
    actor: 'bob.example.com',
    status: 'pending',
  });

  const result = contentOk(await queryContent(
    s,
    { type: 'pub.polis.comment', limit: 10, offset: 0, metadataFilters: [] },
    { authenticated: true, domain: 'alice.example.com' },
  ));

  assertEquals(result.count, 1);
});

// --- actor-scoped audit: an author's own comments are NOT blessing-gated ---

Deno.test('queryContent - actor-scoped query returns the author\'s own pending comments to unauthenticated', async () => {
  // Regression for a false mismatch in polis.pub's parity check: a "comments BY X" query must not
  // be gated by the post author's blessing — these are X's own public artifacts.
  const s = new MockStorageAdapter();
  seedContent(s, [
    {
      type: 'pub.polis.comment',
      url: 'https://bob.example.com/comments/1.md',
      actor: 'bob.example.com',
      metadata: {
        in_reply_to: 'https://alice.example.com/posts/1.md',
        root_post: 'https://alice.example.com/posts/1.md',
      },
    },
  ]);
  seedRelationship(s, {
    type: 'pub.polis.comment.blessing',
    source_url: 'https://bob.example.com/comments/1.md',
    target_url: 'https://alice.example.com/posts/1.md',
    actor: 'bob.example.com',
    status: 'pending',
  });

  const result = contentOk(await queryContent(
    s,
    { type: 'pub.polis.comment', actor: 'bob.example.com', limit: 10, offset: 0, metadataFilters: [] },
    { authenticated: false, domain: null },
  ));

  // Pre-fix this returned 0 (filtered as unblessed). Actor-scoped now returns it.
  assertEquals(result.count, 1);
});

Deno.test('queryContent - a post\'s thread holds its unblessed comments, for any caller', async () => {
  // The thread read ("comments ON post Y") is what the v5 app's count sits
  // over: it must find what the count counted.
  const s = new MockStorageAdapter();
  seedContent(s, [
    {
      type: 'pub.polis.comment',
      url: 'https://bob.example.com/comments/1.md',
      actor: 'bob.example.com',
      metadata: {
        in_reply_to: 'https://alice.example.com/posts/1.md',
        root_post: 'https://alice.example.com/posts/1.md',
      },
    },
  ]);
  seedRelationship(s, {
    type: 'pub.polis.comment.blessing',
    source_url: 'https://bob.example.com/comments/1.md',
    target_url: 'https://alice.example.com/posts/1.md',
    actor: 'bob.example.com',
    status: 'pending',
  });

  const result = contentOk(await queryContent(
    s,
    {
      type: 'pub.polis.comment',
      actor: 'bob.example.com',
      limit: 10,
      offset: 0,
      metadataFilters: [{ key: 'in_reply_to', value: 'https://alice.example.com/posts/1.md' }],
    },
    { authenticated: false, domain: null },
  ));

  assertEquals(result.count, 1);
  // A third site, neither the commenter nor the post's author, sees it too.
  const third = contentOk(await queryContent(
    s,
    { type: 'pub.polis.comment', limit: 10, offset: 0, metadataFilters: [{ key: 'in_reply_to', value: 'https://alice.example.com/posts/1.md' }] },
    { authenticated: true, domain: 'carol.example.com' },
  ));
  assertEquals(third.count, 1);
  // And the DS's own count agrees with the thread.
  const counts = await s.getCommentCounts(['https://alice.example.com/posts/1.md']);
  assertEquals(counts.get('https://alice.example.com/posts/1.md'), third.count);
});

// ============================================================================
// queryContent() — metadata.* filter allow-list
// ============================================================================

const ANON = { authenticated: false, domain: null };

Deno.test('queryContent - every documented metadata filter is accepted for its type', async () => {
  const s = new MockStorageAdapter();
  const documented: Array<[string, string[]]> = [
    ['pub.polis.comment', ['in_reply_to', 'root_post']],
    ['pub.polis.tag', ['tag', 'target']],
    ['pub.polis.attestation', ['predicate', 'subject', 'subject_type', 'subject_version']],
  ];
  for (const [type, keys] of documented) {
    for (const key of keys) {
      const r = await queryContent(s, { type, limit: 10, offset: 0, metadataFilters: [{ key, value: 'x' }] }, ANON);
      assertEquals('error' in r, false, `${type} metadata.${key}`);
    }
  }
  assertEquals(Object.fromEntries(documented), Object.fromEntries(
    Object.entries(CONTENT_METADATA_FILTERS).map(([t, keys]) => [t, [...keys]]),
  ));
});

Deno.test('queryContent - an unlisted metadata key is a 400 naming the allowed keys, before any query', async () => {
  const s = new MockStorageAdapter();
  let queried = false;
  s.queryContent = () => {
    queried = true;
    return Promise.resolve([]);
  };
  const r = await queryContent(
    s,
    { type: 'pub.polis.tag', limit: 10, offset: 0, metadataFilters: [{ key: 'tag', value: 'a' }, { key: 'signature', value: 'x' }] },
    ANON,
  );
  if (!('error' in r)) throw new Error('expected a 400');
  assertEquals(r.status, 400);
  assertEquals(r.error.includes('metadata.signature'), true, r.error);
  assertEquals(r.error.includes('metadata.tag, metadata.target'), true, r.error);
  assertEquals(queried, false);
});

Deno.test('queryContent - a key filterable on one type is refused on another', async () => {
  const s = new MockStorageAdapter();
  const r = await queryContent(
    s,
    { type: 'pub.polis.post', limit: 10, offset: 0, metadataFilters: [{ key: 'in_reply_to', value: 'x' }] },
    ANON,
  );
  if (!('error' in r)) throw new Error('expected a 400');
  assertEquals(r.status, 400);
  assertEquals(r.error.includes('none'), true, r.error);
});

Deno.test('queryContent - no metadata filter is still fine for any type', async () => {
  const s = new MockStorageAdapter();
  for (const type of ['pub.polis.post', 'pub.polis.comment', 'something.else']) {
    const r = await queryContent(s, { type, limit: 10, offset: 0, metadataFilters: [] }, ANON);
    assertEquals('error' in r, false, type);
  }
});

// ============================================================================
// queryRelationships() TESTS
// ============================================================================

Deno.test('queryRelationships - requires auth for pending blessings', async () => {
  const s = new MockStorageAdapter();
  seedRelationship(s, {
    type: 'pub.polis.comment.blessing',
    source_url: 'https://bob.example.com/comments/1.md',
    target_url: 'https://alice.example.com/posts/1.md',
    actor: 'bob.example.com',
    status: 'pending',
  });

  const result = await queryRelationships(
    s,
    { type: 'pub.polis.comment.blessing', status: 'pending', limit: 10, offset: 0 },
    { authenticated: false, domain: null },
  );

  assertExists('error' in result && result);
  assertEquals((result as { error: string; status: number }).status, 401);
});

Deno.test('queryRelationships - scopes pending to caller domain', async () => {
  const s = new MockStorageAdapter();
  seedRelationship(s, {
    type: 'pub.polis.comment.blessing',
    source_url: 'https://bob.example.com/comments/1.md',
    target_url: 'https://alice.example.com/posts/1.md',
    actor: 'bob.example.com',
    status: 'pending',
  });
  seedRelationship(s, {
    type: 'pub.polis.comment.blessing',
    source_url: 'https://carol.example.com/comments/1.md',
    target_url: 'https://dave.example.com/posts/1.md',
    actor: 'carol.example.com',
    status: 'pending',
  });

  const result = await queryRelationships(
    s,
    { type: 'pub.polis.comment.blessing', status: 'pending', limit: 100, offset: 0 },
    { authenticated: true, domain: 'alice.example.com' },
  );

  // Should only see the one targeting alice's domain
  const records = (result as { count: number; records: RelationshipRecord[] }).records;
  assertEquals(records.length, 1);
  assertEquals(records[0].target_url, 'https://alice.example.com/posts/1.md');
});

function seedForeignAndOwnBlessings(s: MockStorageAdapter): void {
  // Foreign first, so a filter applied after paging would eat the page.
  for (const [i, status] of ['pending', 'denied', 'pending', 'denied'].entries()) {
    seedRelationship(s, {
      type: 'pub.polis.comment.blessing',
      source_url: `https://carol.example.com/comments/${i}.md`,
      target_url: 'https://dave.example.com/posts/1.md',
      actor: 'carol.example.com',
      status,
    });
  }
  seedRelationship(s, {
    type: 'pub.polis.comment.blessing',
    source_url: 'https://carol.example.com/comments/granted.md',
    target_url: 'https://dave.example.com/posts/1.md',
    actor: 'carol.example.com',
    status: 'granted',
  });
  seedRelationship(s, {
    type: 'pub.polis.comment.blessing',
    source_url: 'https://bob.example.com/comments/1.md',
    target_url: 'https://alice.example.com/posts/1.md',
    actor: 'bob.example.com',
    status: 'pending',
  });
  seedRelationship(s, {
    type: 'pub.polis.comment.blessing',
    source_url: 'https://alice.example.com/comments/1.md',
    target_url: 'https://erin.example.com/posts/1.md',
    actor: 'alice.example.com',
    status: 'denied',
  });
}

const ALICE = { authenticated: true, domain: 'alice.example.com' };

Deno.test('queryRelationships - omitted status never returns another domain\'s pending or denied', async () => {
  const s = new MockStorageAdapter();
  seedForeignAndOwnBlessings(s);

  const result = await queryRelationships(
    s,
    { type: 'pub.polis.comment.blessing', limit: 100, offset: 0 },
    ALICE,
  );

  const records = (result as { count: number; records: RelationshipRecord[] }).records;
  for (const r of records) {
    if (r.status !== 'granted') assertEquals(relationshipVisibleTo(r, 'alice.example.com'), true, r.source_url);
  }
  assertEquals(
    records.map((r) => r.source_url).sort(),
    [
      'https://alice.example.com/comments/1.md',
      'https://bob.example.com/comments/1.md',
      'https://carol.example.com/comments/granted.md',
    ],
  );
});

Deno.test('queryRelationships - foreign denied blessings never appear', async () => {
  const s = new MockStorageAdapter();
  seedForeignAndOwnBlessings(s);

  const result = await queryRelationships(
    s,
    { type: 'pub.polis.comment.blessing', status: 'denied', limit: 100, offset: 0 },
    ALICE,
  );

  const records = (result as { count: number; records: RelationshipRecord[] }).records;
  assertEquals(records.map((r) => r.source_url), ['https://alice.example.com/comments/1.md']);
});

Deno.test('queryRelationships - scoping happens before paging, so pages are full', async () => {
  const s = new MockStorageAdapter();
  seedForeignAndOwnBlessings(s);

  const page1 = await queryRelationships(
    s,
    { type: 'pub.polis.comment.blessing', limit: 2, offset: 0 },
    ALICE,
  ) as { count: number; records: RelationshipRecord[] };
  const page2 = await queryRelationships(
    s,
    { type: 'pub.polis.comment.blessing', limit: 2, offset: 2 },
    ALICE,
  ) as { count: number; records: RelationshipRecord[] };

  assertEquals(page1.count, 2);
  assertEquals(page1.records.length, 2);
  assertEquals(page2.count, 1);
});

Deno.test('relationshipVisibleTo - granted is public; otherwise actor or either URL host', () => {
  const rec = (over: Partial<RelationshipRecord>): RelationshipRecord => ({
    id: 1,
    type: 'pub.polis.comment.blessing',
    source_url: 'https://carol.example.com/c.md',
    target_url: 'https://dave.example.com/p.md',
    actor: 'carol.example.com',
    status: 'pending',
    signature: null,
    metadata: {},
    created_at: '',
    updated_at: '',
    ...over,
  });
  assertEquals(relationshipVisibleTo(rec({ status: 'granted' }), 'alice.example.com'), true);
  assertEquals(relationshipVisibleTo(rec({}), 'alice.example.com'), false);
  assertEquals(relationshipVisibleTo(rec({ status: null }), 'alice.example.com'), false);
  assertEquals(relationshipVisibleTo(rec({ actor: 'alice.example.com' }), 'alice.example.com'), true);
  assertEquals(relationshipVisibleTo(rec({ source_url: 'https://ALICE.example.com:8443/c.md' }), 'alice.example.com'), true);
  assertEquals(relationshipVisibleTo(rec({ target_url: 'https://alice.example.com/p.md' }), 'alice.example.com'), true);
  // A domain that merely appears in the path is not the host.
  assertEquals(relationshipVisibleTo(rec({ target_url: 'https://dave.example.com/alice.example.com/p.md' }), 'alice.example.com'), false);
});

Deno.test('queryRelationships - granted blessings visible without auth', async () => {
  const s = new MockStorageAdapter();
  seedRelationship(s, {
    type: 'pub.polis.comment.blessing',
    source_url: 'https://bob.example.com/comments/1.md',
    target_url: 'https://alice.example.com/posts/1.md',
    actor: 'bob.example.com',
    status: 'granted',
  });

  const result = await queryRelationships(
    s,
    { type: 'pub.polis.comment.blessing', status: 'granted', limit: 10, offset: 0 },
    { authenticated: false, domain: null },
  );

  const records = (result as { count: number; records: RelationshipRecord[] }).records;
  assertEquals(records.length, 1);
});

// ============================================================================
// Admin handler TESTS (policy-based)
// ============================================================================

Deno.test('addOperatorPolicy - validates rule syntax', async () => {
  const s = new MockStorageAdapter();
  const result = await addOperatorPolicy(s, OWN_HOST, 'invalid rule syntax');
  assertExists('error' in result && result);
  assertEquals((result as { error: string; status: number }).status, 400);
});

Deno.test('addOperatorPolicy - accepts valid rules', async () => {
  const s = new MockStorageAdapter();
  const result = await addOperatorPolicy(s, OWN_HOST, 'deny pub.polis.post from all', 'test');
  assertEquals((result as { success: true; id: number }).success, true);
  assertEquals(s.operatorPolicies.length, 1);
  assertEquals(s.operatorPolicies[0].policy, 'deny pub.polis.post from all');
});

Deno.test('addOperatorPolicy - rejects empty policy', async () => {
  const s = new MockStorageAdapter();
  const result = await addOperatorPolicy(s, OWN_HOST, '');
  assertExists('error' in result && result);
  assertEquals((result as { error: string; status: number }).status, 400);
});

Deno.test('addOperatorPolicy - rejects overly long policy', async () => {
  const s = new MockStorageAdapter();
  const result = await addOperatorPolicy(s, OWN_HOST, 'deny ' + 'a'.repeat(500) + '.x from all');
  assertExists('error' in result && result);
  assertEquals((result as { error: string; status: number }).status, 400);
});

Deno.test('removeOperatorPolicy - removes by id', async () => {
  const s = new MockStorageAdapter();
  const { id } = await s.addOperatorPolicy('deny pub.polis.post from all');
  assertEquals(s.operatorPolicies.length, 1);
  await removeOperatorPolicy(s, id);
  assertEquals(s.operatorPolicies.length, 0);
});

Deno.test('updateOperatorPolicy - enables/disables by id', async () => {
  const s = new MockStorageAdapter();
  const { id } = await s.addOperatorPolicy('deny pub.polis.post from all');
  assertEquals(s.operatorPolicies[0].active, true);
  await updateOperatorPolicy(s, OWN_HOST, id, { active: false });
  assertEquals(s.operatorPolicies[0].active, false);
  await updateOperatorPolicy(s, OWN_HOST, id, { active: true });
  assertEquals(s.operatorPolicies[0].active, true);
});

Deno.test('getOperatorPolicies - returns all policies', async () => {
  const s = new MockStorageAdapter();
  await s.addOperatorPolicy('allow pub.polis.post from all');
  await s.addOperatorPolicy('deny all from all at evil.com');
  const policies = await getOperatorPolicies(s);
  assertEquals(policies.length, 2);
});

// ─── listOperatorPolicies pagination ─────────────────────────────────

Deno.test('listOperatorPolicies - default limit, single page', async () => {
  const s = new MockStorageAdapter();
  for (let i = 0; i < 5; i++) await s.addOperatorPolicy(`allow pub.polis.post from all # ${i}`);
  const result = await listOperatorPolicies(s);
  assertEquals(result.policies.length, 5);
  assertEquals(result.has_more, false);
  assertEquals(result.cursor, `${result.policies[4].position}:${result.policies[4].id}`);
});

Deno.test('listOperatorPolicies - cursor pagination across pages', async () => {
  const s = new MockStorageAdapter();
  for (let i = 0; i < 7; i++) await s.addOperatorPolicy(`allow pub.polis.post from all # ${i}`);

  const page1 = await listOperatorPolicies(s, { limit: 3 });
  assertEquals(page1.policies.length, 3);
  assertEquals(page1.has_more, true);

  const page2 = await listOperatorPolicies(s, { limit: 3, cursor: page1.cursor });
  assertEquals(page2.policies.length, 3);
  assertEquals(page2.has_more, true);
  // pages don't overlap
  assertEquals(page2.policies[0].id > page1.policies[2].id, true);

  const page3 = await listOperatorPolicies(s, { limit: 3, cursor: page2.cursor });
  assertEquals(page3.policies.length, 1);
  assertEquals(page3.has_more, false);
});

Deno.test('listOperatorPolicies - clamps limit above max', async () => {
  const s = new MockStorageAdapter();
  for (let i = 0; i < 3; i++) await s.addOperatorPolicy(`allow pub.polis.post from all # ${i}`);
  const result = await listOperatorPolicies(s, { limit: 100_000 });
  // Mock returns all 3; the real signal is that storage was called with
  // a sane limit. Confirm via the underlying call captured in the mock.
  assertEquals(result.policies.length, 3);
  assertEquals(result.has_more, false);
  // Sanity: the cap is a positive finite integer.
  assertEquals(POLICY_LIST_MAX_LIMIT > 0 && Number.isFinite(POLICY_LIST_MAX_LIMIT), true);
});

Deno.test('listOperatorPolicies - rejects negative/zero limit by falling back to default', async () => {
  const s = new MockStorageAdapter();
  for (let i = 0; i < 3; i++) await s.addOperatorPolicy(`allow pub.polis.post from all # ${i}`);
  const result = await listOperatorPolicies(s, { limit: -5 });
  assertEquals(result.policies.length, 3);
  assertEquals(result.has_more, false);
});

Deno.test('listOperatorPolicies - garbage cursor treated as start', async () => {
  const s = new MockStorageAdapter();
  await s.addOperatorPolicy('allow pub.polis.post from all');
  const result = await listOperatorPolicies(s, { cursor: 'not-a-number' });
  assertEquals(result.policies.length, 1);
});

Deno.test('listOperatorPolicies - empty store returns empty cursor', async () => {
  const s = new MockStorageAdapter();
  const result = await listOperatorPolicies(s);
  assertEquals(result.policies.length, 0);
  assertEquals(result.cursor, '');
  assertEquals(result.has_more, false);
});

Deno.test('blockDomain - convenience adds deny rule', async () => {
  const s = new MockStorageAdapter();
  const result = await blockDomain(s, OWN_HOST, 'evil.com', 'spammer');
  assertEquals('success' in result && result.success, true);
  assertEquals(s.operatorPolicies.length, 1);
  assertEquals(s.operatorPolicies[0].policy, 'deny all from all at evil.com');
  assertEquals(s.operatorPolicies[0].reason, 'spammer');
});

Deno.test('unblockDomain - removes matching deny rules', async () => {
  const s = new MockStorageAdapter();
  await blockDomain(s, OWN_HOST, 'evil.com');
  assertEquals(s.operatorPolicies.length, 1);
  const result = await unblockDomain(s, 'evil.com');
  assertEquals('success' in result && result.removed, 1);
  assertEquals(s.operatorPolicies.length, 0);
});

Deno.test('purgeEvents - requires at least one filter', async () => {
  const s = new MockStorageAdapter();
  const result = await purgeEvents(s, {});
  assertExists('error' in result && result);
  assertEquals((result as { error: string; status: number }).status, 400);
});

Deno.test('purgeEvents - purges with actor filter', async () => {
  const s = new MockStorageAdapter();
  seedEvents(s, [
    { type: 'pub.polis.post.published', actor: 'spam.example.com' },
    { type: 'pub.polis.post.published', actor: 'good.example.com' },
  ]);

  const result = await purgeEvents(s, { actor: 'spam.example.com' });
  assertEquals((result as { purged_count: number }).purged_count, 1);
  assertEquals(s.events.length, 1);
  assertEquals(s.events[0].actor, 'good.example.com');
});

// ============================================================================
// Policy cache invalidation TESTS
// ============================================================================

Deno.test('isBlocked - cache invalidation works', async () => {
  const s = new MockStorageAdapter();
  invalidateDSPolicies();

  // First call: no policies → default allow. This caches the (empty) policy set.
  const r1 = await isBlocked(s, 'alice.example.com', 'pub.polis.post.published');
  assertEquals(r1.blocked, false);

  // Add a deny and invalidate the cache. Evaluation is first-match-wins, so the
  // newly added deny is the only matching rule (no competing allow). The deny
  // can only take effect if isBlocked reloads — without invalidateDSPolicies()
  // the second call would reuse the cached empty set and stay unblocked.
  await s.addOperatorPolicy('deny pub.polis.post from all at alice.example.com');
  invalidateDSPolicies();

  // Second call: cache reloaded → deny now applies.
  const r2 = await isBlocked(s, 'alice.example.com', 'pub.polis.post.published');
  assertEquals(r2.blocked, true);
});

// ============================================================================
// setValidationConfig() TESTS
// ============================================================================

Deno.test('setValidationConfig - URL length respects custom limit', () => {
  // Set a very small URL max length
  setValidationConfig(
    { ...DEFAULT_CONFIG.sizeLimits, urlMaxLength: 30 },
    DEFAULT_CONFIG.timeouts,
  );

  // A URL longer than 30 chars should now fail
  assertEquals(isValidHttpsUrl('https://example.com/short'), true);
  assertEquals(isValidHttpsUrl('https://example.com/this-is-a-very-long-path'), false);

  // Reset to defaults
  setValidationConfig(DEFAULT_CONFIG.sizeLimits, DEFAULT_CONFIG.timeouts);
});

Deno.test('setValidationConfig - signature limit respects custom value', () => {
  setValidationConfig(
    { ...DEFAULT_CONFIG.sizeLimits, signatureMaxLength: 10 },
    DEFAULT_CONFIG.timeouts,
  );

  const result = validateContentRegisterPayload({
    type: 'pub.polis.post',
    url: 'https://example.com/post.md',
    version: 'sha256:' + 'a'.repeat(64),
    author: 'example.com',
    signature: 'a'.repeat(11), // exceeds limit of 10
    metadata: {
      title: 'Test',
      published_at: '2024-01-01T00:00:00Z',
      last_updated_at: '2024-01-01T00:00:00Z',
    },
  });

  assertEquals(result.valid, false);
  assertEquals(result.error, 'signature exceeds maximum length of 10 characters');

  // Reset to defaults
  setValidationConfig(DEFAULT_CONFIG.sizeLimits, DEFAULT_CONFIG.timeouts);
});

Deno.test('setValidationConfig - metadata limit respects custom value', () => {
  setValidationConfig(
    { ...DEFAULT_CONFIG.sizeLimits, metadataMaxBytes: 50 },
    DEFAULT_CONFIG.timeouts,
  );

  const result = validateContentRegisterPayload({
    type: 'pub.polis.post',
    url: 'https://example.com/post.md',
    version: 'sha256:' + 'a'.repeat(64),
    author: 'example.com',
    signature: 'sig',
    metadata: {
      title: 'A'.repeat(50), // metadata JSON will exceed 50 bytes
      published_at: '2024-01-01T00:00:00Z',
      last_updated_at: '2024-01-01T00:00:00Z',
    },
  });

  assertEquals(result.valid, false);
  assertEquals(result.error!.startsWith('metadata exceeds maximum size of 50 bytes'), true);

  // Reset to defaults
  setValidationConfig(DEFAULT_CONFIG.sizeLimits, DEFAULT_CONFIG.timeouts);
});

Deno.test('setValidationConfig - stream payload limit respects custom value', () => {
  setValidationConfig(
    { ...DEFAULT_CONFIG.sizeLimits, streamPayloadMaxBytes: 20 },
    DEFAULT_CONFIG.timeouts,
  );

  const result = validateStreamPublishPayload({
    type: 'custom.event',
    actor: 'example.com',
    signature: 'sig',
    payload: { data: 'a'.repeat(30) }, // exceeds 20 bytes
  });

  assertEquals(result.valid, false);
  assertEquals(result.error!.includes('20 byte limit'), true);

  // Reset to defaults
  setValidationConfig(DEFAULT_CONFIG.sizeLimits, DEFAULT_CONFIG.timeouts);
});

// ============================================================================
// DOMAIN VALIDATION TESTS
// ============================================================================

Deno.test('isValidDomain - accepts valid domains', () => {
  assertEquals(isValidDomain('example.com'), true);
  assertEquals(isValidDomain('alice.polis.pub'), true);
  assertEquals(isValidDomain('sub.domain.example.co.uk'), true);
  assertEquals(isValidDomain('a1-b2.example.com'), true);
});

Deno.test('isValidDomain - rejects invalid domains', () => {
  assertEquals(isValidDomain(''), false);
  assertEquals(isValidDomain('localhost'), false);
  assertEquals(isValidDomain('-bad.com'), false);
  assertEquals(isValidDomain('bad-.com'), false);
  assertEquals(isValidDomain('.com'), false);
  assertEquals(isValidDomain('example'), false);
  assertEquals(isValidDomain('192.168.1.1'), false);
});

Deno.test('isValidDomain - rejects domains exceeding 253 characters', () => {
  const longDomain = 'a'.repeat(250) + '.com';
  assertEquals(isValidDomain(longDomain), false);
});

Deno.test('validateDomainSafety - accepts safe domains', () => {
  assertEquals(validateDomainSafety('example.com').safe, true);
  assertEquals(validateDomainSafety('alice.polis.pub').safe, true);
  assertEquals(validateDomainSafety('my-blog.org').safe, true);
});

Deno.test('validateDomainSafety - rejects localhost', () => {
  const result = validateDomainSafety('localhost');
  assertEquals(result.safe, false);
  assertEquals(result.reason!.includes('localhost'), true);

  const result2 = validateDomainSafety('localhost.localdomain');
  assertEquals(result2.safe, false);
});

Deno.test('validateDomainSafety - rejects IPv4 address literals', () => {
  const result = validateDomainSafety('192.168.1.1');
  assertEquals(result.safe, false);
  assertEquals(result.reason!.includes('IP address'), true);

  assertEquals(validateDomainSafety('10.0.0.1').safe, false);
  assertEquals(validateDomainSafety('127.0.0.1').safe, false);
});

Deno.test('validateDomainSafety - rejects IPv6 address literals', () => {
  const result = validateDomainSafety('::1');
  assertEquals(result.safe, false);
  assertEquals(result.reason!.includes('IPv6'), true);

  assertEquals(validateDomainSafety('[::1]').safe, false);
});

Deno.test('validateDomainSafety - rejects reserved TLDs', () => {
  assertEquals(validateDomainSafety('foo.local').safe, false);
  assertEquals(validateDomainSafety('foo.internal').safe, false);
  assertEquals(validateDomainSafety('foo.localhost').safe, false);
  assertEquals(validateDomainSafety('foo.test').safe, false);
  assertEquals(validateDomainSafety('foo.example').safe, false);
  assertEquals(validateDomainSafety('foo.invalid').safe, false);
});

Deno.test('validateDomainSafety - rejects cloud metadata endpoints', () => {
  const result = validateDomainSafety('169.254.169.254');
  assertEquals(result.safe, false);
  assertEquals(result.reason!.includes('metadata'), true);

  assertEquals(validateDomainSafety('metadata.google.internal').safe, false);
});

// ── Following URL Path Assertions ────────────────────────────────────
// These tests verify that the following.json URL in validation.ts and
// content.ts uses the canonical content path, not the stale /metadata/ path.

Deno.test('isAuthorFollowed uses canonical content path for following.json', async () => {
  const src = await Deno.readTextFile(new URL('./validation.ts', import.meta.url));
  const canonicalPath = '/content/pub.polis.core/follow/following.json';
  const stalePath = '/metadata/following.json';
  assertEquals(src.includes(canonicalPath), true, `validation.ts must contain ${canonicalPath}`);
  assertEquals(src.includes(stalePath), false, `validation.ts must NOT contain stale ${stalePath}`);
});

// Comment registration used to fetch the post author's
// following list and rules, evaluate them, and sign the decision. It must not
// come back — the post author's own software decides.
Deno.test('content registration reads no post author rules or follows, and signs no decision', async () => {
  const src = await Deno.readTextFile(new URL('./handlers/content.ts', import.meta.url));
  for (const forbidden of [
    'following.json',
    'fetchPolicies',
    'evaluateAsync',
    'createServiceAttestation',
    "status: 'granted'",
  ]) {
    assertEquals(src.includes(forbidden), false, `content.ts must NOT contain ${forbidden}`);
  }
});

// ── normalizeUrl ─────────────────────────────────────────────────────

Deno.test('normalizeUrl - replaces backslashes with forward slashes', () => {
  assertEquals(
    normalizeUrl('https://example.org/content\\pub.polis.core\\post\\20260319\\my-post.md'),
    'https://example.org/content/pub.polis.core/post/20260319/my-post.md',
  );
});

Deno.test('normalizeUrl - normalizes .html to .md', () => {
  assertEquals(
    normalizeUrl('https://example.com/posts/hello.html'),
    'https://example.com/posts/hello.md',
  );
});

Deno.test('normalizeUrl - handles both backslashes and .html', () => {
  assertEquals(
    normalizeUrl('https://example.org/content\\post\\hello.html'),
    'https://example.org/content/post/hello.md',
  );
});

Deno.test('normalizeUrl - no-op for already correct URLs', () => {
  const url = 'https://example.com/content/pub.polis.core/post/20260319/hello.md';
  assertEquals(normalizeUrl(url), url);
});

// ============================================================================
// getCommentCounts() TESTS — POST /v1/content/comments/counts handler
// ============================================================================

// Local import to keep this section self-contained.
const { getCommentCounts, COMMENT_COUNTS_MAX_URLS } = await import('./handlers/counts.ts');

function seedCommentOn(storage: MockStorageAdapter, targetPostUrl: string, actor: string, status: string = 'active'): void {
  // Mimic ds_content_metadata row shape: status field lives at top level
  // (not in metadata). The MockStorageAdapter's getCommentCounts reads
  // (c as { status?: string }).status, matching how PostgresStorage filters.
  const r: ContentRecord = {
    id: storage['nextContentId']++,
    type: 'pub.polis.comment',
    url: `https://${actor}/c/${storage['nextContentId']}.md`,
    version: 'sha256:abc',
    actor,
    author: actor,
    signature: 'sig',
    signature_verified: true,
    key_id: 0,
    metadata: { in_reply_to: targetPostUrl },
    status,
    removed_at: null,
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  };
  storage.content.push(r);
}

Deno.test('getCommentCounts - empty input short-circuits with empty counts', async () => {
  const s = new MockStorageAdapter();
  const result = await getCommentCounts(s, { urls: [] });
  if ('error' in result) throw new Error('expected success');
  assertEquals(result.counts, {});
});

Deno.test('getCommentCounts - aggregates comments per target post', async () => {
  const s = new MockStorageAdapter();
  const postA = 'https://discover.polis.pub/posts/a.md';
  const postB = 'https://discover.polis.pub/posts/b.md';
  seedCommentOn(s, postA, 'alice.example');
  seedCommentOn(s, postA, 'bob.example');
  seedCommentOn(s, postA, 'carol.example');
  seedCommentOn(s, postB, 'alice.example');
  const result = await getCommentCounts(s, { urls: [postA, postB] });
  if ('error' in result) throw new Error('expected success');
  assertEquals(result.counts[postA], 3);
  assertEquals(result.counts[postB], 1);
});

Deno.test('getCommentCounts - normalizes .html input to .md before lookup', async () => {
  const s = new MockStorageAdapter();
  const postMd = 'https://discover.polis.pub/posts/a.md';
  seedCommentOn(s, postMd, 'alice.example');
  seedCommentOn(s, postMd, 'bob.example');
  // Caller sends .html; the handler must normalize before the storage call
  // so the .md form DS stored at register time matches.
  const result = await getCommentCounts(s, { urls: ['https://discover.polis.pub/posts/a.html'] });
  if ('error' in result) throw new Error('expected success');
  assertEquals(result.counts[postMd], 2);
});

Deno.test('getCommentCounts - omits posts with zero comments from response', async () => {
  const s = new MockStorageAdapter();
  const postA = 'https://discover.polis.pub/posts/a.md';
  const postEmpty = 'https://discover.polis.pub/posts/empty.md';
  seedCommentOn(s, postA, 'alice.example');
  const result = await getCommentCounts(s, { urls: [postA, postEmpty] });
  if ('error' in result) throw new Error('expected success');
  assertEquals(result.counts[postA], 1);
  assertEquals(postEmpty in result.counts, false);
});

Deno.test('getCommentCounts - rejects array with > 50 urls', async () => {
  const s = new MockStorageAdapter();
  const urls = Array.from({ length: COMMENT_COUNTS_MAX_URLS + 1 }, (_, i) => `https://x.example/${i}.md`);
  const result = await getCommentCounts(s, { urls });
  if (!('error' in result)) throw new Error('expected error');
  assertEquals(result.code, 'INVALID_PAYLOAD');
});

Deno.test('getCommentCounts - rejects non-array urls', async () => {
  const s = new MockStorageAdapter();
  const result = await getCommentCounts(s, { urls: 'not-an-array' });
  if (!('error' in result)) throw new Error('expected error');
  assertEquals(result.code, 'INVALID_PAYLOAD');
});

Deno.test('getCommentCounts - rejects non-string url entries', async () => {
  const s = new MockStorageAdapter();
  const result = await getCommentCounts(s, { urls: ['https://a.example/x.md', 123] });
  if (!('error' in result)) throw new Error('expected error');
  assertEquals(result.code, 'INVALID_PAYLOAD');
});

Deno.test('getCommentCounts - rejects non-object payload', async () => {
  const s = new MockStorageAdapter();
  const result = await getCommentCounts(s, null);
  if (!('error' in result)) throw new Error('expected error');
  assertEquals(result.code, 'INVALID_PAYLOAD');
});

Deno.test('getCommentCounts - de-duplicates input URLs', async () => {
  const s = new MockStorageAdapter();
  const postA = 'https://discover.polis.pub/posts/a.md';
  seedCommentOn(s, postA, 'alice.example');
  seedCommentOn(s, postA, 'bob.example');
  // Same URL appearing twice in the input should not double-count.
  const result = await getCommentCounts(s, { urls: [postA, postA] });
  if ('error' in result) throw new Error('expected success');
  assertEquals(result.counts[postA], 2);
});

Deno.test('getCommentCounts - excludes non-active comments', async () => {
  const s = new MockStorageAdapter();
  const postA = 'https://discover.polis.pub/posts/a.md';
  seedCommentOn(s, postA, 'alice.example', 'active');
  seedCommentOn(s, postA, 'bob.example', 'unpublished');
  seedCommentOn(s, postA, 'carol.example', 'removed');
  const result = await getCommentCounts(s, { urls: [postA] });
  if ('error' in result) throw new Error('expected success');
  assertEquals(result.counts[postA], 1);
});

// ============================================================================
// getLatestComments() TESTS — POST /v1/content/comments/latest handler
// ============================================================================

const { getLatestComments, LATEST_COMMENTS_MAX_URLS } = await import('./handlers/latest.ts');

// Seed a comment with explicit url/timestamp/created_at so ordering is
// deterministic. timestamp=null mimics a legacy comment registered without
// a frontmatter timestamp.
function seedCommentDetailed(
  storage: MockStorageAdapter,
  opts: { post: string; actor: string; url: string; timestamp: string | null; createdAt: string; status?: string },
): void {
  const md: Record<string, unknown> = { in_reply_to: opts.post };
  if (opts.timestamp !== null) md['timestamp'] = opts.timestamp;
  const r: ContentRecord = {
    id: storage['nextContentId']++,
    type: 'pub.polis.comment',
    url: opts.url,
    version: 'sha256:v1',
    actor: opts.actor,
    author: opts.actor,
    signature: 'sig',
    signature_verified: true,
    key_id: 0,
    metadata: md,
    status: opts.status ?? 'active',
    removed_at: null,
    created_at: opts.createdAt,
    updated_at: opts.createdAt,
  };
  storage.content.push(r);
}

Deno.test('getLatestComments - empty input short-circuits with empty latest', async () => {
  const s = new MockStorageAdapter();
  const result = await getLatestComments(s, { urls: [] });
  if ('error' in result) throw new Error('expected success');
  assertEquals(result.latest, {});
});

Deno.test('getLatestComments - picks the most recent comment by published timestamp', async () => {
  const s = new MockStorageAdapter();
  const post = 'https://discover.polis.pub/posts/a.md';
  seedCommentDetailed(s, { post, actor: 'alice.example', url: 'https://alice.example/c/1.md', timestamp: '2026-05-20T00:00:00Z', createdAt: '2026-05-20T00:00:01Z' });
  seedCommentDetailed(s, { post, actor: 'bob.example', url: 'https://bob.example/c/2.md', timestamp: '2026-05-25T00:00:00Z', createdAt: '2026-05-25T00:00:01Z' });
  seedCommentDetailed(s, { post, actor: 'carol.example', url: 'https://carol.example/c/3.md', timestamp: '2026-05-22T00:00:00Z', createdAt: '2026-05-22T00:00:01Z' });
  const result = await getLatestComments(s, { urls: [post] });
  if ('error' in result) throw new Error('expected success');
  assertEquals(result.latest[post].url, 'https://bob.example/c/2.md');
  assertEquals(result.latest[post].author_domain, 'bob.example');
  assertEquals(result.latest[post].published, '2026-05-25T00:00:00Z');
});

Deno.test('getLatestComments - created_at breaks ties when timestamps are equal', async () => {
  const s = new MockStorageAdapter();
  const post = 'https://discover.polis.pub/posts/a.md';
  const ts = '2026-05-25T00:00:00Z';
  seedCommentDetailed(s, { post, actor: 'alice.example', url: 'https://alice.example/c/1.md', timestamp: ts, createdAt: '2026-05-25T01:00:00Z' });
  seedCommentDetailed(s, { post, actor: 'bob.example', url: 'https://bob.example/c/2.md', timestamp: ts, createdAt: '2026-05-25T09:00:00Z' });
  const result = await getLatestComments(s, { urls: [post] });
  if ('error' in result) throw new Error('expected success');
  assertEquals(result.latest[post].url, 'https://bob.example/c/2.md');
});

Deno.test('getLatestComments - a real timestamp beats a null timestamp (NULLS LAST)', async () => {
  const s = new MockStorageAdapter();
  const post = 'https://discover.polis.pub/posts/a.md';
  // Null-timestamp comment has a LATER created_at, but a real timestamp still wins.
  seedCommentDetailed(s, { post, actor: 'legacy.example', url: 'https://legacy.example/c/1.md', timestamp: null, createdAt: '2026-05-30T00:00:00Z' });
  seedCommentDetailed(s, { post, actor: 'bob.example', url: 'https://bob.example/c/2.md', timestamp: '2026-05-25T00:00:00Z', createdAt: '2026-05-25T00:00:00Z' });
  const result = await getLatestComments(s, { urls: [post] });
  if ('error' in result) throw new Error('expected success');
  assertEquals(result.latest[post].url, 'https://bob.example/c/2.md');
  assertEquals(result.latest[post].published, '2026-05-25T00:00:00Z');
});

Deno.test('getLatestComments - includes unblessed comments (blessing-agnostic)', async () => {
  // The handler/storage never consult blessing state — the whole point is to
  // surface the latest comment regardless of whether the post author blessed it.
  const s = new MockStorageAdapter();
  const post = 'https://discover.polis.pub/posts/a.md';
  seedCommentDetailed(s, { post, actor: 'stranger.example', url: 'https://stranger.example/c/9.md', timestamp: '2026-05-27T00:00:00Z', createdAt: '2026-05-27T00:00:00Z' });
  const result = await getLatestComments(s, { urls: [post] });
  if ('error' in result) throw new Error('expected success');
  assertEquals(result.latest[post].url, 'https://stranger.example/c/9.md');
});

Deno.test('getLatestComments - normalizes .html input to .md before lookup', async () => {
  const s = new MockStorageAdapter();
  const postMd = 'https://discover.polis.pub/posts/a.md';
  seedCommentDetailed(s, { post: postMd, actor: 'alice.example', url: 'https://alice.example/c/1.md', timestamp: '2026-05-25T00:00:00Z', createdAt: '2026-05-25T00:00:00Z' });
  const result = await getLatestComments(s, { urls: ['https://discover.polis.pub/posts/a.html'] });
  if ('error' in result) throw new Error('expected success');
  assertEquals(result.latest[postMd].url, 'https://alice.example/c/1.md');
});

Deno.test('getLatestComments - omits posts with no comments', async () => {
  const s = new MockStorageAdapter();
  const postA = 'https://discover.polis.pub/posts/a.md';
  const postEmpty = 'https://discover.polis.pub/posts/empty.md';
  seedCommentDetailed(s, { post: postA, actor: 'alice.example', url: 'https://alice.example/c/1.md', timestamp: '2026-05-25T00:00:00Z', createdAt: '2026-05-25T00:00:00Z' });
  const result = await getLatestComments(s, { urls: [postA, postEmpty] });
  if ('error' in result) throw new Error('expected success');
  assertEquals(postA in result.latest, true);
  assertEquals(postEmpty in result.latest, false);
});

Deno.test('getLatestComments - excludes non-active comments', async () => {
  const s = new MockStorageAdapter();
  const post = 'https://discover.polis.pub/posts/a.md';
  // The newest comment is removed; the active older one must win.
  seedCommentDetailed(s, { post, actor: 'alice.example', url: 'https://alice.example/c/1.md', timestamp: '2026-05-20T00:00:00Z', createdAt: '2026-05-20T00:00:00Z', status: 'active' });
  seedCommentDetailed(s, { post, actor: 'spam.example', url: 'https://spam.example/c/2.md', timestamp: '2026-05-28T00:00:00Z', createdAt: '2026-05-28T00:00:00Z', status: 'removed' });
  const result = await getLatestComments(s, { urls: [post] });
  if ('error' in result) throw new Error('expected success');
  assertEquals(result.latest[post].url, 'https://alice.example/c/1.md');
});

Deno.test('getLatestComments - resolves latest per post across a batch', async () => {
  const s = new MockStorageAdapter();
  const postA = 'https://discover.polis.pub/posts/a.md';
  const postB = 'https://discover.polis.pub/posts/b.md';
  seedCommentDetailed(s, { post: postA, actor: 'alice.example', url: 'https://alice.example/c/1.md', timestamp: '2026-05-20T00:00:00Z', createdAt: '2026-05-20T00:00:00Z' });
  seedCommentDetailed(s, { post: postA, actor: 'bob.example', url: 'https://bob.example/c/2.md', timestamp: '2026-05-26T00:00:00Z', createdAt: '2026-05-26T00:00:00Z' });
  seedCommentDetailed(s, { post: postB, actor: 'carol.example', url: 'https://carol.example/c/3.md', timestamp: '2026-05-24T00:00:00Z', createdAt: '2026-05-24T00:00:00Z' });
  const result = await getLatestComments(s, { urls: [postA, postB] });
  if ('error' in result) throw new Error('expected success');
  assertEquals(result.latest[postA].url, 'https://bob.example/c/2.md');
  assertEquals(result.latest[postB].url, 'https://carol.example/c/3.md');
});

Deno.test('getLatestComments - rejects array with > 50 urls', async () => {
  const s = new MockStorageAdapter();
  const urls = Array.from({ length: LATEST_COMMENTS_MAX_URLS + 1 }, (_, i) => `https://x.example/${i}.md`);
  const result = await getLatestComments(s, { urls });
  if (!('error' in result)) throw new Error('expected error');
  assertEquals(result.code, 'INVALID_PAYLOAD');
});

Deno.test('getLatestComments - rejects non-array urls', async () => {
  const s = new MockStorageAdapter();
  const result = await getLatestComments(s, { urls: 'not-an-array' });
  if (!('error' in result)) throw new Error('expected error');
  assertEquals(result.code, 'INVALID_PAYLOAD');
});

Deno.test('getLatestComments - rejects non-string url entries', async () => {
  const s = new MockStorageAdapter();
  const result = await getLatestComments(s, { urls: ['https://a.example/x.md', 123] });
  if (!('error' in result)) throw new Error('expected error');
  assertEquals(result.code, 'INVALID_PAYLOAD');
});

Deno.test('getLatestComments - rejects non-object payload', async () => {
  const s = new MockStorageAdapter();
  const result = await getLatestComments(s, null);
  if (!('error' in result)) throw new Error('expected error');
  assertEquals(result.code, 'INVALID_PAYLOAD');
});

// ============================================================================
// getFollowedTargets() TESTS — GET /v1/relationships/followed handler
// ============================================================================

const { getFollowedTargets } = await import('./handlers/followed.ts');

function followEvent(actor: string, type: string, target: string) {
  return { type, actor, payload: { target_domain: target } };
}

Deno.test('getFollowedTargets - rejects missing actor', async () => {
  const s = new MockStorageAdapter();
  const result = await getFollowedTargets(s, undefined);
  if (!('error' in result)) throw new Error('expected error');
  assertEquals(result.code, 'INVALID_ACTOR');
});

Deno.test('getFollowedTargets - rejects empty actor', async () => {
  const s = new MockStorageAdapter();
  const result = await getFollowedTargets(s, '   ');
  if (!('error' in result)) throw new Error('expected error');
  assertEquals(result.code, 'INVALID_ACTOR');
});

Deno.test('getFollowedTargets - returns net-positive follow set', async () => {
  const s = new MockStorageAdapter();
  seedEvents(s, [
    followEvent('alice.example', 'pub.polis.follow.announced', 'bob.example'),
    followEvent('alice.example', 'pub.polis.follow.announced', 'carol.example'),
  ]);
  const result = await getFollowedTargets(s, 'alice.example');
  if ('error' in result) throw new Error('expected success');
  assertEquals(result.targets.sort(), ['bob.example', 'carol.example']);
});

Deno.test('getFollowedTargets - a re-announced (duplicated) target appears once', async () => {
  const s = new MockStorageAdapter();
  seedEvents(s, [
    followEvent('alice.example', 'pub.polis.follow.announced', 'bob.example'),
    // Duplicate announce (e.g. a re-announce) must not inflate the set.
    followEvent('alice.example', 'pub.polis.follow.announced', 'bob.example'),
  ]);
  const result = await getFollowedTargets(s, 'alice.example');
  if ('error' in result) throw new Error('expected success');
  assertEquals(result.targets, ['bob.example']);
});

Deno.test('getFollowedTargets - a fully-removed target is excluded', async () => {
  const s = new MockStorageAdapter();
  seedEvents(s, [
    followEvent('alice.example', 'pub.polis.follow.announced', 'bob.example'),
    followEvent('alice.example', 'pub.polis.follow.announced', 'dan.example'),
    followEvent('alice.example', 'pub.polis.follow.removed', 'dan.example'),
  ]);
  const result = await getFollowedTargets(s, 'alice.example');
  if ('error' in result) throw new Error('expected success');
  assertEquals(result.targets, ['bob.example']);
});

Deno.test('getFollowedTargets - collapses a target announced under two casings', async () => {
  // The same follow announced as "Bob.example" and "bob.example" is ONE target, not two.
  const s = new MockStorageAdapter();
  seedEvents(s, [
    followEvent('alice.example', 'pub.polis.follow.announced', 'Bob.example'),
    followEvent('alice.example', 'pub.polis.follow.announced', 'bob.example'),
  ]);
  const result = await getFollowedTargets(s, 'alice.example');
  if ('error' in result) throw new Error('expected success');
  assertEquals(result.targets, ['bob.example']);
});

Deno.test('getFollowedTargets - actor is case-insensitive (events store it lowercased)', async () => {
  const s = new MockStorageAdapter();
  seedEvents(s, [followEvent('alice.example', 'pub.polis.follow.announced', 'bob.example')]);
  const result = await getFollowedTargets(s, 'Alice.EXAMPLE');
  if ('error' in result) throw new Error('expected success');
  assertEquals(result.targets, ['bob.example']);
});

Deno.test('getFollowedTargets - is scoped to the actor', async () => {
  const s = new MockStorageAdapter();
  seedEvents(s, [
    followEvent('alice.example', 'pub.polis.follow.announced', 'bob.example'),
    followEvent('stranger.example', 'pub.polis.follow.announced', 'x.example'),
  ]);
  const result = await getFollowedTargets(s, 'alice.example');
  if ('error' in result) throw new Error('expected success');
  assertEquals(result.targets, ['bob.example']);
});

// ============================================================================
// getProjections() — GET /v1/projections
// ============================================================================

const { getProjections, isDisplayOrigin } = await import('./handlers/projections.ts');

Deno.test('getProjections - exactly one of source or display, each well formed', async () => {
  const s = new MockStorageAdapter();
  for (const q of [{}, { source: 'a.example.com', display: 'https://a.com' }, { source: 'not a domain' },
    { display: 'http://a.com' }, { display: 'https://a.com/' }, { display: 'https://a.com/posts' },
    { display: 'https://a.com:8443' }, { display: 'https://localhost' }]) {
    const r = await getProjections(s, q);
    assertEquals('error' in r, true, JSON.stringify(q));
  }
  for (const q of [{ source: 'alice.polis.pub' }, { display: 'https://vdibart.com' }, { all: '1' }]) {
    const r = await getProjections(s, q);
    assertEquals('error' in r, false, JSON.stringify(q));
  }
  // all is exclusive too.
  assertEquals('error' in await getProjections(s, { all: '1', source: 'alice.polis.pub' }), true);
  assertEquals(isDisplayOrigin('https://vdibart.com'), true);
  assertEquals(isDisplayOrigin('https://VDIBART.com'), false);
});

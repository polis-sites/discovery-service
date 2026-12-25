/**
 * Additional handler tests for stream, relationships, and helpers
 * that core_test.ts doesn't yet cover.
 *
 * Focus is on testable paths that don't require network — payload
 * validation, timestamp replay defense, rate limiting, SSRF rejection,
 * not-found short-circuits, and pure-passthrough handlers like
 * getStreamHealth. Network paths (fetchWellKnownPolis, real signature
 * verify) are intentionally not covered here; they're integration
 * concerns.
 */

import { assertEquals } from 'https://deno.land/std@0.224.0/assert/mod.ts';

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
import type { ContentRegistrationState } from './storage.ts';
import type { StorageAdapter, NewContentInput, NewEventInput, NewRelationshipInput, NewSiteInput } from './storage.ts';
import type { OperatorPolicy } from './handlers/admin.ts';

import { updateRelationship } from './handlers/relationships.ts';
import { listSites, registerSite, unregisterSite } from './handlers/sites.ts';
import { rotateKey } from './handlers/keys.ts';
import { publishToStream, getStreamHealth, queryStream } from './handlers/stream.ts';
import { commentBeseechRequested, commentUnpublishTargetDomain, queryContent } from './handlers/content.ts';
import { validateRelationshipUpdatePayload, validateStreamPublishPayload, buildStreamCanonicalJSON } from './validation.ts';
import { invalidateDSPolicies } from './stream.ts';

// ============================================================================
// MOCK STORAGE — minimal, focused on the methods these handlers touch.
// Mirrors the larger mock in core_test.ts but keeps to what's needed.
// ============================================================================

class MockStorage implements StorageAdapter {
  content: ContentRecord[] = [];
  relationships: RelationshipRecord[] = [];
  events: StreamEvent[] = [];
  sites: RegisteredSiteRow[] = [];
  operatorPolicies: OperatorPolicy[] = [];
  health = { latest_cursor: '0', oldest_cursor: '0', event_count: 0 };

  private nextEventId = 1;
  private nextRelId = 1;
  private nextContentId = 1;
  private nextPolicyId = 1;

  async close(): Promise<void> {}

  async getSiteByDomain(domain: string): Promise<RegisteredSiteRow | null> {
    return this.sites.find((s) => s.domain === domain) || null;
  }
  async upsertSite(_site: NewSiteInput): Promise<RegisteredSiteRow> { throw new Error('not impl'); }
  async registerSiteAtomic(_s: NewSiteInput, _pk: string, _kid: string, _new: boolean): Promise<RegisteredSiteRow> { throw new Error('not impl'); }
  async deleteSite(_d: string): Promise<void> {}
  async getSiteCount(): Promise<number> { return this.sites.length; }
  async listSites(_f: SiteListFilters): Promise<SiteListResult> { return { rows: [], next_cursor: null }; }
  async ping(): Promise<void> {}

  async insertKeyHistory(_d: string, _pk: string, _vf: Date, _ts: string | null): Promise<number> { return 1; }
  async getCurrentKey(_d: string): Promise<import('./types.ts').KeyHistoryRecord | null> { return null; }
  async getKeyHistory(_d: string): Promise<import('./types.ts').KeyHistoryRecord[]> { return []; }
  async keyKnownElsewhere(_pk: string, _d: string): Promise<boolean> { return false; }
  async closeKey(_k: number, _v: Date): Promise<void> {}
  async rotateKey(_oid: number, _d: string, _npk: string, _now: Date, _ts: string): Promise<number> { return 2; }

  async getContentByTypeAndUrl(t: string, u: string): Promise<ContentRecord | null> {
    return this.content.find((c) => c.type === t && c.url === u) || null;
  }
  async queryContent(f: ContentQueryFilters): Promise<ContentRecord[]> {
    // Filters `content` the way the real adapter does, so a test can seed rows
    // and see what a query actually returns. Every existing caller seeds
    // nothing and still gets [].
    return this.content.filter((c) =>
      c.type === f.type && c.status === 'active' && (!f.actor || c.actor === f.actor)
    );
  }
  // Stubs to satisfy StorageAdapter (unpublish + cascade); unused by these tests.
  async unpublishContent(_type: string, _url: string): Promise<boolean> { return true; }
  async orphanBlessingsForPost(_postUrl: string): Promise<{ orphaned: number; denied: number }> { return { orphaned: 0, denied: 0 }; }
  async resetCommentBlessing(_commentUrl: string): Promise<void> {}
  async upsertContent(_i: NewContentInput): Promise<ContentRecord> { throw new Error('not impl'); }
  async deleteContent(_t: string, _u: string): Promise<void> {}
  async softDeleteContent(_t: string, _u: string): Promise<boolean> { return true; }
  async getContentRegistrationState(_t: string, _u: string): Promise<ContentRegistrationState | null> { return null; }
  async listRegistrationSignatures(_a: string, _u: string): Promise<string[]> { return []; }
  async listSiteRegistrationSignatures(_d: string): Promise<string[]> { return []; }

  async getRelationship(t: string, su: string, tu: string): Promise<RelationshipRecord | null> {
    return this.relationships.find(
      (r) => r.type === t && r.source_url === su && r.target_url === tu,
    ) || null;
  }
  async queryRelationships(_f: RelationshipQueryFilters): Promise<RelationshipRecord[]> { return []; }
  async upsertRelationship(rel: NewRelationshipInput): Promise<RelationshipRecord> {
    const rec: RelationshipRecord = {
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
    this.relationships.push(rec);
    return rec;
  }
  async updateRelationshipStatus(t: string, su: string, tu: string, status: string, sig: string, _at: string, expected?: string): Promise<RelationshipRecord | null> {
    const r = this.relationships.find((r) => r.type === t && r.source_url === su && r.target_url === tu);
    if (!r) return null;
    if (expected && r.status !== expected) return null;
    r.status = status;
    r.signature = sig;
    r.updated_at = new Date().toISOString();
    return r;
  }
  async deleteRelationshipsForContent(_u: string): Promise<void> {}

  async queryEvents(_f: StreamQueryFilters): Promise<StreamEvent[]> { return []; }
  async queryEventsUnified(_f: StreamUnifiedFilters): Promise<StreamEvent[]> { return []; }
  async insertEvent(e: NewEventInput): Promise<StreamEvent | null> {
    const se: StreamEvent = {
      id: this.nextEventId++,
      type: e.type,
      created_at: new Date().toISOString(),
      actor: e.actor,
      signature: e.signature,
      payload: e.payload,
      signed_by: e.signed_by,
      principal: e.principal,
      authority: e.authority,
    };
    this.events.push(se);
    return se;
  }
  async findCustodyGrant(_p: string, _a: string): Promise<{ url: string; withdrawn: boolean } | null> { return null; }
  async findAgentGrant(_p: string, _g: string): Promise<{ url: string; withdrawn: boolean } | null> { return null; }
  async getStreamHealth(): Promise<{ latest_cursor: string; oldest_cursor: string; event_count: number }> {
    return this.health;
  }
  async purgeEvents(_f: { actor?: string; type?: string; before?: string }): Promise<number> { return 0; }

  async getOperatorPolicies(): Promise<OperatorPolicy[]> { return this.operatorPolicies; }
  async listOperatorPolicies(_o: { limit: number; after?: { position: number; id: number } }): Promise<OperatorPolicy[]> { return []; }
  async addOperatorPolicy(p: string, r?: string): Promise<{ id: number; position: number }> {
    const id = this.nextPolicyId++;
    this.operatorPolicies.push({
      id, position: id, active: true, policy: p, reason: r ?? null,
      created_at: new Date().toISOString(), updated_at: new Date().toISOString(),
    });
    return { id, position: id };
  }
  async removeOperatorPolicy(_id: number): Promise<boolean> { return false; }
  async removeOperatorPoliciesByRule(_r: string): Promise<number> { return 0; }
  async updateOperatorPolicy(_id: number, _c: unknown): Promise<boolean> { return false; }

  async getCommentCounts(_us: string[]): Promise<Map<string, number>> { return new Map(); }
  async listProjections(_f: { source?: string; display?: string; all?: boolean }): Promise<import('./storage.ts').ProjectionClaim[]> { return []; }
  async getLatestComments(_us: string[]): Promise<Map<string, import('./storage.ts').LatestComment>> { return new Map(); }

  async checkRateLimit(_d: string, _e: string, limit: number, _w: number): Promise<RateLimitResult> {
    return { allowed: true, current_count: 0, limit };
  }
  async checkContentQuota(_a: string, limit: number, _w: number): Promise<RateLimitResult> {
    return { allowed: true, current_count: 0, limit };
  }
  async cleanupRateLimits(_h: number): Promise<number> { return 0; }
  async archiveEvents(_d: number): Promise<number> { return 0; }
  async listEventSignatures(): Promise<string[]> { return []; }
  async lastFollowSignedAt(): Promise<string | null> { return null; }
  async followedTargets(_a: string): Promise<string[]> { return []; }
  async insertAuditLog(_e: { action: string; params: Record<string, unknown>; ip: string; result: 'success' | 'error'; detail?: string }): Promise<void> {}

  async getDSKey(_k: string): Promise<{ key_id: string; public_key: string; active: boolean } | null> { return null; }
  async insertDSKey(_k: string, _p: string): Promise<void> {}
  async deactivateDSKey(_k: string): Promise<void> {}
  async setAttestationKeyId(_d: string, _k: string): Promise<void> {}

  /** Test helper: seed a relationship row. */
  seedRel(rel: Omit<RelationshipRecord, 'id' | 'created_at' | 'updated_at'>): void {
    this.relationships.push({
      id: this.nextRelId++,
      ...rel,
      created_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
    });
  }
  /** Test helper: seed a registered site. */
  seedSite(domain: string): void {
    const now = new Date().toISOString();
    this.sites.push({
      id: this.sites.length + 1,
      domain,
      registry_url: `https://registry.test/${domain}`,
      email: null,
      author_name: null,
      description: null,
      registration_version: 1,
      registration_payload: {},
      owner_signature: 'sig',
      service_attestation: 'attestation',
      attestation_key_id: null,
      created_at: now,
      updated_at: now,
    });
  }
}

// ============================================================================
// HELPERS
// ============================================================================

function freshTimestamp(): string {
  return new Date().toISOString();
}

function staleTimestamp(): string {
  return new Date(Date.now() - 10 * 60 * 1000).toISOString();
}

// ============================================================================
// updateRelationship — VALIDATION & SHORT-CIRCUIT PATHS
// (Network paths like fetchWellKnownPolis are not exercised here.)
// ============================================================================

Deno.test('updateRelationship - rejects payload missing required fields', async () => {
  const s = new MockStorage();
  const result = await updateRelationship(s, {
    type: 'pub.polis.comment.blessing',
    source_url: 'https://bob.example/comments/r.md',
    // target_url missing
    action: 'grant',
    timestamp: freshTimestamp(),
    signature: 'sig',
  } as Parameters<typeof updateRelationship>[1]);
  if (!('error' in result)) {
    throw new Error('expected error result');
  }
  assertEquals(result.status, 400);
});

Deno.test('updateRelationship - rejects invalid action', async () => {
  const s = new MockStorage();
  const result = await updateRelationship(s, {
    type: 'pub.polis.comment.blessing',
    source_url: 'https://bob.example/comments/r.md',
    target_url: 'https://alice.example/posts/p.md',
    action: 'erase', // invalid
    timestamp: freshTimestamp(),
    signature: 'sig',
  });
  if (!('error' in result)) throw new Error('expected error');
  assertEquals(result.status, 400);
});

Deno.test('updateRelationship - rejects stale timestamp (replay defense)', async () => {
  const s = new MockStorage();
  const result = await updateRelationship(s, {
    type: 'pub.polis.comment.blessing',
    source_url: 'https://bob.example/comments/r.md',
    target_url: 'https://alice.example/posts/p.md',
    action: 'grant',
    timestamp: staleTimestamp(),
    signature: 'sig',
  });
  if (!('error' in result)) throw new Error('expected error');
  assertEquals(result.status, 400);
  assertEquals(result.error.includes('too old'), true);
});

Deno.test('updateRelationship - rejects http (non-https) target_url', async () => {
  const s = new MockStorage();
  const result = await updateRelationship(s, {
    type: 'pub.polis.comment.blessing',
    source_url: 'https://bob.example/comments/r.md',
    target_url: 'http://alice.example/posts/p.md',
    action: 'grant',
    timestamp: freshTimestamp(),
    signature: 'sig',
  });
  if (!('error' in result)) throw new Error('expected error');
  assertEquals(result.status, 400);
});

Deno.test('updateRelationship - rejects unsafe target domain (SSRF)', async () => {
  const s = new MockStorage();
  // localhost is the canonical SSRF target — validateDomainSafety blocks it.
  const result = await updateRelationship(s, {
    type: 'pub.polis.comment.blessing',
    source_url: 'https://bob.example/comments/r.md',
    target_url: 'https://localhost/posts/p.md',
    action: 'grant',
    timestamp: freshTimestamp(),
    signature: 'sig',
  });
  if (!('error' in result)) throw new Error('expected error');
  assertEquals(result.status, 400);
});

Deno.test('updateRelationship - 404 when relationship row does not exist', async () => {
  const s = new MockStorage();
  // No seeded relationship — getRelationship returns null
  const result = await updateRelationship(s, {
    type: 'pub.polis.comment.blessing',
    // Use a non-reserved target domain: validateDomainSafety (SSRF protection)
    // rejects reserved TLDs like `.example` with 400 BEFORE the row-lookup, which
    // would mask the 404 this test is asserting.
    source_url: 'https://bob.polis.pub/comments/r.md',
    target_url: 'https://alice.polis.pub/posts/p.md',
    action: 'grant',
    timestamp: freshTimestamp(),
    signature: 'sig',
  });
  if (!('error' in result)) throw new Error('expected error');
  assertEquals(result.status, 404);
});

// ============================================================================
// publishToStream — VALIDATION & SHORT-CIRCUIT PATHS
// ============================================================================

Deno.test('publishToStream - rejects payload missing type', async () => {
  const s = new MockStorage();
  const result = await publishToStream(s, {
    type: '',
    actor: 'alice.example',
    payload: {},
    signature: 'sig',
  });
  if (!('error' in result)) throw new Error('expected error');
  assertEquals(result.status, 400);
});

Deno.test('publishToStream - rejects pub.polis.* event types not in client allow-list', async () => {
  const s = new MockStorage();
  s.seedSite('alice.example');
  const result = await publishToStream(s, {
    // post.published is server-emitted; clients can't publish it via stream.
    type: 'pub.polis.post.published',
    actor: 'alice.example',
    payload: {},
    signature: 'sig',
  });
  if (!('error' in result)) throw new Error('expected error');
  assertEquals(result.status, 400);
  assertEquals(result.error.includes('reserved for server-side'), true);
});

Deno.test('publishToStream - 403 when actor is not a registered site', async () => {
  const s = new MockStorage();
  // No seedSite — actor is unknown
  const result = await publishToStream(s, {
    type: 'pub.polis.follow.announced',
    actor: 'stranger.example',
    payload: { target_domain: 'bob.example' },
    signature: 'sig',
  });
  if (!('error' in result)) throw new Error('expected error');
  assertEquals(result.status, 403);
});

Deno.test('publishToStream - 403 when actor blocked by operator deny policy', async () => {
  const s = new MockStorage();
  s.seedSite('evil.example');
  // Block evil.example via operator deny
  await s.addOperatorPolicy('deny all from all at evil.example');
  // Invalidate policy cache so our seeded policy is seen
  invalidateDSPolicies();

  const result = await publishToStream(s, {
    type: 'pub.polis.follow.announced',
    actor: 'evil.example',
    payload: { target_domain: 'bob.example' },
    signature: 'sig',
  });
  if (!('error' in result)) throw new Error('expected error');
  assertEquals(result.status, 403);
});

// ============================================================================
// getStreamHealth — PASSTHROUGH
// ============================================================================

Deno.test('getStreamHealth - reports current cursor span and event count', async () => {
  const s = new MockStorage();
  s.health = { latest_cursor: '999', oldest_cursor: '1', event_count: 999 };

  const result = await getStreamHealth(s);
  assertEquals(result.status, 'ok');
  assertEquals(result.latest_cursor, '999');
  assertEquals(result.oldest_cursor, '1');
  assertEquals(result.event_count, 999);
});

Deno.test('getStreamHealth - reports zero state for empty stream', async () => {
  const s = new MockStorage();
  // default health = { latest: '0', oldest: '0', count: 0 }
  const result = await getStreamHealth(s);
  assertEquals(result.event_count, 0);
  assertEquals(result.latest_cursor, '0');
});

// ============================================================================
// queryStream — CURSOR BEHAVIOR AT BOUNDARIES
// (queryStream basic cases are covered in core_test.ts; these are extras.)
// ============================================================================

Deno.test('queryStream - empty result preserves since as cursor', async () => {
  const s = new MockStorage();
  // No seeded events
  const result = await queryStream(
    s,
    { since: '42', limit: 10 },
    { authenticated: false, domain: null },
  );
  assertEquals(result.events.length, 0);
  assertEquals(result.cursor, '42');
  assertEquals(result.has_more, false);
});

// ============================================================================
// validateRelationshipUpdatePayload — DIRECT
// ============================================================================

Deno.test('validateRelationshipUpdatePayload - rejects null', () => {
  const r = validateRelationshipUpdatePayload(null);
  assertEquals(r.valid, false);
});

Deno.test('validateRelationshipUpdatePayload - rejects unknown relationship type', () => {
  const r = validateRelationshipUpdatePayload({
    type: 'pub.polis.unknown.relation',
    source_url: 'https://a/x.md',
    target_url: 'https://b/y.md',
    action: 'grant',
    timestamp: freshTimestamp(),
    signature: 'sig',
  });
  assertEquals(r.valid, false);
  assertEquals(r.error?.includes('Unknown'), true);
});

// ============================================================================
// validateStreamPublishPayload — DIRECT
// ============================================================================

Deno.test('validateStreamPublishPayload - accepts client-allowed pub.polis type', () => {
  const r = validateStreamPublishPayload({
    type: 'pub.polis.follow.announced',
    actor: 'alice.example',
    payload: { target_domain: 'bob.example' },
    signature: 'sig',
  });
  assertEquals(r.valid, true);
});

Deno.test('validateStreamPublishPayload - rejects pub.polis type not on allow-list', () => {
  const r = validateStreamPublishPayload({
    type: 'pub.polis.comment.blessing.granted',
    actor: 'alice.example',
    payload: {},
    signature: 'sig',
  });
  assertEquals(r.valid, false);
  assertEquals(r.error?.includes('reserved'), true);
});

Deno.test('validateStreamPublishPayload - accepts non-polis namespaced events', () => {
  const r = validateStreamPublishPayload({
    type: 'pub.example.custom.event',
    actor: 'alice.example',
    payload: { foo: 'bar' },
    signature: 'sig',
  });
  assertEquals(r.valid, true);
});

// commentBeseechRequested gates whether registering a pub.polis.comment also
// requests a blessing. Defect 4: only an explicit signed metadata.beseech ===
// false declines (publish-only); absent/true keep the historical default so
// existing clients are unaffected. (Pure predicate — no network.)
Deno.test('commentBeseechRequested - absent/true beseeches, only literal false declines', () => {
  assertEquals(commentBeseechRequested(undefined), true);
  assertEquals(commentBeseechRequested({}), true);
  assertEquals(commentBeseechRequested({ beseech: true }), true);
  assertEquals(commentBeseechRequested({ beseech: false }), false);
  // Only the boolean false declines — a stray string/0 does not.
  assertEquals(commentBeseechRequested({ beseech: 'false' }), true);
  assertEquals(commentBeseechRequested({ beseech: 0 }), true);
});

// WS5 ⑤: the Deno CONSUMER asserts against the SAME shared golden fixture the Go
// PRODUCER does (polis's cli-go/pkg/comment TestBeseechFlagContract_SharedFixture), so the
// cross-language beseech-flag shape cannot drift. If you change the fixture, BOTH
// language tests must still pass.
// WS6 routing canary: a comment.unpublished event's actor is the COMMENT author,
// but the POST author (target_domain, derived from in_reply_to) must receive it so
// their blessed-comment cache evicts. The unified stream filter routes on
// target_domain, so this field is load-bearing — without it the withdrawn comment
// renders forever on the post author's site. This guards the routing fix.
Deno.test('commentUnpublishTargetDomain - routes to the post author from in_reply_to', () => {
  assertEquals(
    commentUnpublishTargetDomain({ in_reply_to: 'https://alice.polis.pub/posts/20260101/x.md' }),
    'alice.polis.pub',
  );
  // Canonical source-path form resolves to the same post author.
  assertEquals(
    commentUnpublishTargetDomain({ in_reply_to: 'https://alice.polis.pub/content/pub.polis.core/post/20260101/x.md' }),
    'alice.polis.pub',
  );
  assertEquals(commentUnpublishTargetDomain({}), '');
  assertEquals(commentUnpublishTargetDomain(undefined), '');
});

Deno.test('commentBeseechRequested - matches shared contract fixture', async () => {
  const url = new URL('./contract-fixtures/beseech-flag.json', import.meta.url);
  const fixture = JSON.parse(await Deno.readTextFile(url));
  for (const c of fixture.cases) {
    assertEquals(
      commentBeseechRequested(c.metadata),
      c.beseech_requested,
      `case ${c.name}: commentBeseechRequested(${JSON.stringify(c.metadata)})`,
    );
  }
});

// ============================================================================
// The content-register signature is NOT published
// ============================================================================
//
// The register canonical is {type, url, version, author, metadata}
// (buildContentCanonicalJSON) and every one of those fields rides in the same
// query response. Hand the signature over too and the reader holds a complete,
// replayable registration tuple — re-POST it and soft-deleted content returns.
// Register enforces no freshness on metadata.timestamp, so it never expires.
//
// These tests pin the ABSENCE of a field, which is the kind of property that
// regresses silently when a row mapper is refactored.

function seedContentRow(s: MockStorage, actor: string, url: string): void {
  s.content.push({
    id: s.content.length + 1,
    type: 'pub.polis.post',
    url,
    version: 'sha256:abc',
    actor,
    author: `https://${actor}/`,
    signature: 'SSHSIG-THE-REPLAYABLE-HALF-OF-THE-TUPLE',
    signature_verified: true,
    key_id: 1,
    metadata: { title: 'A post' },
    status: 'active',
    removed_at: null,
    created_at: '2026-09-20T00:00:00Z',
    updated_at: '2026-09-20T00:00:00Z',
  });
}

const postQuery = { type: 'pub.polis.post', limit: 50, offset: 0, metadataFilters: [] };

Deno.test('queryContent - an unauthenticated read never carries a signature', async () => {
  const storage = new MockStorage();
  seedContentRow(storage, 'alice.example', 'https://alice.example/posts/a.md');

  const result = await queryContent(storage, postQuery, { authenticated: false, domain: null });
  if ('error' in result) throw new Error(result.error);

  assertEquals(result.count, 1);
  assertEquals('signature' in result.records[0], false);
  // The rest of the record is untouched — this withholds one field, it does
  // not narrow the response.
  assertEquals(result.records[0].url, 'https://alice.example/posts/a.md');
  assertEquals(result.records[0].author, 'https://alice.example/');
  assertEquals(result.records[0].signature_verified, true);
});

Deno.test('queryContent - an authenticated read of SOMEONE ELSE carries no signature', async () => {
  const storage = new MockStorage();
  seedContentRow(storage, 'alice.example', 'https://alice.example/posts/a.md');

  // Authenticating as bob must not disclose alice's tuple. Being a registered
  // site is not a reason to be handed every other site's signatures.
  const result = await queryContent(storage, postQuery, {
    authenticated: true,
    domain: 'bob.example',
  });
  if ('error' in result) throw new Error(result.error);

  assertEquals('signature' in result.records[0], false);
});

Deno.test('queryContent - a site reading its OWN records still gets the signature', async () => {
  const storage = new MockStorage();
  seedContentRow(storage, 'alice.example', 'https://alice.example/posts/a.md');

  // Alice made these signatures with her own key; returning them to her
  // discloses nothing she cannot already produce. Keeps self-audit possible.
  const result = await queryContent(storage, postQuery, {
    authenticated: true,
    domain: 'alice.example',
  });
  if ('error' in result) throw new Error(result.error);

  assertEquals(result.records[0].signature, 'SSHSIG-THE-REPLAYABLE-HALF-OF-THE-TUPLE');
});

Deno.test('queryContent - a mixed page withholds only the foreign signatures', async () => {
  const storage = new MockStorage();
  seedContentRow(storage, 'alice.example', 'https://alice.example/posts/a.md');
  seedContentRow(storage, 'bob.example', 'https://bob.example/posts/b.md');

  const result = await queryContent(storage, postQuery, {
    authenticated: true,
    domain: 'alice.example',
  });
  if ('error' in result) throw new Error(result.error);

  assertEquals(result.count, 2);
  const byActor = Object.fromEntries(result.records.map((r) => [r.actor, r]));
  assertEquals(
    byActor['alice.example'].signature,
    'SSHSIG-THE-REPLAYABLE-HALF-OF-THE-TUPLE',
  );
  assertEquals('signature' in byActor['bob.example'], false);
});

Deno.test('queryContent - withholding does not mutate the stored row', async () => {
  const storage = new MockStorage();
  seedContentRow(storage, 'alice.example', 'https://alice.example/posts/a.md');

  await queryContent(storage, postQuery, { authenticated: false, domain: null });

  // The DS verifies signatures on the WRITE path from the request body, but a
  // storage layer that had its row emptied by a read would be a far worse bug
  // than the one being fixed.
  assertEquals(
    storage.content[0].signature,
    'SSHSIG-THE-REPLAYABLE-HALF-OF-THE-TUPLE',
  );
});

// ============================================================================
// Stream-publish replay protection
// ============================================================================
//
// buildStreamCanonicalJSON has no freshness field and publishToStream never
// checked one, so a captured POST /v1/stream signature could be re-POSTed for
// ever to re-inject events.
//
// ⭐ The timestamp lives INSIDE `payload`, not beside it. A sibling field would
// be verified once here and then discarded — a stored event carries this
// service's `created_at`, not the string the client signed — so
// VerifyAuthorSignature could never rebuild the canonical, and every new-form
// event would be dropped silently by every consumer on every sync cycle. The
// payload is stored and returned verbatim, so a timestamp in it survives.

const streamEvent = (payload: Record<string, unknown>) => ({
  type: 'pub.polis.follow.announced',
  actor: 'alice.example',
  payload,
  signature: 'sig',
});

Deno.test('publishToStream - a replayed event is refused once its timestamp is stale', async () => {
  const s = new MockStorage();
  s.seedSite('alice.example');
  const tenMinutesAgo = new Date(Date.now() - 10 * 60 * 1000).toISOString();

  const result = await publishToStream(s, streamEvent({
    timestamp: tenMinutesAgo,
    url: 'https://alice.example/posts/a.md',
  }));

  if (!('error' in result)) {
    throw new Error('a stale event was accepted — a captured POST replays for ever');
  }
  assertEquals(result.status, 400);
});

Deno.test('publishToStream - freshness is checked BEFORE the signature', async () => {
  // The site is deliberately NOT seeded. A stale event must be refused on its
  // timestamp alone — reaching the actor lookup or the outbound key fetch would
  // mean a replay costs the service network work it need not spend.
  const s = new MockStorage();
  const result = await publishToStream(s, streamEvent({
    timestamp: new Date(Date.now() - 60 * 60 * 1000).toISOString(),
  }));

  if (!('error' in result)) throw new Error('expected a refusal');
  assertEquals(result.status, 400);
  if (result.error.includes('not registered')) {
    throw new Error('reached the actor lookup before checking freshness');
  }
});

Deno.test('publishToStream - a malformed timestamp is refused, never ignored', async () => {
  const s = new MockStorage();
  s.seedSite('alice.example');
  // ⚠️ Falling back to "no timestamp" on a bad value would let anyone downgrade
  // a new-form publisher by corrupting the field.
  const result = await publishToStream(s, streamEvent({ timestamp: 'yesterday' }));
  if (!('error' in result)) throw new Error('a malformed timestamp was ignored');
  assertEquals(result.status, 400);
});

Deno.test('publishToStream - an event with NO timestamp still publishes during the window', async () => {
  // ⛔ This is the fleet-compatibility half, and it is why replay protection is
  // not live yet: an un-upgraded CLI omits the field and must keep working. The
  // protection begins when STREAM_TIMESTAMP_REQUIRED flips.
  const s = new MockStorage();
  s.seedSite('alice.example');

  const result = await publishToStream(s, streamEvent({
    url: 'https://alice.example/posts/a.md',
  }));

  // It gets past freshness — it fails later, at the key fetch, which this test
  // has no network for. What it must NOT do is fail ON the timestamp.
  if ('error' in result && result.error.includes('timestamp')) {
    throw new Error(`an old-form event was refused on its timestamp: ${result.error}`);
  }
});

Deno.test('publishToStream - a fresh timestamp passes the freshness gate', async () => {
  const s = new MockStorage();
  s.seedSite('alice.example');
  const result = await publishToStream(s, streamEvent({
    timestamp: new Date().toISOString(),
    url: 'https://alice.example/posts/a.md',
  }));
  if ('error' in result && result.error.includes('timestamp')) {
    throw new Error(`a fresh event was refused on its timestamp: ${result.error}`);
  }
});

Deno.test('buildStreamCanonicalJSON - the canonical is UNCHANGED by replay protection', () => {
  // ⛔ This is the property the whole design rests on. If the canonical ever
  // gains a sibling field, every consumer's VerifyAuthorSignature starts
  // rebuilding the wrong bytes and drops every event, silently.
  assertEquals(
    buildStreamCanonicalJSON('pub.polis.follow.announced', { timestamp: 'T', url: 'U' }),
    '{"type":"pub.polis.follow.announced","payload":{"timestamp":"T","url":"U"}}',
  );
});

// ============================================================================
// Site handlers — a body with no usable domain is the caller's error (400),
// never a 500. The body is cast to its input type unvalidated, so each handler
// must check the field before using it.
// ============================================================================

for (const [name, body] of [
  ['an empty body', {}],
  ['a non-string domain', { domain: 42 }],
  ['a blank domain', { domain: '  ' }],
] as const) {
  Deno.test(`registerSite - 400 for ${name}`, async () => {
    const r = await registerSite(new MockStorage(), body as unknown as Parameters<typeof registerSite>[1], 'k', 'https://ds.example');
    if (!('error' in r)) throw new Error('expected error result');
    assertEquals(r.status, 400);
  });
  Deno.test(`unregisterSite - 400 for ${name}`, async () => {
    const r = await unregisterSite(new MockStorage(), body as unknown as Parameters<typeof unregisterSite>[1]);
    if (!('error' in r)) throw new Error('expected error result');
    assertEquals(r.status, 400);
  });
  Deno.test(`rotateKey - 400 for ${name}`, async () => {
    const r = await rotateKey(new MockStorage(), body as unknown as Parameters<typeof rotateKey>[1]);
    if (!('error' in r)) throw new Error('expected error result');
    assertEquals(r.status, 400);
  });
}

// A title search is for posts only: their registration carries a title.
Deno.test('queryContent - search is refused for a type without titles', async () => {
  const storage = new MockStorage();
  const result = await queryContent(
    storage,
    { type: 'pub.polis.comment', limit: 10, offset: 0, metadataFilters: [], search: 'hello' },
    { authenticated: false, domain: null },
  );
  assertEquals('error' in result && result.status, 400);
  const ok = await queryContent(
    storage,
    { type: 'pub.polis.post', limit: 10, offset: 0, metadataFilters: [], search: '  hello  ' },
    { authenticated: false, domain: null },
  );
  assertEquals('error' in ok, false);
});

// ============================================================================
// listSites — the directory shows only the sites the operator lists
// ============================================================================

Deno.test('listSites - by default only the listed sites; listing=all every site; a bad value 400s; unreadable rules list nothing', async () => {
  const storage = new MockStorage();
  let seen: SiteListFilters | null = null;
  storage.listSites = async (f: SiteListFilters) => { seen = f; return { rows: [], next_cursor: null }; };
  const policy = (id: number, p: string): OperatorPolicy =>
    ({ id, active: true, policy: p, reason: null, created_at: '', updated_at: '' }) as OperatorPolicy;
  storage.operatorPolicies = [
    policy(1, 'allow pub.polis.site from all'),
    policy(2, 'allow pub.polis.listing from all at real.polis.pub'),
  ];
  invalidateDSPolicies();
  try {
    await listSites(storage, {});
    assertEquals(seen!.listing, { only: ['real.polis.pub'] });

    await listSites(storage, { listing: 'all' });
    assertEquals(seen!.listing, undefined);

    const bad = await listSites(storage, { listing: 'everything' });
    assertEquals('error' in bad && bad.status, 400);

    invalidateDSPolicies();
    storage.getOperatorPolicies = () => { throw new Error('DB down'); };
    await listSites(storage, {});
    assertEquals(seen!.listing, { only: [] });
  } finally {
    invalidateDSPolicies();
  }
});

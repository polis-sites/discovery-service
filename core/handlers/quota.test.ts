/**
 * The per-domain content quota.
 *
 *   deno test --no-lock --allow-read core/handlers/quota.test.ts
 *
 * The quota bounds how many NEW content rows one domain may create per rolling
 * window. Over quota is a REFUSAL (429, a reason, a retry-after), never a silent
 * drop, and it is visible to the operator. Storage is faked down to the methods
 * registerContent touches; the actor's .well-known/polis is a stubbed fetch.
 */

import { setOutboundStub } from '../outbound.ts';
import { assert, assertEquals, assertStringIncludes } from 'https://deno.land/std@0.224.0/assert/mod.ts';
import { ed25519 } from 'https://esm.sh/@noble/curves@1.4.0/ed25519';

import { registerContent } from './content.ts';
import { buildConfig, DEFAULT_CONFIG, validateConfig } from '../config.ts';
import type { StorageAdapter, NewContentInput } from '../storage.ts';
import type { ContentRegisterPayload, RateLimitResult } from '../types.ts';
import { clearWellKnownCache, createServiceAttestation, setLogCallback } from '../validation.ts';

function generateKey() {
  const priv = ed25519.utils.randomPrivateKey();
  const pub = ed25519.getPublicKey(priv);
  return {
    privateKeyBase64: btoa(String.fromCharCode(...priv)),
    sshPublicKey: `ssh-ed25519 ${btoa(String.fromCharCode(
      0, 0, 0, 11, ...new TextEncoder().encode('ssh-ed25519'),
      0, 0, 0, 32, ...pub,
    ))}`,
  };
}

function fakeStorage(over: Partial<StorageAdapter>): StorageAdapter {
  return new Proxy({} as StorageAdapter, {
    get(_t, prop: string) {
      if (prop in over) return (over as Record<string, unknown>)[prop];
      return () => {
        throw new Error(`storage.${prop} called but not stubbed`);
      };
    },
  });
}

async function withWellKnown(publicKey: string, fn: () => Promise<void>) {
  clearWellKnownCache();
  setOutboundStub(() =>
    Promise.resolve(new Response(JSON.stringify({ public_key: publicKey }), { status: 200 }))
  );
  try {
    await fn();
  } finally {
    setOutboundStub(null);
    clearWellKnownCache();
  }
}

const POST_URL = 'https://alice.polis.pub/content/pub.polis.core/post/20260915/hello.md';

async function signedPost(privateKeyBase64: string): Promise<ContentRegisterPayload> {
  const payload = {
    type: 'pub.polis.post',
    url: POST_URL,
    version: `sha256:${'a'.repeat(64)}`,
    author: 'alice.polis.pub',
    metadata: { title: 'Hello', published_at: '2026-09-15T12:00:00Z', last_updated_at: new Date().toISOString() },
  };
  const canonical = JSON.stringify({
    type: payload.type, url: payload.url, version: payload.version,
    author: payload.author, metadata: payload.metadata,
  });
  return { ...payload, signature: await createServiceAttestation(canonical, privateKeyBase64) } as ContentRegisterPayload;
}

interface Calls {
  quota: Array<[string, number, number]>;
  upserts: NewContentInput[];
  events: number;
}

function quotaStorage(
  publicKey: string,
  calls: Calls,
  opts: { existing?: boolean; quota?: RateLimitResult },
): StorageAdapter {
  return fakeStorage({
    checkRateLimit: () => Promise.resolve({ allowed: true, current_count: 1, limit: 50 }),
    checkContentQuota: (actor: string, limit: number, windowDays: number) => {
      calls.quota.push([actor, limit, windowDays]);
      return Promise.resolve(opts.quota ?? { allowed: true, current_count: 0, limit });
    },
    getSiteByDomain: () => Promise.resolve({ domain: 'alice.polis.pub' }),
    getCurrentKey: () => Promise.resolve({ id: 7, domain: 'alice.polis.pub', public_key: publicKey }),
    getContentByTypeAndUrl: () => Promise.resolve(opts.existing ? { url: POST_URL } : null),
    getContentRegistrationState: () => Promise.resolve(null),
    listRegistrationSignatures: () => Promise.resolve([]),
    upsertContent: (c: NewContentInput) => {
      calls.upserts.push(c);
      return Promise.resolve({});
    },
    getOperatorPolicies: () => Promise.resolve([]),
    insertEvent: () => {
      calls.events++;
      return Promise.resolve(null);
    },
  } as unknown as Partial<StorageAdapter>);
}

const noCalls = (): Calls => ({ quota: [], upserts: [], events: 0 });

// ============================================================================
// REFUSAL
// ============================================================================

Deno.test('registerContent - over quota REFUSES with 429, a reason and a retry-after, and stores nothing', async () => {
  const site = generateKey();
  const calls = noCalls();
  const logged: Array<{ source: string; action: string; params: Record<string, unknown>; status: string }> = [];
  setLogCallback((source, action, params, status) => logged.push({ source, action, params, status }));
  try {
    await withWellKnown(site.sshPublicKey, async () => {
      const result = await registerContent(
        quotaStorage(site.sshPublicKey, calls, {
          quota: { allowed: false, current_count: 2000, limit: 2000, retry_after_seconds: 3600 },
        }),
        await signedPost(site.privateKeyBase64),
      );
      assert('error' in result, 'over quota must be an error, not a success');
      assertEquals(result.status, 429);
      assertEquals(result.code, 'QUOTA_EXCEEDED');
      assertEquals(result.retry_after_seconds, 3600);
      assertStringIncludes(result.error, 'quota');
      assertStringIncludes(result.error, '3600 seconds');
    });
  } finally {
    setLogCallback(() => {});
  }
  // ⛔ Refused, never accepted-and-dropped: no row, no stream event.
  assertEquals(calls.upserts.length, 0);
  assertEquals(calls.events, 0);
  // The OPERATOR sees it, not only the writer.
  const refusal = logged.find((l) => l.action === 'content_quota_exceeded');
  assert(refusal, 'a quota refusal must emit an operator-visible log event');
  assertEquals(refusal.source, 'rate_limit');
  assertEquals(refusal.status, 'error');
  assertEquals(refusal.params.actor, 'alice.polis.pub');
  assertEquals(refusal.params.limit, 2000);
  assertEquals(refusal.params.retry_after_seconds, 3600);
});

Deno.test('registerContent - the rate-limit refusal carries the same code and retry-after shape', async () => {
  const site = generateKey();
  const storage = fakeStorage({
    checkRateLimit: () => Promise.resolve({ allowed: false, current_count: 51, limit: 50, retry_after_seconds: 900 }),
    getSiteByDomain: () => Promise.resolve({ domain: 'alice.polis.pub' }),
    getContentRegistrationState: () => Promise.resolve(null),
    listRegistrationSignatures: () => Promise.resolve([]),
  } as unknown as Partial<StorageAdapter>);
  await withWellKnown(site.sshPublicKey, async () => {
    const result = await registerContent(storage, await signedPost(site.privateKeyBase64));
    assert('error' in result);
    assertEquals(result.status, 429);
    assertEquals(result.code, 'RATE_LIMIT_EXCEEDED');
    assertEquals(result.retry_after_seconds, 900);
  });
});

// ============================================================================
// WHAT THE QUOTA DOES NOT TOUCH
// ============================================================================

Deno.test('registerContent - re-registering content the DS already holds never consults the quota', async () => {
  const site = generateKey();
  const calls = noCalls();
  await withWellKnown(site.sshPublicKey, async () => {
    const result = await registerContent(
      // A quota that would refuse, if it were asked.
      quotaStorage(site.sshPublicKey, calls, {
        existing: true,
        quota: { allowed: false, current_count: 9999, limit: 2000, retry_after_seconds: 60 },
      }),
      await signedPost(site.privateKeyBase64),
    );
    assert(!('error' in result), `an update must not be refused: ${JSON.stringify(result)}`);
    assertEquals(result.status, 'updated');
  });
  assertEquals(calls.quota.length, 0);
  assertEquals(calls.upserts.length, 1);
});

Deno.test('registerContent - under quota registers, asking with the configured limit and window', async () => {
  const site = generateKey();
  const calls = noCalls();
  await withWellKnown(site.sshPublicKey, async () => {
    const result = await registerContent(
      quotaStorage(site.sshPublicKey, calls, {}),
      await signedPost(site.privateKeyBase64),
      undefined, undefined, undefined, undefined,
      { contentRows: 3, contentWindowDays: 7 },
    );
    assert(!('error' in result));
    assertEquals(result.status, 'created');
  });
  assertEquals(calls.quota, [['alice.polis.pub', 3, 7]]);
  assertEquals(calls.upserts.length, 1);
});

// ============================================================================
// THE HONEST FLEET
// ============================================================================

// Measured in September 2026 on the service this code runs as: the most new
// ACTIVE content rows a site created in any 30-day window (by created_at). The
// busiest is an automated feed; nearly every other site peaked at 3 or fewer.
// ⚠️ Unpublished rows, which the quota also counts, were not in the measurement.
const MEASURED_PEAK_30D: Record<string, number> = {
  'an automated feed': 671,
  'the busiest person': 20,
  'the next': 17,
};

Deno.test('default quota - every measured honest site fits with at least 2x headroom', () => {
  const { contentRows, contentWindowDays } = DEFAULT_CONFIG.domainQuotas;
  assertEquals(contentWindowDays, 30, 'the fleet was measured over 30-day windows; re-measure if the window changes');
  for (const [site, peak] of Object.entries(MEASURED_PEAK_30D)) {
    assert(peak * 2 <= contentRows, `${site} peaked at ${peak}/30d; quota ${contentRows} leaves under 2x headroom`);
  }
});

Deno.test('config - quotas override and validate like every other limit', () => {
  const config = buildConfig({ domainQuotas: { contentRows: 500 } });
  assertEquals(config.domainQuotas.contentRows, 500);
  assertEquals(config.domainQuotas.contentWindowDays, 30);
  let threw = false;
  try {
    validateConfig(buildConfig({ domainQuotas: { contentWindowDays: 0 } }));
  } catch {
    threw = true;
  }
  assert(threw, 'a zero-day window must be rejected');
});

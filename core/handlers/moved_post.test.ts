/**
 * A post its author moved to a new address registers as that post moved:
 * a republish naming the old address, never a new post, and only when the
 * same actor holds a post at the old address on the same site.
 *
 *   deno test --no-lock --allow-read core/handlers/moved_post.test.ts
 */

import { setOutboundStub } from '../outbound.ts';
import { assert, assertEquals } from 'https://deno.land/std@0.224.0/assert/mod.ts';
import { ed25519 } from 'https://esm.sh/@noble/curves@1.4.0/ed25519';

import { registerContent } from './content.ts';
import type { StorageAdapter } from '../storage.ts';
import type { ContentRegisterPayload } from '../types.ts';
import { clearWellKnownCache, createServiceAttestation } from '../validation.ts';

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

const OLD = 'https://alice.polis.pub/content/pub.polis.core/post/writing/boogie-woogier.md';
const NEW = 'https://alice.polis.pub/content/pub.polis.core/post/music/boogie.md';

async function signedMove(privateKeyBase64: string, previous: string): Promise<ContentRegisterPayload> {
  const payload = {
    type: 'pub.polis.post',
    url: NEW,
    version: `sha256:${'b'.repeat(64)}`,
    author: 'alice.polis.pub',
    metadata: { title: 'Boogie', published_at: '2026-11-30T12:00:00Z', last_updated_at: new Date().toISOString(), previous_url: previous },
  };
  const canonical = JSON.stringify({
    type: payload.type, url: payload.url, version: payload.version,
    author: payload.author, metadata: payload.metadata,
  });
  return { ...payload, signature: await createServiceAttestation(canonical, privateKeyBase64) } as ContentRegisterPayload;
}

function storageWith(publicKey: string, held: Record<string, string>, events: Array<{ type: string; payload: Record<string, unknown> }>): StorageAdapter {
  const over: Record<string, unknown> = {
    checkRateLimit: () => Promise.resolve({ allowed: true, current_count: 1, limit: 50 }),
    checkContentQuota: (_a: string, limit: number) => Promise.resolve({ allowed: true, current_count: 0, limit }),
    getSiteByDomain: () => Promise.resolve({ domain: 'alice.polis.pub' }),
    getCurrentKey: () => Promise.resolve({ id: 7, domain: 'alice.polis.pub', public_key: publicKey }),
    getContentByTypeAndUrl: (_t: string, u: string) => Promise.resolve(held[u] ? { url: u, actor: held[u] } : null),
    getContentRegistrationState: () => Promise.resolve(null),
    listRegistrationSignatures: () => Promise.resolve([]),
    upsertContent: () => Promise.resolve({}),
    getOperatorPolicies: () => Promise.resolve([]),
    insertEvent: (e: { type: string; payload: Record<string, unknown> }) => {
      events.push(e);
      return Promise.resolve(null);
    },
  };
  return new Proxy({} as StorageAdapter, {
    get(_t, prop: string) {
      if (prop in over) return over[prop];
      return () => { throw new Error(`storage.${prop} called but not stubbed`); };
    },
  });
}

async function register(held: Record<string, string>, previous: string) {
  const site = generateKey();
  const events: Array<{ type: string; payload: Record<string, unknown> }> = [];
  clearWellKnownCache();
  setOutboundStub(() => Promise.resolve(new Response(JSON.stringify({ public_key: site.sshPublicKey }), { status: 200 })));
  try {
    const result = await registerContent(storageWith(site.sshPublicKey, held, events), await signedMove(site.privateKeyBase64, previous));
    return { result, events };
  } finally {
    setOutboundStub(null);
    clearWellKnownCache();
  }
}

Deno.test('registerContent - a moved post is a republish naming its old address', async () => {
  const { result, events } = await register({ [OLD]: 'alice.polis.pub' }, OLD);
  assert(!('error' in result), JSON.stringify(result));
  assertEquals(result.status, 'updated');
  assertEquals(events.length, 1);
  assertEquals(events[0].type, 'pub.polis.post.republished');
  assertEquals(events[0].payload.previous_url, OLD);
  assertEquals(events[0].payload.url, NEW);
});

Deno.test('registerContent - a claimed move is ignored unless the same actor holds the old post on the same site', async () => {
  for (const [held, previous] of [
    [{}, OLD], // nothing there
    [{ [OLD]: 'mallory.polis.pub' }, OLD], // someone else's
    [{ ['https://bob.polis.pub/content/pub.polis.core/post/x/y.md']: 'alice.polis.pub' }, 'https://bob.polis.pub/content/pub.polis.core/post/x/y.md'], // another site
  ] as Array<[Record<string, string>, string]>) {
    const { result, events } = await register(held, previous);
    assert(!('error' in result), JSON.stringify(result));
    assertEquals(result.status, 'created');
    assertEquals(events[0].type, 'pub.polis.post.published');
    assertEquals(events[0].payload.previous_url, undefined);
  }
});

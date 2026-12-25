/**
 * The DS countersigns content registrations and key rotations.
 *
 *   deno test --no-lock --allow-read core/handlers/witness.test.ts
 *
 * Handler tests: storage is faked down to the methods the handlers touch, and
 * the one network call (the actor's .well-known/polis) is served from a stubbed
 * fetch. The witness signature is checked with the same verifier the DS uses
 * for everything else.
 */

import { setOutboundStub } from '../outbound.ts';
import { assertEquals } from 'https://deno.land/std@0.224.0/assert/mod.ts';
import { ed25519 } from 'https://esm.sh/@noble/curves@1.4.0/ed25519';

import { registerContent } from './content.ts';
import { buildKeyRotationCanonicalJSON, rotateKey } from './keys.ts';
import type { StorageAdapter, NewContentInput } from '../storage.ts';
import type { ContentRegisterPayload, KeyHistoryRecord } from '../types.ts';
import {
  clearWellKnownCache,
  createServiceAttestation,
  verifyEd25519Signature,
} from '../validation.ts';
import {
  buildWitnessCanonicalJSON,
  WITNESS_ACTION_CONTENT,
  WITNESS_ACTION_KEY_ROTATION,
  witnessSigner,
} from '../witness.ts';

interface TestKey {
  privateKeyBase64: string;
  sshPublicKey: string;
}

function generateKey(): TestKey {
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

function keyRecord(publicKey: string): KeyHistoryRecord {
  return {
    id: 7,
    domain: 'alice.polis.pub',
    public_key: publicKey,
    valid_from: '2026-03-03T05:35:09.000Z',
    valid_until: null,
    transition_sig: null,
    created_at: '2026-03-03T05:35:09.000Z',
    updated_at: '2026-03-03T05:35:09.000Z',
  };
}

/** Serve `publicKey` as every site's .well-known/polis for the duration of fn. */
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

const HEX_A = 'a'.repeat(64);
const HEX_B = 'b'.repeat(64);
const POST_URL = 'https://alice.polis.pub/content/pub.polis.core/post/20260913/hello.md';

async function signedPost(site: TestKey, metadata: Record<string, unknown>): Promise<ContentRegisterPayload> {
  const payload = {
    type: 'pub.polis.post',
    url: POST_URL,
    version: `sha256:${HEX_A}`,
    author: 'alice.polis.pub',
    metadata,
  };
  const canonical = JSON.stringify({
    type: payload.type, url: payload.url, version: payload.version,
    author: payload.author, metadata: payload.metadata,
  });
  return { ...payload, signature: await createServiceAttestation(canonical, site.privateKeyBase64) } as ContentRegisterPayload;
}

const postMetadata = (extra: Record<string, unknown> = {}) => ({
  title: 'Hello',
  published_at: '2026-09-13T12:00:00Z',
  last_updated_at: new Date().toISOString(),
  ...extra,
});

function contentStorage(site: TestKey, captured: NewContentInput[]) {
  return fakeStorage({
    checkRateLimit: () => Promise.resolve({ allowed: true }),
    checkContentQuota: () => Promise.resolve({ allowed: true }),
    getSiteByDomain: () => Promise.resolve({ domain: 'alice.polis.pub' }),
    getCurrentKey: () => Promise.resolve(keyRecord(site.sshPublicKey)),
    getContentByTypeAndUrl: () => Promise.resolve(null),
    getContentRegistrationState: () => Promise.resolve(null),
    listRegistrationSignatures: () => Promise.resolve([]),
    upsertContent: (c: NewContentInput) => {
      captured.push(c);
      return Promise.resolve({});
    },
    getOperatorPolicies: () => Promise.resolve([]),
    insertEvent: () => Promise.resolve(null),
  } as unknown as Partial<StorageAdapter>);
}

// ============================================================================
// CONTENT
// ============================================================================

Deno.test('registerContent - countersigns the registration, and the witness verifies against the DS key', async () => {
  const site = generateKey();
  const ds = generateKey();
  const captured: NewContentInput[] = [];
  await withWellKnown(site.sshPublicKey, async () => {
    const payload = await signedPost(site, postMetadata({ artifact_hash: `sha256:${HEX_B}` }));
    const result = await registerContent(
      contentStorage(site, captured), payload, undefined,
      ds.privateKeyBase64, 'ds-test', 'https://ds.example',
    );
    if ('error' in result) throw new Error(result.error);
    const w = result.witness!;
    assertEquals(w.action, WITNESS_ACTION_CONTENT);
    assertEquals(w.version, `sha256:${HEX_A}`);
    assertEquals(w.artifact_hash, `sha256:${HEX_B}`);
    assertEquals(w.public_key, site.sshPublicKey);
    assertEquals(w.actor, 'alice.polis.pub');
    assertEquals(w.ds, 'https://ds.example');
    assertEquals(w.ds_key_id, 'ds-test');
    assertEquals(await verifyEd25519Signature(buildWitnessCanonicalJSON(w), w.signature, ds.sshPublicKey), true);

    // Persisted, so the DS can re-issue the current version's witness.
    assertEquals(captured[0].service_attestation, w.signature);
    assertEquals(captured[0].attestation_key_id, 'ds-test');
    assertEquals(captured[0].attested_at, w.witnessed_at);
  });
});

Deno.test('registerContent - a DS that cannot witness still registers (absence is never a failure)', async () => {
  const site = generateKey();
  const captured: NewContentInput[] = [];
  await withWellKnown(site.sshPublicKey, async () => {
    const payload = await signedPost(site, postMetadata());
    const result = await registerContent(contentStorage(site, captured), payload);
    if ('error' in result) throw new Error(result.error);
    assertEquals(result.success, true);
    assertEquals('witness' in result, false);
    assertEquals(captured[0].service_attestation, null);
  });
});

Deno.test('registerContent - without artifact_hash the witness binds version only, and says so by omitting the field', async () => {
  const site = generateKey();
  const ds = generateKey();
  await withWellKnown(site.sshPublicKey, async () => {
    const payload = await signedPost(site, postMetadata());
    const result = await registerContent(
      contentStorage(site, []), payload, undefined, ds.privateKeyBase64, 'ds-test', 'https://ds.example',
    );
    if ('error' in result) throw new Error(result.error);
    assertEquals('artifact_hash' in result.witness!, false);
    assertEquals(await verifyEd25519Signature(buildWitnessCanonicalJSON(result.witness!), result.witness!.signature, ds.sshPublicKey), true);
  });
});

Deno.test('registerContent - a witness moved onto other bytes does not verify', async () => {
  const site = generateKey();
  const ds = generateKey();
  await withWellKnown(site.sshPublicKey, async () => {
    const payload = await signedPost(site, postMetadata({ artifact_hash: `sha256:${HEX_B}` }));
    const result = await registerContent(
      contentStorage(site, []), payload, undefined, ds.privateKeyBase64, 'ds-test', 'https://ds.example',
    );
    if ('error' in result) throw new Error(result.error);
    for (const [field, value] of [
      ['version', `sha256:${'c'.repeat(64)}`],
      ['artifact_hash', `sha256:${'c'.repeat(64)}`],
      ['witnessed_at', '2020-01-01T00:00:00.000Z'],
      ['url', 'https://mallory.example/x.md'],
    ]) {
      const moved = { ...result.witness!, [field]: value };
      assertEquals(
        await verifyEd25519Signature(buildWitnessCanonicalJSON(moved), moved.signature, ds.sshPublicKey),
        false,
        `changing ${field} must break the witness`,
      );
    }
  });
});

Deno.test('registerContent - a malformed artifact_hash is rejected rather than witnessed', async () => {
  const site = generateKey();
  await withWellKnown(site.sshPublicKey, async () => {
    const payload = await signedPost(site, postMetadata({ artifact_hash: 'sha256:nope' }));
    const result = await registerContent(contentStorage(site, []), payload);
    assertEquals('error' in result && result.status, 400);
  });
});

// ============================================================================
// KEY ROTATION
// ============================================================================

Deno.test('rotateKey - countersigns the rotation, carrying the DS clock the row was stamped with', async () => {
  const oldKey = generateKey();
  const newKey = generateKey();
  const ds = generateKey();
  const timestamp = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
  const canonical = buildKeyRotationCanonicalJSON('alice.polis.pub', oldKey.sshPublicKey, newKey.sshPublicKey, timestamp);
  const transitionSig = await createServiceAttestation(canonical, oldKey.privateKeyBase64);

  let stampedNow: Date | undefined;
  const storage = fakeStorage({
    checkRateLimit: () => Promise.resolve({ allowed: true }),
    getSiteByDomain: () => Promise.resolve({ domain: 'alice.polis.pub' }),
    getCurrentKey: () => Promise.resolve(keyRecord(oldKey.sshPublicKey)),
    keyKnownElsewhere: () => Promise.resolve(false),
    rotateKey: (_id: number, _d: string, _k: string, now: Date) => {
      stampedNow = now;
      return Promise.resolve(8);
    },
    getOperatorPolicies: () => Promise.resolve([]),
    insertEvent: () => Promise.resolve(null),
  } as unknown as Partial<StorageAdapter>);

  const result = await rotateKey(storage, {
    domain: 'alice.polis.pub',
    old_key: oldKey.sshPublicKey,
    new_key: newKey.sshPublicKey,
    transition_sig: transitionSig,
    timestamp,
  }, undefined, undefined, witnessSigner(ds.privateKeyBase64, 'ds-test', 'https://ds.example'));
  if ('error' in result) throw new Error(result.error);

  const w = result.witness!;
  assertEquals(w.action, WITNESS_ACTION_KEY_ROTATION);
  assertEquals(w.timestamp, timestamp);
  assertEquals(w.transition_sig, transitionSig);
  assertEquals(w.new_key, newKey.sshPublicKey);
  assertEquals(w.witnessed_at, stampedNow!.toISOString());
  assertEquals(await verifyEd25519Signature(buildWitnessCanonicalJSON(w), w.signature, ds.sshPublicKey), true);
});

Deno.test('rotateKey - no signer, no witness, rotation still succeeds', async () => {
  const oldKey = generateKey();
  const newKey = generateKey();
  const timestamp = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
  const transitionSig = await createServiceAttestation(
    buildKeyRotationCanonicalJSON('alice.polis.pub', oldKey.sshPublicKey, newKey.sshPublicKey, timestamp),
    oldKey.privateKeyBase64,
  );
  const storage = fakeStorage({
    checkRateLimit: () => Promise.resolve({ allowed: true }),
    getSiteByDomain: () => Promise.resolve({ domain: 'alice.polis.pub' }),
    getCurrentKey: () => Promise.resolve(keyRecord(oldKey.sshPublicKey)),
    keyKnownElsewhere: () => Promise.resolve(false),
    rotateKey: () => Promise.resolve(8),
    getOperatorPolicies: () => Promise.resolve([]),
    insertEvent: () => Promise.resolve(null),
  } as unknown as Partial<StorageAdapter>);
  const result = await rotateKey(storage, {
    domain: 'alice.polis.pub', old_key: oldKey.sshPublicKey, new_key: newKey.sshPublicKey,
    transition_sig: transitionSig, timestamp,
  });
  if ('error' in result) throw new Error(result.error);
  assertEquals('witness' in result, false);
});

// ============================================================================
// GOLDEN BYTES — the shared contract fixture, read by this test AND by
// polis's cli-go/pkg/discovery/witness_test.go, quoted verbatim in
// https://github.com/polis-sites/polis/blob/main/docs/signet/spec/witness.md. The constants below are the same strings, kept
// so a failure here names the case without opening the fixture.
// ============================================================================

Deno.test('witness canonical - matches the shared cross-language contract fixture', async () => {
  const url = new URL('../contract-fixtures/witness-canonical.json', import.meta.url);
  const fixture = JSON.parse(await Deno.readTextFile(url));
  assertEquals(fixture.cases.length >= 2, true);
  for (const c of fixture.cases) {
    assertEquals(buildWitnessCanonicalJSON(c.record), c.canonical, c.name);
  }
  assertEquals(fixture.cases[0].canonical, GOLDEN_CONTENT_WITNESS_CANONICAL);
  assertEquals(fixture.cases[1].canonical, GOLDEN_ROTATION_WITNESS_CANONICAL);
});

export const GOLDEN_CONTENT_WITNESS_CANONICAL =
  '{"action":"content-registration","actor":"alice.polis.pub","artifact_hash":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","author":"alice.polis.pub","ds":"https://ds.example","ds_key_id":"ds-2026-02","public_key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample","type":"pub.polis.post","url":"https://alice.polis.pub/content/pub.polis.core/post/20260913/hello.md","version":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","witnessed_at":"2026-09-13T12:00:00.123Z"}';

export const GOLDEN_ROTATION_WITNESS_CANONICAL =
  '{"action":"key-rotation","domain":"alice.polis.pub","ds":"https://ds.example","ds_key_id":"ds-2026-02","new_key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINew","old_key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOld","timestamp":"2026-09-13T12:00:00Z","transition_sig":"-----BEGIN SSH SIGNATURE-----\\nU1NIU0lH\\n-----END SSH SIGNATURE-----","witnessed_at":"2026-09-13T12:00:00.456Z"}';

Deno.test('witness canonical - content golden bytes', () => {
  assertEquals(buildWitnessCanonicalJSON({
    signature: 'not signed',
    witnessed_at: '2026-09-13T12:00:00.123Z',
    ds_key_id: 'ds-2026-02',
    ds: 'https://ds.example',
    artifact_hash: `sha256:${HEX_B}`,
    public_key: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample',
    actor: 'alice.polis.pub',
    author: 'alice.polis.pub',
    version: `sha256:${HEX_A}`,
    url: POST_URL,
    type: 'pub.polis.post',
    action: 'content-registration',
    unknown_extra: 'ignored — not in the field list',
  }), GOLDEN_CONTENT_WITNESS_CANONICAL);
});

Deno.test('witness canonical - rotation golden bytes', () => {
  assertEquals(buildWitnessCanonicalJSON({
    action: 'key-rotation',
    domain: 'alice.polis.pub',
    old_key: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOld',
    new_key: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINew',
    timestamp: '2026-09-13T12:00:00Z',
    transition_sig: '-----BEGIN SSH SIGNATURE-----\nU1NIU0lH\n-----END SSH SIGNATURE-----',
    ds: 'https://ds.example',
    ds_key_id: 'ds-2026-02',
    witnessed_at: '2026-09-13T12:00:00.456Z',
    signature: 'not signed',
  }), GOLDEN_ROTATION_WITNESS_CANONICAL);
});

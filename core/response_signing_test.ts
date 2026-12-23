/**
 * Tests for response signing module.
 *
 * Verifies canonical JSON construction and round-trip sign/verify.
 */

import { assertEquals, assertExists } from 'https://deno.land/std@0.224.0/assert/mod.ts';
import { buildCanonicalJSON, signResponse } from './response_signing.ts';
import { verifyEd25519Signature, createServiceAttestation } from './validation.ts';
import { ed25519 } from 'https://esm.sh/@noble/curves@1.4.0/ed25519';

// ============================================================================
// CANONICAL JSON
// ============================================================================

Deno.test('buildCanonicalJSON - sorts keys alphabetically', () => {
  const result = buildCanonicalJSON({ zebra: 1, apple: 2, mango: 3 });
  assertEquals(result, '{"apple":2,"mango":3,"zebra":1}');
});

Deno.test('buildCanonicalJSON - sorts nested object keys', () => {
  const result = buildCanonicalJSON({
    b: { z: 1, a: 2 },
    a: 'hello',
  });
  assertEquals(result, '{"a":"hello","b":{"a":2,"z":1}}');
});

Deno.test('buildCanonicalJSON - preserves array order', () => {
  const result = buildCanonicalJSON({ items: [3, 1, 2] });
  assertEquals(result, '{"items":[3,1,2]}');
});

Deno.test('buildCanonicalJSON - sorts keys inside array objects', () => {
  const result = buildCanonicalJSON({
    events: [
      { type: 'follow', actor: 'alice' },
      { type: 'post', actor: 'bob' },
    ],
  });
  assertEquals(
    result,
    '{"events":[{"actor":"alice","type":"follow"},{"actor":"bob","type":"post"}]}',
  );
});

Deno.test('buildCanonicalJSON - handles null and empty values', () => {
  const result = buildCanonicalJSON({ b: null, a: '', c: [] });
  assertEquals(result, '{"a":"","b":null,"c":[]}');
});

Deno.test('buildCanonicalJSON - deterministic across calls', () => {
  const data = { cursor: '123', events: [{ id: 1, type: 'test' }], has_more: false };
  const r1 = buildCanonicalJSON(data);
  const r2 = buildCanonicalJSON(data);
  assertEquals(r1, r2);
});

Deno.test('buildCanonicalJSON - stream response canonical form', () => {
  const result = buildCanonicalJSON({
    has_more: false,
    cursor: '42',
    events: [
      { id: 1, type: 'pub.polis.follow.announced', actor: 'alice.com', signature: 'sig1', payload: { target_domain: 'bob.com' }, created_at: '2026-01-01' },
    ],
  });
  // Keys sorted: actor, created_at, id, payload (with target_domain), signature, type
  // Top-level: cursor, events, has_more
  const parsed = JSON.parse(result);
  const keys = Object.keys(parsed);
  assertEquals(keys, ['cursor', 'events', 'has_more']);
  const eventKeys = Object.keys(parsed.events[0]);
  assertEquals(eventKeys, ['actor', 'created_at', 'id', 'payload', 'signature', 'type']);
});

// ============================================================================
// SIGN + VERIFY ROUND TRIP
// ============================================================================

Deno.test('signResponse - produces valid signature', async () => {
  // Generate a test keypair
  const privateKeyBytes = ed25519.utils.randomPrivateKey();
  const privateKeyBase64 = btoa(String.fromCharCode(...privateKeyBytes));

  const data = { cursor: '10', events: [], has_more: false };
  const result = await signResponse(data, privateKeyBase64, 'test-key-1');

  assertExists(result.ds_signature);
  assertEquals(result.ds_key_id, 'test-key-1');
  // SSH signature format
  assertEquals(result.ds_signature.startsWith('-----BEGIN SSH SIGNATURE-----'), true);
  assertEquals(result.ds_signature.endsWith('-----END SSH SIGNATURE-----'), true);
});

Deno.test('signResponse - signature verifies against canonical JSON', async () => {
  const privateKeyBytes = ed25519.utils.randomPrivateKey();
  const publicKeyBytes = ed25519.getPublicKey(privateKeyBytes);
  const privateKeyBase64 = btoa(String.fromCharCode(...privateKeyBytes));
  const publicKeyBase64 = btoa(String.fromCharCode(...publicKeyBytes));

  const data = {
    cursor: '42',
    events: [
      { id: 1, type: 'pub.polis.post.published', actor: 'test.com', signature: 'author-sig', payload: { url: 'https://test.com/posts/hello.md' }, created_at: '2026-01-01' },
    ],
    has_more: false,
  };

  const result = await signResponse(data, privateKeyBase64, 'test-key');
  const canonical = buildCanonicalJSON(data);

  // Reconstruct public key in ssh-ed25519 format for verification
  const sshPubKey = `ssh-ed25519 ${btoa(String.fromCharCode(
    // key type length (4 bytes) + "ssh-ed25519" (11 bytes)
    0, 0, 0, 11, ...new TextEncoder().encode('ssh-ed25519'),
    // key data length (4 bytes) + public key (32 bytes)
    0, 0, 0, 32, ...publicKeyBytes,
  ))}`;

  const valid = await verifyEd25519Signature(canonical, result.ds_signature, sshPubKey);
  assertEquals(valid, true);
});

Deno.test('signResponse - different data produces different signature', async () => {
  const privateKeyBytes = ed25519.utils.randomPrivateKey();
  const privateKeyBase64 = btoa(String.fromCharCode(...privateKeyBytes));

  const data1 = { cursor: '1', events: [], has_more: false };
  const data2 = { cursor: '2', events: [], has_more: false };

  const sig1 = await signResponse(data1, privateKeyBase64, 'key');
  const sig2 = await signResponse(data2, privateKeyBase64, 'key');

  // Different data = different signatures (Ed25519 is deterministic)
  assertEquals(sig1.ds_signature !== sig2.ds_signature, true);
});

Deno.test('signResponse - empty events list is signed', async () => {
  const privateKeyBytes = ed25519.utils.randomPrivateKey();
  const privateKeyBase64 = btoa(String.fromCharCode(...privateKeyBytes));

  const data = { cursor: '0', events: [], has_more: false };
  const result = await signResponse(data, privateKeyBase64, 'key');

  assertExists(result.ds_signature);
  assertEquals(result.ds_signature.includes('BEGIN SSH SIGNATURE'), true);
});

// ============================================================================
// AUTOBLESS ATTESTATION
// ============================================================================

Deno.test('autobless attestation - canonical JSON is deterministic with sorted keys', () => {
  const payload = {
    type: 'pub.polis.comment.blessing',
    action: 'autobless',
    comment_url: 'https://commenter.example/content/pub.polis.core/comment/reply.md',
    target_url: 'https://author.example/content/pub.polis.core/post/hello.md',
    policy_rule: 'emit pub.polis.comment.blessing from following',
    policy_source: 'user-published',
    ds_key_id: 'ds-primary',
  };

  const canonical = buildCanonicalJSON(payload);
  const parsed = JSON.parse(canonical);
  const keys = Object.keys(parsed);
  assertEquals(keys, ['action', 'comment_url', 'ds_key_id', 'policy_rule', 'policy_source', 'target_url', 'type']);

  // Deterministic
  assertEquals(buildCanonicalJSON(payload), canonical);
});

Deno.test('autobless attestation - sign and verify round trip', async () => {
  const privateKeyBytes = ed25519.utils.randomPrivateKey();
  const publicKeyBytes = ed25519.getPublicKey(privateKeyBytes);
  const privateKeyBase64 = btoa(String.fromCharCode(...privateKeyBytes));

  const payload = {
    type: 'pub.polis.comment.blessing',
    action: 'autobless',
    comment_url: 'https://commenter.example/content/pub.polis.core/comment/reply.md',
    target_url: 'https://author.example/content/pub.polis.core/post/hello.md',
    policy_rule: 'emit pub.polis.comment.blessing from following',
    policy_source: 'user-published',
    ds_key_id: 'test-key',
  };

  const canonical = buildCanonicalJSON(payload);
  const attestation = await createServiceAttestation(canonical, privateKeyBase64);

  assertExists(attestation);
  assertEquals(attestation.startsWith('-----BEGIN SSH SIGNATURE-----'), true);

  // Verify against public key
  const sshPubKey = `ssh-ed25519 ${btoa(String.fromCharCode(
    0, 0, 0, 11, ...new TextEncoder().encode('ssh-ed25519'),
    0, 0, 0, 32, ...publicKeyBytes,
  ))}`;

  const valid = await verifyEd25519Signature(canonical, attestation, sshPubKey);
  assertEquals(valid, true);
});

Deno.test('autobless attestation - different payloads produce different signatures', async () => {
  const privateKeyBytes = ed25519.utils.randomPrivateKey();
  const privateKeyBase64 = btoa(String.fromCharCode(...privateKeyBytes));

  const payload1 = buildCanonicalJSON({
    type: 'pub.polis.comment.blessing', action: 'autobless',
    comment_url: 'https://a.example/comment1.md', target_url: 'https://b.example/post.md',
    policy_rule: 'emit pub.polis.comment.blessing from following',
    policy_source: 'user-published', ds_key_id: 'key',
  });
  const payload2 = buildCanonicalJSON({
    type: 'pub.polis.comment.blessing', action: 'autobless',
    comment_url: 'https://a.example/comment2.md', target_url: 'https://b.example/post.md',
    policy_rule: 'emit pub.polis.comment.blessing from following',
    policy_source: 'user-published', ds_key_id: 'key',
  });

  const sig1 = await createServiceAttestation(payload1, privateKeyBase64);
  const sig2 = await createServiceAttestation(payload2, privateKeyBase64);
  assertEquals(sig1 !== sig2, true);
});

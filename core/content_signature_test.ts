/**
 * Signature verification tests for content registration / unregistration.
 *
 * These tests focus on the trust boundary: anything that decides whether a
 * signature is accepted. They exercise verifyEd25519Signature, the canonical
 * JSON builders, validateContentRegisterPayload / validateContentUnregisterPayload,
 * and the timestamp replay defense. Network-dependent paths (fetchWellKnownPolis)
 * are not tested here — they are integration concerns.
 */

import { assertEquals } from 'https://deno.land/std@0.224.0/assert/mod.ts';
import { ed25519 } from 'https://esm.sh/@noble/curves@1.4.0/ed25519';

import {
  verifyEd25519Signature,
  createServiceAttestation,
  buildContentCanonicalJSON,
  buildContentUnregisterCanonicalJSON,
  validateContentRegisterPayload,
  validateContentUnregisterPayload,
  validateSignedRequestTimestamp,
} from './validation.ts';

// ============================================================================
// HELPERS
// ============================================================================

interface TestKey {
  privateKeyBase64: string;
  sshPublicKey: string;
}

/** Generate a fresh ed25519 keypair in the formats verifyEd25519Signature expects. */
function generateKey(): TestKey {
  const priv = ed25519.utils.randomPrivateKey();
  const pub = ed25519.getPublicKey(priv);
  const privateKeyBase64 = btoa(String.fromCharCode(...priv));
  const sshPublicKey = `ssh-ed25519 ${btoa(
    String.fromCharCode(
      0, 0, 0, 11, ...new TextEncoder().encode('ssh-ed25519'),
      0, 0, 0, 32, ...pub,
    ),
  )}`;
  return { privateKeyBase64, sshPublicKey };
}

/** Sign a message with the given key using createServiceAttestation. */
async function sign(message: string, key: TestKey): Promise<string> {
  return await createServiceAttestation(message, key.privateKeyBase64);
}

// ============================================================================
// verifyEd25519Signature - HAPPY PATH
// ============================================================================

Deno.test('verifyEd25519Signature - accepts valid signature', async () => {
  const key = generateKey();
  const message = 'hello polis';
  const sig = await sign(message, key);

  const valid = await verifyEd25519Signature(message, sig, key.sshPublicKey);
  assertEquals(valid, true);
});

Deno.test('verifyEd25519Signature - accepts signature over canonical content payload', async () => {
  const key = generateKey();
  const canonical = buildContentCanonicalJSON(
    'pub.polis.post',
    'https://alice.example/posts/hello.md',
    'sha256:' + 'a'.repeat(64),
    'alice.example',
    { title: 'Hello', published_at: '2026-05-21T00:00:00Z', last_updated_at: '2026-05-21T00:00:00Z' },
  );
  const sig = await sign(canonical, key);

  assertEquals(await verifyEd25519Signature(canonical, sig, key.sshPublicKey), true);
});

// ============================================================================
// verifyEd25519Signature - NEGATIVE CASES
// ============================================================================

Deno.test('verifyEd25519Signature - rejects tampered message', async () => {
  const key = generateKey();
  const sig = await sign('hello polis', key);
  // Tamper the message after signing
  const valid = await verifyEd25519Signature('hello polis!', sig, key.sshPublicKey);
  assertEquals(valid, false);
});

Deno.test('verifyEd25519Signature - rejects single-byte change in canonical payload', async () => {
  const key = generateKey();
  const original = buildContentCanonicalJSON(
    'pub.polis.post',
    'https://alice.example/posts/a.md',
    'sha256:' + '1'.repeat(64),
    'alice.example',
    { title: 'A' },
  );
  const tampered = buildContentCanonicalJSON(
    'pub.polis.post',
    'https://alice.example/posts/b.md', // different URL — common attack vector
    'sha256:' + '1'.repeat(64),
    'alice.example',
    { title: 'A' },
  );
  const sig = await sign(original, key);
  assertEquals(await verifyEd25519Signature(tampered, sig, key.sshPublicKey), false);
});

Deno.test('verifyEd25519Signature - rejects sig made with a different key', async () => {
  const keyA = generateKey();
  const keyB = generateKey();
  const message = 'authoritative content';
  const sigA = await sign(message, keyA);

  // Verify with the wrong public key
  assertEquals(await verifyEd25519Signature(message, sigA, keyB.sshPublicKey), false);
});

Deno.test('verifyEd25519Signature - rejects malformed signature string (not OpenSSH)', async () => {
  const key = generateKey();
  const valid = await verifyEd25519Signature('msg', 'not-an-ssh-signature', key.sshPublicKey);
  assertEquals(valid, false);
});

Deno.test('verifyEd25519Signature - rejects empty signature', async () => {
  const key = generateKey();
  const valid = await verifyEd25519Signature('msg', '', key.sshPublicKey);
  assertEquals(valid, false);
});

Deno.test('verifyEd25519Signature - rejects malformed public key', async () => {
  const key = generateKey();
  const sig = await sign('msg', key);
  const valid = await verifyEd25519Signature('msg', sig, 'not-a-real-pubkey');
  assertEquals(valid, false);
});

Deno.test('verifyEd25519Signature - rejects non-ed25519 key type', async () => {
  const key = generateKey();
  const sig = await sign('msg', key);
  // Replace key-type prefix with something else
  const rsa = key.sshPublicKey.replace('ssh-ed25519', 'ssh-rsa');
  const valid = await verifyEd25519Signature('msg', sig, rsa);
  assertEquals(valid, false);
});

Deno.test('verifyEd25519Signature - rejects truncated signature blob', async () => {
  const key = generateKey();
  const sig = await sign('msg', key);
  // Take the first 100 base64-ish characters of the inner blob
  const truncated = sig.split('\n').slice(0, 2).join('\n') + '\n-----END SSH SIGNATURE-----';
  const valid = await verifyEd25519Signature('msg', truncated, key.sshPublicKey);
  assertEquals(valid, false);
});

Deno.test('verifyEd25519Signature - bit-flipped signature does not verify', async () => {
  const key = generateKey();
  const sig = await sign('msg', key);
  // Flip a character on the last base64 content line (just above the END
  // armor). The 64-byte ed25519 signature is the trailing field of the SSHSIG
  // blob, so this line is guaranteed to encode signature bytes. An arbitrary
  // "middle" line can land on the redundant inner "ssh-ed25519" type label,
  // which the verifier correctly ignores — so corrupting it does not flip the
  // verdict and would make this test a false negative.
  const lines = sig.split('\n');
  const last = lines.length - 2; // -1 is "-----END SSH SIGNATURE-----"
  const ch = lines[last][0] === 'A' ? 'B' : 'A';
  lines[last] = ch + lines[last].slice(1);
  const flipped = lines.join('\n');
  const valid = await verifyEd25519Signature('msg', flipped, key.sshPublicKey);
  assertEquals(valid, false);
});

// ============================================================================
// CANONICAL JSON SHAPE
// ============================================================================

Deno.test('buildContentCanonicalJSON - includes all five fields in fixed order', () => {
  const json = buildContentCanonicalJSON(
    'pub.polis.post',
    'https://alice.example/posts/x.md',
    'sha256:' + 'd'.repeat(64),
    'alice.example',
    { title: 'X' },
  );
  // Note: this is a fixed-order JSON.stringify, not key-sorted canonical.
  // The producer and verifier must agree on this exact form.
  assertEquals(
    json,
    `{"type":"pub.polis.post","url":"https://alice.example/posts/x.md","version":"sha256:${'d'.repeat(64)}","author":"alice.example","metadata":{"title":"X"}}`,
  );
});

Deno.test('buildContentCanonicalJSON - deterministic across calls', () => {
  const a = buildContentCanonicalJSON('t', 'https://a/', 'v', 'auth', { k: 1 });
  const b = buildContentCanonicalJSON('t', 'https://a/', 'v', 'auth', { k: 1 });
  assertEquals(a, b);
});

Deno.test('buildContentUnregisterCanonicalJSON - includes timestamp for replay defense', () => {
  const json = buildContentUnregisterCanonicalJSON(
    'pub.polis.post',
    'https://alice.example/posts/x.md',
    '2026-05-21T00:00:00Z',
  );
  assertEquals(
    json,
    '{"type":"pub.polis.post","url":"https://alice.example/posts/x.md","timestamp":"2026-05-21T00:00:00Z"}',
  );
});

Deno.test('buildContentUnregisterCanonicalJSON - different timestamps produce different signatures', async () => {
  const key = generateKey();
  const a = buildContentUnregisterCanonicalJSON('t', 'https://a/p.md', '2026-05-21T00:00:00Z');
  const b = buildContentUnregisterCanonicalJSON('t', 'https://a/p.md', '2026-05-21T00:00:01Z');
  const sigA = await sign(a, key);
  // A signature captured at time A should not verify the same content at time B.
  // This is exactly the replay attack the timestamp field is meant to block.
  assertEquals(await verifyEd25519Signature(b, sigA, key.sshPublicKey), false);
});

// ============================================================================
// validateContentRegisterPayload - MISSING / MALFORMED INPUT
// ============================================================================

const validPostPayload = {
  type: 'pub.polis.post',
  url: 'https://alice.example/posts/hello.md',
  version: 'sha256:' + 'a'.repeat(64),
  author: 'alice.example',
  signature: 'sig',
  metadata: {
    title: 'Hello',
    published_at: '2026-05-21T00:00:00Z',
    last_updated_at: '2026-05-21T00:00:00Z',
  },
};

Deno.test('validateContentRegisterPayload - accepts valid post payload', () => {
  const r = validateContentRegisterPayload(validPostPayload);
  assertEquals(r.valid, true);
});

Deno.test('validateContentRegisterPayload - rejects null payload', () => {
  const r = validateContentRegisterPayload(null);
  assertEquals(r.valid, false);
});

Deno.test('validateContentRegisterPayload - rejects array payload', () => {
  const r = validateContentRegisterPayload([]);
  assertEquals(r.valid, false);
});

Deno.test('validateContentRegisterPayload - rejects missing signature', () => {
  const { signature: _drop, ...rest } = validPostPayload;
  const r = validateContentRegisterPayload(rest);
  assertEquals(r.valid, false);
  assertEquals(r.error?.includes('signature'), true);
});

Deno.test('validateContentRegisterPayload - rejects empty signature', () => {
  const r = validateContentRegisterPayload({ ...validPostPayload, signature: '' });
  assertEquals(r.valid, false);
});

Deno.test('validateContentRegisterPayload - rejects http (non-https) URL', () => {
  const r = validateContentRegisterPayload({
    ...validPostPayload,
    url: 'http://alice.example/posts/hello.md',
  });
  assertEquals(r.valid, false);
});

Deno.test('validateContentRegisterPayload - rejects bad version format', () => {
  const r = validateContentRegisterPayload({ ...validPostPayload, version: 'md5:abc' });
  assertEquals(r.valid, false);
});

Deno.test('validateContentRegisterPayload - rejects unknown content type', () => {
  const r = validateContentRegisterPayload({ ...validPostPayload, type: 'pub.polis.unknown' });
  assertEquals(r.valid, false);
  assertEquals(r.error?.includes('Unknown'), true);
});

Deno.test('validateContentRegisterPayload - rejects signature exceeding max length', () => {
  const giant = 'A'.repeat(100_000);
  const r = validateContentRegisterPayload({ ...validPostPayload, signature: giant });
  assertEquals(r.valid, false);
  assertEquals(r.error?.includes('maximum length'), true);
});

// ============================================================================
// validateContentUnregisterPayload
// ============================================================================

Deno.test('validateContentUnregisterPayload - rejects missing timestamp (replay defense)', () => {
  const r = validateContentUnregisterPayload({
    type: 'pub.polis.post',
    url: 'https://alice.example/posts/x.md',
    signature: 'sig',
  });
  assertEquals(r.valid, false);
  assertEquals(r.error?.includes('timestamp'), true);
});

// ============================================================================
// validateSignedRequestTimestamp - REPLAY DEFENSE
// ============================================================================

Deno.test('validateSignedRequestTimestamp - accepts current timestamp', () => {
  const r = validateSignedRequestTimestamp(new Date().toISOString());
  assertEquals(r, null);
});

Deno.test('validateSignedRequestTimestamp - rejects empty string', () => {
  const r = validateSignedRequestTimestamp('');
  assertEquals(typeof r, 'string');
});

Deno.test('validateSignedRequestTimestamp - rejects malformed timestamp', () => {
  const r = validateSignedRequestTimestamp('not-a-date');
  assertEquals(typeof r, 'string');
});

Deno.test('validateSignedRequestTimestamp - rejects timestamp 10 minutes old (replay attempt)', () => {
  const past = new Date(Date.now() - 10 * 60 * 1000).toISOString();
  const r = validateSignedRequestTimestamp(past);
  assertEquals(typeof r, 'string');
  assertEquals(r?.includes('too old'), true);
});

Deno.test('validateSignedRequestTimestamp - rejects timestamp 10 minutes in the future (clock attack)', () => {
  const future = new Date(Date.now() + 10 * 60 * 1000).toISOString();
  const r = validateSignedRequestTimestamp(future);
  assertEquals(typeof r, 'string');
});

Deno.test('validateSignedRequestTimestamp - accepts timestamp 1 minute old (within window)', () => {
  const recent = new Date(Date.now() - 60 * 1000).toISOString();
  const r = validateSignedRequestTimestamp(recent);
  assertEquals(r, null);
});

Deno.test('validateSignedRequestTimestamp - accepts timestamp 1 minute in the future (clock skew)', () => {
  const recent = new Date(Date.now() + 60 * 1000).toISOString();
  const r = validateSignedRequestTimestamp(recent);
  assertEquals(r, null);
});

// ============================================================================
// END-TO-END: sign payload, verify against canonical
// ============================================================================

Deno.test('content register round trip - sign canonical payload, verify with correct key', async () => {
  const key = generateKey();
  const canonical = buildContentCanonicalJSON(
    'pub.polis.post',
    'https://alice.example/posts/hello.md',
    'sha256:' + 'a'.repeat(64),
    'alice.example',
    { title: 'Hello', published_at: '2026-05-21T00:00:00Z', last_updated_at: '2026-05-21T00:00:00Z' },
  );
  const sig = await sign(canonical, key);
  assertEquals(await verifyEd25519Signature(canonical, sig, key.sshPublicKey), true);
});

Deno.test('content register round trip - mutating any canonical field breaks verification', async () => {
  const key = generateKey();
  const fields: Array<[string, string, string, string, Record<string, unknown>]> = [
    ['pub.polis.post', 'https://a/', 'sha256:' + 'a'.repeat(64), 'a', { t: 1 }],
    ['pub.polis.comment', 'https://a/', 'sha256:' + 'a'.repeat(64), 'a', { t: 1 }], // type
    ['pub.polis.post', 'https://b/', 'sha256:' + 'a'.repeat(64), 'a', { t: 1 }], // url
    ['pub.polis.post', 'https://a/', 'sha256:' + 'b'.repeat(64), 'a', { t: 1 }], // version
    ['pub.polis.post', 'https://a/', 'sha256:' + 'a'.repeat(64), 'b', { t: 1 }], // author
    ['pub.polis.post', 'https://a/', 'sha256:' + 'a'.repeat(64), 'a', { t: 2 }], // metadata
  ];
  const [signed, ...mutations] = fields.map((args) =>
    buildContentCanonicalJSON(args[0], args[1], args[2], args[3], args[4]),
  );
  const sig = await sign(signed, key);
  for (const m of mutations) {
    assertEquals(
      await verifyEd25519Signature(m, sig, key.sshPublicKey),
      false,
      `expected verification to fail for mutated payload: ${m}`,
    );
  }
});

/**
 * pub.polis.attestation — DS-side validation.
 *
 * The test that matters most here is the TOLERANCE one: an unknown predicate
 * and an unknown subject type must both be accepted. A DS that rejected them
 * would make the format unextendable by anyone but us, which is the failure the
 * whole attestation design exists to avoid.
 */

import { assertEquals } from 'https://deno.land/std@0.224.0/assert/mod.ts';
import { validateContentRegisterPayload } from './validation.ts';

const BASE = {
  type: 'pub.polis.attestation',
  url:
    'https://vdibart.polis.pub/content/pub.polis.core/attestation/20260828T000000Z-abcdef0123456789.json',
  version: 'sha256:' + 'a'.repeat(64),
  author: 'vdibart.polis.pub',
  signature: 'sig',
};

function register(metadata: Record<string, unknown>) {
  return validateContentRegisterPayload({ ...BASE, metadata });
}

Deno.test('attestation - a well-formed registration is accepted', () => {
  const result = register({
    predicate: 'pub.polis.attestation.same-as',
    subject: 'https://vincent.example.com',
    subject_type: 'identity',
  });
  assertEquals(result.valid, true);
});

Deno.test('attestation - a pinned claim is accepted', () => {
  const result = register({
    predicate: 'pub.polis.attestation.correction',
    subject: 'https://site.example/posts/20260901-claim.md',
    subject_type: 'uri',
    subject_version: 'sha256:' + '9'.repeat(64),
  });
  assertEquals(result.valid, true);
});

// ---------- tolerance: the extensibility hinge ----------

Deno.test("attestation - a THIRD PARTY's predicate is accepted", () => {
  // Nothing in polis knows what this means, and that is the point. Rejecting it
  // would mean no predicate can ever be added without breaking every deployed
  // reader.
  const result = register({
    predicate: 'com.example.reviewed',
    subject: 'https://site.example/posts/x.md',
    subject_type: 'uri',
  });
  assertEquals(result.valid, true);
});

Deno.test('attestation - an unknown subject type is accepted', () => {
  const result = register({
    predicate: 'pub.polis.attestation.same-as',
    subject: 'https://a.example/follows/b.example',
    subject_type: 'relationship',
  });
  assertEquals(result.valid, true);
});

// ---------- what IS refused, and why it is only shape ----------

Deno.test('attestation - a bare predicate is refused', () => {
  // The short form is for prose. In the wire format the namespace is what lets
  // a reader see WHOSE predicate it is without recognising it.
  const result = register({
    predicate: 'same-as',
    subject: 'https://vincent.example.com',
    subject_type: 'identity',
  });
  assertEquals(result.valid, false);
});

Deno.test('attestation - a missing predicate is refused', () => {
  const result = register({
    subject: 'https://vincent.example.com',
    subject_type: 'identity',
  });
  assertEquals(result.valid, false);
});

Deno.test('attestation - a missing subject is refused', () => {
  const result = register({
    predicate: 'pub.polis.attestation.same-as',
    subject_type: 'identity',
  });
  assertEquals(result.valid, false);
});

Deno.test('attestation - a missing subject_type is refused', () => {
  const result = register({
    predicate: 'pub.polis.attestation.same-as',
    subject: 'https://vincent.example.com',
  });
  assertEquals(result.valid, false);
});

Deno.test('attestation - a malformed pin is refused', () => {
  const result = register({
    predicate: 'pub.polis.attestation.correction',
    subject: 'https://site.example/posts/x.md',
    subject_type: 'uri',
    subject_version: '9f2a',
  });
  assertEquals(result.valid, false);
});

Deno.test('attestation - an empty pin is refused rather than ignored', () => {
  // An unpinned claim omits the key. An empty string would be a different byte
  // sequence on each side of the signature, so accepting it would produce rows
  // whose signature cannot be reproduced.
  const result = register({
    predicate: 'pub.polis.attestation.correction',
    subject: 'https://site.example/posts/x.md',
    subject_type: 'uri',
    subject_version: '',
  });
  assertEquals(result.valid, false);
});

Deno.test('attestation - metadata is required', () => {
  const result = validateContentRegisterPayload(BASE);
  assertEquals(result.valid, false);
});

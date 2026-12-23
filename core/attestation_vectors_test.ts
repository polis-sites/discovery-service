/**
 * The attestation predicate and pin formats, against the vector file the Go
 * writer's test reads too. The two regexes live in two languages
 * with nothing else holding them together.
 *
 *   deno test --allow-read core/attestation_vectors_test.ts
 */

import { assertEquals } from 'https://deno.land/std@0.224.0/assert/mod.ts';
import { isValidVersionHash, validateContentRegisterPayload } from './validation.ts';

const vectors = JSON.parse(
  await Deno.readTextFile(new URL('./contract-fixtures/attestation-predicate-vectors.json', import.meta.url)),
) as {
  predicate: { valid: string[]; invalid: string[] };
  subject_version: { valid: string[]; invalid: string[] };
  version_hash: { valid: string[]; invalid: string[] };
};

function register(metadata: Record<string, unknown>) {
  return validateContentRegisterPayload({
    type: 'pub.polis.attestation',
    url: 'https://vdibart.polis.pub/content/pub.polis.core/attestation/20260828T000000Z-abcdef0123456789.json',
    version: 'sha256:' + 'a'.repeat(64),
    author: 'vdibart.polis.pub',
    signature: 'sig',
    metadata,
  });
}

const SUBJECT = { subject: 'https://bob.example.com', subject_type: 'identity' };

Deno.test('attestation vectors - the file has cases on both sides of both formats', () => {
  for (const format of [vectors.predicate, vectors.subject_version]) {
    assertEquals(format.valid.length > 0 && format.invalid.length > 0, true);
  }
});

Deno.test('attestation vectors - predicate', () => {
  for (const p of vectors.predicate.valid) {
    assertEquals(register({ predicate: p, ...SUBJECT }).valid, true, `should accept ${JSON.stringify(p)}`);
  }
  for (const p of vectors.predicate.invalid) {
    assertEquals(register({ predicate: p, ...SUBJECT }).valid, false, `should refuse ${JSON.stringify(p)}`);
  }
});

Deno.test('attestation vectors - subject_version pin', () => {
  const base = { predicate: 'pub.polis.attestation.correction', ...SUBJECT, subject_type: 'uri' };
  for (const v of vectors.subject_version.valid) {
    assertEquals(register({ ...base, subject_version: v }).valid, true, `should accept ${JSON.stringify(v)}`);
  }
  for (const v of vectors.subject_version.invalid) {
    assertEquals(register({ ...base, subject_version: v }).valid, false, `should refuse ${JSON.stringify(v)}`);
  }
});

Deno.test('attestation vectors - version_hash (isValidVersionHash, lower-case hex only)', () => {
  assertEquals(vectors.version_hash.valid.length > 0 && vectors.version_hash.invalid.length > 0, true, 'empty section');
  for (const v of vectors.version_hash.valid) {
    assertEquals(isValidVersionHash(v), true, `should accept ${JSON.stringify(v)}`);
  }
  for (const v of vectors.version_hash.invalid) {
    assertEquals(isValidVersionHash(v), false, `should refuse ${JSON.stringify(v)}`);
  }
});

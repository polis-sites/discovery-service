/**
 * polis publishes byte-exact vectors for every type a site signs. This service
 * verifies signatures with code of its own, so it checks that code against
 * them: contract/signed-artifacts.json is a byte-identical copy of polis's
 * https://github.com/polis-sites/polis/blob/main/docs/signet/spec/test-vectors.json (`make contract`).
 *
 *   deno test --allow-read core/signed_artifact_vectors_test.ts
 */

import {
  assert,
  assertEquals,
} from "https://deno.land/std@0.224.0/assert/mod.ts";
import {
  createServiceAttestation,
  verifyEd25519Signature,
} from "./validation.ts";

interface Vector {
  name: string;
  type: string;
  key: string;
  signing_base: string;
  signature: string;
  stored_signature: string;
  expect: string;
}

const file = JSON.parse(
  await Deno.readTextFile(
    new URL("../contract/signed-artifacts.json", import.meta.url),
  ),
) as {
  keys: { name: string; public_key: string; ed25519_seed_hex: string }[];
  vectors: Vector[];
};
const keys = new Map(file.keys.map((k) => [k.name, k]));
const body = (armoured: string) =>
  armoured.replace(/-----[A-Z ]+-----|\s/g, "");

Deno.test("signed artifacts - the file covers both families and the key handover", () => {
  const types = new Set(file.vectors.map((v) => v.type));
  for (
    const t of [
      "pub.polis.post",
      "pub.polis.comment",
      "pub.polis.license",
      "pub.polis.attestation",
      "key-rotation",
    ]
  ) {
    assert(types.has(t), t);
  }
});

for (const v of file.vectors) {
  Deno.test(`signed artifacts - ${v.name}`, async () => {
    const key = keys.get(v.key)!;
    assertEquals(v.expect, "valid");
    assert(
      await verifyEd25519Signature(v.signing_base, v.signature, key.public_key),
      "the published signature verifies",
    );

    // One byte changed, a newline added, and another key: none may pass.
    const changed = v.signing_base.slice(0, -2) + "~" +
      v.signing_base.slice(-1);
    assertEquals(
      await verifyEd25519Signature(changed, v.signature, key.public_key),
      false,
      "changed bytes",
    );
    assertEquals(
      await verifyEd25519Signature(
        v.signing_base + "\n",
        v.signature,
        key.public_key,
      ),
      false,
      "an extra newline",
    );
    const other = file.keys.find((k) => k.name !== v.key)!;
    assertEquals(
      await verifyEd25519Signature(
        v.signing_base,
        v.signature,
        other.public_key,
      ),
      false,
      "another key",
    );

    // Ed25519 is deterministic, so this service's signer must make the same signature.
    const seed = btoa(
      String.fromCharCode(
        ...key.ed25519_seed_hex.match(/../g)!.map((h) => parseInt(h, 16)),
      ),
    );
    assertEquals(
      body(await createServiceAttestation(v.signing_base, seed)),
      body(v.signature),
      "the signer reproduces it",
    );
  });
}

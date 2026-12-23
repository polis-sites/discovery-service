/**
 * What a registration signs, content and site, in the form with a signed time
 * and the older one without, against signatures made by the Go client
 * (contract-fixtures/registration-signature.json).
 */

import { assert, assertEquals } from 'https://deno.land/std@0.224.0/assert/mod.ts';
import { agentMarker, type AgentMarker, buildSiteCanonicalJSON, contentRegisterCanonical, verifyEd25519Signature } from '../validation.ts';

Deno.test('registration - both forms rebuild the bytes the Go client signed', async () => {
  const fixture = JSON.parse(await Deno.readTextFile(new URL('../contract-fixtures/registration-signature.json', import.meta.url)));
  assertEquals(fixture.cases.length, 6);
  for (const c of fixture.cases) {
    const r = c.request;
    const built = c.kind === 'site'
      ? buildSiteCanonicalJSON(r.version, r.action, r.domain, r.timestamp)
      : JSON.stringify(contentRegisterCanonical(
        { type: r.type, url: r.url, version: r.version, author: r.author, metadata: r.metadata },
        agentMarker(r) as AgentMarker | null,
        r.timestamp,
      ));
    assertEquals(built, c.canonical, c.name);
    assert(await verifyEd25519Signature(built, c.signature, fixture.public_key), `${c.name}: the signature does not verify`);
  }
});

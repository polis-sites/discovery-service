/**
 * Polis Discovery Service — client stream-publish allowlist
 *
 * The allowlist decides which pub.polis.* event types a CLIENT may submit
 * rather than the DS emitting them itself. It is a hand-maintained list, and
 * an entry missing from it fails at publish time with a message about
 * server-side emission — which reads as a bug in the publisher rather than a
 * missing entry here. That is exactly why the operator's first actor
 * announcement would have been rejected if the DS were deployed second.
 */

import { assert, assertEquals } from 'https://deno.land/std@0.224.0/assert/mod.ts';
import { validateStreamPublishPayload } from './validation.ts';

function publish(type: string) {
  return validateStreamPublishPayload({
    type,
    actor: 'polis.polis.pub',
    signature: 'sig',
    payload: { target_domain: 'judge.polis.pub' },
  });
}

Deno.test('actor registry events are client-publishable', () => {
  for (
    const type of [
      'pub.polis.actor.registered',
      'pub.polis.actor.reregistered',
      'pub.polis.actor.withdrawn',
    ]
  ) {
    const r = publish(type);
    assert(r.valid, `${type} must be client-publishable: ${r.error}`);
  }
});

Deno.test('follow events stay client-publishable', () => {
  assert(publish('pub.polis.follow.announced').valid);
  assert(publish('pub.polis.follow.removed').valid);
});

Deno.test('server-emitted polis types stay rejected for clients', () => {
  // The allowlist is a widening, not an opening. site.registered is the DS
  // recording something IT did; a client claiming it would be asserting the
  // DS's own act.
  for (
    const type of [
      'pub.polis.site.registered',
      'pub.polis.post.published',
      'pub.polis.actor.invented',
    ]
  ) {
    const r = publish(type);
    assertEquals(r.valid, false, `${type} must not be client-publishable`);
    assert(
      r.error!.includes('reserved for server-side emission'),
      `unexpected error for ${type}: ${r.error}`,
    );
  }
});

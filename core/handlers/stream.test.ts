// Tests for pqlToStreamQueryFilters — the DS scope-resolution boundary.
//   deno test core/handlers/stream.test.ts
// Pure function (no DB); builds filters via the real parser.

import { isPQLMapError, PQL_EVENT_TYPE_SETS, pqlToStreamQueryFilters } from "./stream.ts";
import { parsePQL } from "../pql.ts";

function assert(cond: unknown, msg: string): asserts cond {
  if (!cond) throw new Error(msg);
}

const opts = { since: "0", limit: 50 };

function mapSentence(sentence: string) {
  const f = parsePQL(sentence, "all-polis");
  assert(f !== null, `parse failed: ${sentence}`);
  return pqlToStreamQueryFilters(f!, opts);
}

Deno.test("from @handle → actors", () => {
  const r = mapSentence("all posts from alice.polis.pub");
  assert(!isPQLMapError(r), "unexpected error");
  if (!isPQLMapError(r)) {
    assert(JSON.stringify(r.actors) === JSON.stringify(["alice.polis.pub"]), `actors=${JSON.stringify(r.actors)}`);
    assert(r.involvedDomain === undefined, "should not set involvedDomain");
    assert(JSON.stringify(r.types) === JSON.stringify(["pub.polis.post.published", "pub.polis.post.republished"]), `types=${JSON.stringify(r.types)}`);
  }
});

Deno.test("about @handle → involvedDomain", () => {
  const r = mapSentence("all activity about alice.polis.pub");
  assert(!isPQLMapError(r), "unexpected error");
  if (!isPQLMapError(r)) {
    assert(r.involvedDomain === "alice.polis.pub", `involved=${r.involvedDomain}`);
    assert(r.actors === undefined, "should not set actors");
    assert(r.types === undefined, "activity → no type filter");
  }
});

Deno.test("all-polis → no actor/involved filter", () => {
  const r = mapSentence("all posts from all polis");
  assert(!isPQLMapError(r), "unexpected error");
  if (!isPQLMapError(r)) {
    assert(r.actors === undefined && r.involvedDomain === undefined, "should be unfiltered by actor");
  }
});

Deno.test("tenant-relative default → all-polis", () => {
  const r = mapSentence("all posts by date"); // no clause → default all-polis
  assert(!isPQLMapError(r), "unexpected error");
  if (!isPQLMapError(r)) {
    assert(r.actors === undefined && r.involvedDomain === undefined, "default should be all-polis (unfiltered)");
  }
});

Deno.test("fully-qualified event type passes through", () => {
  const r = mapSentence("all pub.polis.follow.announced from alice.polis.pub");
  assert(!isPQLMapError(r), "unexpected error");
  if (!isPQLMapError(r)) {
    assert(JSON.stringify(r.types) === JSON.stringify(["pub.polis.follow.announced"]), `types=${JSON.stringify(r.types)}`);
  }
});

Deno.test("first-person scope rejected", () => {
  const r = mapSentence("all posts from my network");
  assert(isPQLMapError(r), "expected error");
  if (isPQLMapError(r)) {
    assert(r.status === 400, `status=${r.status}`);
    assert(r.code === "PQL_OWNER_RELATIVE_UNSUPPORTED", `code=${r.code}`);
  }
});

Deno.test("about me rejected (first-person)", () => {
  const r = mapSentence("all activity about me");
  assert(isPQLMapError(r) && r.code === "PQL_OWNER_RELATIVE_UNSUPPORTED", "expected owner-relative rejection");
});

Deno.test("owner-local types rejected", () => {
  const dm = mapSentence("all messages from alice.polis.pub");
  assert(isPQLMapError(dm) && dm.code === "PQL_OWNER_LOCAL_TYPE", "messages should be rejected");
  const drafts = mapSentence("all drafts from alice.polis.pub");
  assert(isPQLMapError(drafts) && drafts.code === "PQL_OWNER_LOCAL_TYPE", "drafts should be rejected");
});

Deno.test("@handle's network not yet supported", () => {
  const r = mapSentence("all profiles from alice.polis.pub's network by name");
  assert(isPQLMapError(r) && r.code === "PQL_NETWORK_SCOPE_UNSUPPORTED", `got ${JSON.stringify(r)}`);
});

Deno.test("on <post> and blessed are a site's, not the discovery service's", () => {
  const on = mapSentence("all comments on https://alice.polis.pub/posts/20261113/hello.html");
  assert(isPQLMapError(on) && on.code === "PQL_ON_UNSUPPORTED", `got ${JSON.stringify(on)}`);
  // The DS ignores modifiers, so it must refuse "blessed" rather than answer with every comment.
  const blessed = mapSentence("all blessed comments from all polis");
  assert(isPQLMapError(blessed) && blessed.code === "PQL_BLESSED_UNSUPPORTED", `got ${JSON.stringify(blessed)}`);
});

// The view aliases' event types are written twice: the canonical vocabulary
// and the DS constant. They must say the same thing, alias for alias and
// type for type, in the same order.
Deno.test("event type sets match the canonical vocabulary", () => {
  const vocab = JSON.parse(
    Deno.readTextFileSync(new URL("../../contract/pql-vocabulary.json", import.meta.url)),
  );
  const want = vocab.event_type_sets as Record<string, string[]>;
  assert(want && Object.keys(want).length > 0, "vocabulary has no event_type_sets");
  const wantKeys = Object.keys(want).sort();
  const gotKeys = Object.keys(PQL_EVENT_TYPE_SETS).sort();
  assert(
    JSON.stringify(gotKeys) === JSON.stringify(wantKeys),
    `aliases: DS has ${JSON.stringify(gotKeys)}, vocabulary has ${JSON.stringify(wantKeys)}`,
  );
  for (const alias of wantKeys) {
    assert(
      JSON.stringify(PQL_EVENT_TYPE_SETS[alias]) === JSON.stringify(want[alias]),
      `${alias}: DS has ${JSON.stringify(PQL_EVENT_TYPE_SETS[alias])}, vocabulary has ${JSON.stringify(want[alias])}`,
    );
  }
});

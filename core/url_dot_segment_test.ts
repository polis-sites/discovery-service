import { assertEquals } from 'https://deno.land/std@0.224.0/assert/mod.ts';
import {
  hasDotSegment,
  isValidHttpsUrl,
  normalizeUrl,
  validateContentRegisterPayload,
} from './validation.ts';

// A URL with a '.' or '..' segment, in the path or the query, raw or
// percent-encoded, is refused: the DS stored and relayed such URLs, and a site
// building a key from one could walk inside itself.
Deno.test('isValidHttpsUrl refuses dot segments in the path and the query', () => {
  for (const u of [
    'https://evil.example/content/pub.polis.core/comment/../../../.polis/x.md',
    'https://evil.example/x.md?q=/comments/x/../../a',
    'https://evil.example/comments/%2e%2e/%2E%2E/.polis/x.md',
    'https://evil.example/comments/./x.md',
    'https://evil.example/comments/x/..',
    'https://evil.example/comments/x/..#frag',
  ]) {
    assertEquals(hasDotSegment(u), true, u);
    assertEquals(isValidHttpsUrl(u), false, u);
  }
});

Deno.test('isValidHttpsUrl still accepts ordinary URLs, dots in names included', () => {
  for (const u of [
    'https://alice.polis.pub/content/pub.polis.core/comment/20260101/abc.md',
    'https://alice.polis.pub/posts/20260101/v1.2-notes.html',
    'https://alice.polis.pub/.well-known/polis',
    'https://a.example/x.md?ref=feed.v2',
  ]) {
    assertEquals(isValidHttpsUrl(u), true, u);
  }
});

// A backslash or an encoded separator counts as '/'. Ingestion rewrites '\' to
// '/' after validating, so `..\` used to pass and be stored as `../`.
Deno.test('isValidHttpsUrl refuses dot segments behind a backslash or an encoded separator', () => {
  const proven = 'https://evil.example/content/pub.polis.core/comment/..\\..\\..\\.polis/x.md';
  assertEquals(normalizeUrl(proven).includes('/../'), true, 'the form normalises into ../');
  for (const u of [
    proven,
    'https://evil.example/comments/..%2f..%2f.polis/x.md',
    'https://evil.example/comments/..%2F..%2F.polis/x.md',
    'https://evil.example/comments/%2e%2e%2f.polis/x.md',
    'https://evil.example/comments/..%5c..%5c.polis/x.md',
    'https://evil.example/comments/..%5C.polis/x.md',
    'https://evil.example/x.md?q=/comments/x/..\\..\\a',
  ]) {
    assertEquals(hasDotSegment(u), true, u);
    assertEquals(isValidHttpsUrl(u), false, u);
  }
});

function tagPayload(target: string) {
  return {
    type: 'pub.polis.tag',
    url: 'https://alice.polis.pub/tags/x/0123456789abcdef',
    version: 'sha256:' + '0'.repeat(64),
    author: 'alice.polis.pub',
    signature: 'sig',
    metadata: { tag: 'x', target },
  };
}

// A tag's target is stored and relayed in tag.applied/tag.removed. It need not
// be a URL, so only the dot-segment rule applies to it.
Deno.test('a tag target with a dot segment is refused', () => {
  for (const t of [
    'https://evil.example/content/../../.polis/x.md',
    'https://evil.example/content/..\\..\\.polis/x.md',
    'https://evil.example/content/..%2f.polis/x.md',
    '../.polis/x.md',
    'posts/..',
  ]) {
    assertEquals(validateContentRegisterPayload(tagPayload(t)).valid, false, t);
  }
  for (const t of [
    'https://bob.polis.pub/posts/20260101/hello.md',
    'https://bob.polis.pub/posts/20260101/v1.2-notes.html',
  ]) {
    assertEquals(validateContentRegisterPayload(tagPayload(t)).valid, true, t);
  }
});

// The WHATWG URL parser deletes ASCII tab, LF and CR, so `..<TAB>` is the '..'
// a JavaScript reader of the stream resolves. hasDotSegment removes them before
// testing, and isValidHttpsUrl refuses a raw control character anywhere.
Deno.test('a dot segment hidden by a tab, LF or CR is refused', () => {
  for (const u of [
    'https://a.com/c/..\t/x.md',
    'https://a.com/c/.\n./x.md',
    'https://a.com/c/\r../x.md',
    'https://a.com/c/.\t/x.md',
    'https://a.com/c/..%09/x.md',
  ]) {
    assertEquals(hasDotSegment(u), true, JSON.stringify(u));
    assertEquals(isValidHttpsUrl(u), false, JSON.stringify(u));
  }
  // The proof that this is a traversal for a JavaScript consumer.
  assertEquals(new URL('https://a.com/c/..\t/x.md').pathname, '/x.md');
  // A tag target is held to the same rule.
  assertEquals(validateContentRegisterPayload(tagPayload('posts/..\t/x.md')).valid, false);
});

Deno.test('isValidHttpsUrl refuses a raw control character anywhere', () => {
  for (const u of [
    'https://a.com/posts/hel\tlo.md',
    'https://a.com/posts/hello.md\n',
    'https://a.com/posts/hello.md?x=\r1',
    'https://a.c\tom/posts/hello.md',
    'https://a.com/posts/hel\x00lo.md',
    'https://a.com/posts/hel\x7flo.md',
  ]) {
    assertEquals(isValidHttpsUrl(u), false, JSON.stringify(u));
  }
});

// A reader that decodes twice sees '.', and a normalising reader folds a
// fullwidth dot or a dot leader to '.'. Both are refused.
Deno.test('double-encoded and fullwidth dot segments are refused', () => {
  for (const u of [
    'https://a.com/c/%252e%252e/x.md',
    'https://a.com/c/%252E%252E%252F.polis/x.md',
    'https://a.com/c/%25252e%25252e/x.md',
    'https://a.com/c/．．/x.md',
    'https://a.com/c/．/x.md',
    'https://a.com/c/%EF%BC%8E%EF%BC%8E/x.md',
    'https://a.com/c/．．／.polis/x.md',
    'https://a.com/c/‥/x.md',
  ]) {
    assertEquals(hasDotSegment(u), true, u);
    assertEquals(isValidHttpsUrl(u), false, u);
  }
  // Decoding and folding refuse only what becomes a dot segment.
  for (const u of [
    'https://a.com/posts/100%25-done.md',
    'https://a.com/posts/%252e%252e-notes.md',
    'https://a.com/posts/．config.md',
    'https://a.com/posts/caf%C3%A9.md',
    'https://a.com/posts/bad%FF%FE.md',
  ]) {
    assertEquals(isValidHttpsUrl(u), true, u);
  }
});

// A reader can chain the transforms: folding a fullwidth `％２ｅ` gives `%2e`,
// which a decoder then turns into '.', and decoding `%2%09e` gives a tab inside
// `%2e` that stripping removes. Decode, fold and strip repeat together until
// nothing changes, so a form needing any sequence of them is refused.
Deno.test('a dot segment that needs decode, fold and strip chained is refused', () => {
  const encoded = 'https://a.com/c/%EF%BC%85%EF%BC%92%EF%BD%85%EF%BC%85%EF%BC%92%EF%BD%85/x.md';
  assertEquals(decodeURIComponent(encoded), 'https://a.com/c/％２ｅ％２ｅ/x.md');
  for (const u of [
    'https://a.com/c/％２ｅ％２ｅ/x.md',
    encoded,
    'https://a.com/c/%2%09e%2%09e/x.md',
  ]) {
    assertEquals(hasDotSegment(u), true, u);
    assertEquals(isValidHttpsUrl(u), false, u);
  }
  assertEquals(validateContentRegisterPayload(tagPayload('a/.%2\te/b')).valid, false);
  // Names that go through the same passes without becoming a dot segment pass.
  for (const u of [
    'https://a.com/posts/％２ｅ-notes.md',
    'https://a.com/posts/%2%09e.md',
  ]) {
    assertEquals(isValidHttpsUrl(u), true, u);
  }
});

// Each layer of percent-encoding costs one pass. A string still changing when
// the bound is hit is refused rather than passed unexamined.
Deno.test('a string still changing at the pass bound is refused', () => {
  let seg = '%2e%2e';
  for (let n = 0; n < 20; n++) seg = encodeURIComponent(seg);
  const deep = 'https://a.com/c/' + seg + '/x.md';
  assertEquals(hasDotSegment(deep), true);
  assertEquals(isValidHttpsUrl(deep), false);
  // Twenty layers over an ordinary name is refused too: no legitimate URL is
  // encoded that deep.
  let name = 'a%25b';
  for (let n = 0; n < 20; n++) name = encodeURIComponent(name);
  assertEquals(hasDotSegment('https://a.com/c/' + name + '.md'), true);
});

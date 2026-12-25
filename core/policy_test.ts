/**
 * Policy engine tests — parity with Go implementation (polis's cli-go/pkg/policy/).
 *
 * Covers v2 grammar (bless / review verbs), layer-aware validation,
 * and legacy "emit pub.polis.comment.blessing" translation.
 */

import { assertEquals, assertNotEquals } from 'https://deno.land/std@0.220.0/assert/mod.ts';
import {
  parseRule,
  evaluate,
  evaluateAsync,
  parsePolicyFile,
  getDSDefaultPolicies,
  type Policy,
  type PolicyEvent,
  type EvalContext,
  type EvalResult,
} from './policy.ts';

// ============================================================================
// PARSING TESTS
// ============================================================================

Deno.test('parseRule: all keyword combos (v2 grammar)', () => {
  const tests: { rule: string; action: string; type: string; source: string }[] = [
    { rule: 'allow all from all', action: 'allow', type: 'all', source: 'all' },
    { rule: 'deny all from all', action: 'deny', type: 'all', source: 'all' },
    { rule: 'allow none from none', action: 'allow', type: 'none', source: 'none' },
    // v2 decision verbs
    { rule: 'bless pub.polis.comment from self', action: 'bless', type: 'pub.polis.comment', source: 'self' },
    { rule: 'bless pub.polis.comment from following', action: 'bless', type: 'pub.polis.comment', source: 'following' },
    { rule: 'bless pub.polis.comment from thread-blessed', action: 'bless', type: 'pub.polis.comment', source: 'thread-blessed' },
    { rule: 'review pub.polis.comment from all', action: 'review', type: 'pub.polis.comment', source: 'all' },
    { rule: 'deny pub.polis.comment from all', action: 'deny', type: 'pub.polis.comment', source: 'all' },
    // Layer 2 outbound (reserved — parseable)
    { rule: 'emit pub.polis.post from self', action: 'emit', type: 'pub.polis.post', source: 'self' },
    { rule: 'omit pub.polis.dm from all', action: 'omit', type: 'pub.polis.dm', source: 'all' },
    // DM inbound
    { rule: 'allow pub.polis.dm from followers', action: 'allow', type: 'pub.polis.dm', source: 'followers' },
  ];

  for (const tt of tests) {
    const p = parseRule(tt.rule);
    assertNotEquals(p, null, `expected valid parse for: ${tt.rule}`);
    assertEquals(p!.action, tt.action, `action for: ${tt.rule}`);
    assertEquals(p!.type, tt.type, `type for: ${tt.rule}`);
    assertEquals(p!.source, tt.source, `source for: ${tt.rule}`);
  }
});

Deno.test('parseRule: legacy emit pub.polis.comment.blessing translation', () => {
  // Historical DS-signed attestations contain the legacy form. The parser
  // translates them to the v2 equivalent at parse time so evaluation
  // produces the correct decision. The raw string is preserved by callers
  // (EvalResult.rule) for signature verification.
  const tests: { legacy: string; source: string }[] = [
    { legacy: 'emit pub.polis.comment.blessing from self', source: 'self' },
    { legacy: 'emit pub.polis.comment.blessing from following', source: 'following' },
    { legacy: 'emit pub.polis.comment.blessing from thread-blessed', source: 'thread-blessed' },
  ];
  for (const tt of tests) {
    const p = parseRule(tt.legacy);
    assertNotEquals(p, null, `legacy should parse: ${tt.legacy}`);
    assertEquals(p!.action, 'bless', `legacy action translated: ${tt.legacy}`);
    assertEquals(p!.type, 'pub.polis.comment', `legacy type translated: ${tt.legacy}`);
    assertEquals(p!.source, tt.source);
  }
});

Deno.test('parseRule: tenant-layer rejection', () => {
  // Type+verb combos that are not meaningful in tenant files.
  const rejected = [
    'allow pub.polis.comment from all',         // comments have no acceptance layer
    'allow pub.polis.comment from following',
    'bless pub.polis.post from self',           // bless is comment-only
    'review pub.polis.dm from all',             // review is comment-only
    'allow pub.polis.post from all',            // operator concern
    'allow pub.polis.follow from all',
  ];
  for (const rule of rejected) {
    assertEquals(parseRule(rule, 'tenant'), null, `should reject in tenant mode: ${rule}`);
    assertEquals(parseRule(rule), null, `default mode should be tenant: ${rule}`);
  }
});

Deno.test('parseRule: operator-layer acceptance', () => {
  const accepted = [
    'allow pub.polis.post from all',
    'allow pub.polis.comment from all',
    'allow pub.polis.follow from all',
    'allow pub.polis.site from all',
    'bless pub.polis.comment from following',
    'review pub.polis.comment from all',
  ];
  for (const rule of accepted) {
    assertNotEquals(parseRule(rule, 'operator'), null, `operator should accept: ${rule}`);
  }
});

Deno.test('parseRule: operator-layer rejects emit/omit', () => {
  // emit/omit belong to the tenant-outbound layer, not operator.
  assertEquals(parseRule('emit pub.polis.post from self', 'operator'), null);
  assertEquals(parseRule('omit pub.polis.dm from all', 'operator'), null);
});

Deno.test('parseRule: optional clauses', () => {
  const p1 = parseRule('deny all from all at evil.corp');
  assertEquals(p1?.domain, 'evil.corp');
  assertEquals(p1?.target, undefined);

  const p2 = parseRule('deny pub.polis.comment from all on posts/draft.md');
  assertEquals(p2?.target, 'posts/draft.md');
  assertEquals(p2?.domain, undefined);

  const p3 = parseRule('bless pub.polis.comment from following at friend.com on posts/hello.md');
  assertEquals(p3?.domain, 'friend.com');
  assertEquals(p3?.target, 'posts/hello.md');
});

Deno.test('parseRule: invalid rules return null', () => {
  const invalids = [
    '',
    'allow',
    'allow all',
    'allow all from',
    'invalid all from all',
    'grant all from all',
    'allow all to all',
    'allow all from nobody',
    'allow all from all at',
    'allow all from all on',
    'allow all from all bogus extra',
    'allow badtype from all',
  ];

  for (const rule of invalids) {
    assertEquals(parseRule(rule), null, `expected null for: "${rule}"`);
  }
});

Deno.test('parseRule: round-trip for canonical v2 forms', () => {
  // Legacy emit pub.polis.comment.blessing is intentionally excluded because
  // the parser translates it (see parseRule: legacy translation test).
  const rules = [
    'bless pub.polis.comment from self',
    'bless pub.polis.comment from following',
    'bless pub.polis.comment from thread-blessed',
    'review pub.polis.comment from all',
    'emit pub.polis.post from self',
    'omit pub.polis.dm from all',
    'allow pub.polis.dm from following',
    'deny pub.polis.dm from all',
    'bless pub.polis.comment from following at friend.com on posts/hello.md',
  ];

  for (const rule of rules) {
    const p = parseRule(rule);
    assertNotEquals(p, null);
    let reconstructed = `${p!.action} ${p!.type} from ${p!.source}`;
    if (p!.domain) reconstructed += ` at ${p!.domain}`;
    if (p!.target) reconstructed += ` on ${p!.target}`;
    assertEquals(reconstructed, rule, `round-trip: ${rule}`);
  }
});

// ============================================================================
// EVALUATION TESTS (sync)
// ============================================================================

Deno.test('evaluate: first match wins', () => {
  const policies: Policy[] = [
    { active: true, policy: 'bless pub.polis.comment from following' },
    { active: true, policy: 'deny pub.polis.comment from all' },
  ];

  const ctx: EvalContext = { followingDomains: new Set(['alice.com']) };

  // Followed -> bless
  const r1 = evaluate(policies, { type: 'pub.polis.comment.published', actorDomain: 'alice.com' }, ctx);
  assertEquals(r1.decision, 'bless');
  assertEquals(r1.matched, true);

  // Stranger -> deny
  const r2 = evaluate(policies, { type: 'pub.polis.comment.published', actorDomain: 'stranger.com' }, ctx);
  assertEquals(r2.decision, 'deny');
  assertEquals(r2.matched, true);
});

Deno.test('evaluate: default allow on no match', () => {
  const policies: Policy[] = [
    { active: true, policy: 'deny all from all at evil.corp' },
  ];

  const r = evaluate(policies, { type: 'pub.polis.comment.published', actorDomain: 'good.com' }, {});
  assertEquals(r.decision, 'allow');
  assertEquals(r.matched, false);
  assertEquals(r.ruleIdx, -1);
});

Deno.test('evaluate: inactive rules skipped', () => {
  const policies: Policy[] = [
    { active: false, policy: 'deny all from all' },
    { active: true, policy: 'allow all from all' },
  ];

  const r = evaluate(policies, { type: 'pub.polis.comment.published', actorDomain: 'any.com' }, {});
  assertEquals(r.decision, 'allow');
  assertEquals(r.ruleIdx, 1);
});

Deno.test('evaluate: bless decision from self', () => {
  const policies: Policy[] = [
    { active: true, policy: 'bless pub.polis.comment from self' },
  ];

  const ctx: EvalContext = { myDomain: 'mysite.com' };

  const r = evaluate(policies, { type: 'pub.polis.comment', actorDomain: 'mysite.com' }, ctx);
  assertEquals(r.decision, 'bless');
  assertEquals(r.matched, true);

  // Non-self -> no match
  const r2 = evaluate(policies, { type: 'pub.polis.comment', actorDomain: 'other.com' }, ctx);
  assertEquals(r2.decision, 'allow');
  assertEquals(r2.matched, false);
});

Deno.test('evaluate: review decision as explicit pending', () => {
  const policies: Policy[] = [
    { active: true, policy: 'bless pub.polis.comment from following' },
    { active: true, policy: 'review pub.polis.comment from all' },
  ];

  const ctx: EvalContext = { followingDomains: new Set(['alice.com']) };

  // Following -> bless
  assertEquals(evaluate(policies, { type: 'pub.polis.comment', actorDomain: 'alice.com' }, ctx).decision, 'bless');
  // Stranger -> review (explicit pending via terminal catch-all)
  assertEquals(evaluate(policies, { type: 'pub.polis.comment', actorDomain: 'stranger.com' }, ctx).decision, 'review');
});

Deno.test('evaluate: legacy emit pub.polis.comment.blessing evaluates as bless', () => {
  // Historical DS-signed attestation strings should still match under v2.
  const policies: Policy[] = [
    { active: true, policy: 'emit pub.polis.comment.blessing from self' },
  ];
  const ctx: EvalContext = { myDomain: 'mysite.com' };

  const r = evaluate(policies, { type: 'pub.polis.comment', actorDomain: 'mysite.com' }, ctx);
  assertEquals(r.decision, 'bless', 'legacy rule should evaluate as bless');
  assertEquals(r.rule, 'emit pub.polis.comment.blessing from self', 'raw rule string preserved for signatures');
});

Deno.test('evaluate: mixed verbs first match wins', () => {
  const policies: Policy[] = [
    { active: true, policy: 'bless pub.polis.comment from self' },
    { active: true, policy: 'bless pub.polis.comment from following' },
    { active: true, policy: 'deny pub.polis.comment from all' },
  ];

  const ctx: EvalContext = {
    myDomain: 'mysite.com',
    followingDomains: new Set(['alice.com']),
  };

  assertEquals(evaluate(policies, { type: 'pub.polis.comment', actorDomain: 'mysite.com' }, ctx).decision, 'bless');
  assertEquals(evaluate(policies, { type: 'pub.polis.comment', actorDomain: 'alice.com' }, ctx).decision, 'bless');
  assertEquals(evaluate(policies, { type: 'pub.polis.comment', actorDomain: 'stranger.com' }, ctx).decision, 'deny');
});

Deno.test('evaluate: domain qualifier', () => {
  const policies: Policy[] = [
    { active: true, policy: 'deny all from all at spam.com' },
  ];

  assertEquals(evaluate(policies, { type: 'pub.polis.follow.announced', actorDomain: 'spam.com' }, {}).decision, 'deny');
  assertEquals(evaluate(policies, { type: 'pub.polis.follow.announced', actorDomain: 'good.com' }, {}).decision, 'allow');
});

Deno.test('evaluate: type prefix matching with dot boundary', () => {
  const policies: Policy[] = [
    { active: true, policy: 'deny pub.polis.comment from all' },
  ];

  // Prefix match
  assertEquals(evaluate(policies, { type: 'pub.polis.comment.published', actorDomain: 'x.com' }, {}).decision, 'deny');
  assertEquals(evaluate(policies, { type: 'pub.polis.comment.blessing.requested', actorDomain: 'x.com' }, {}).decision, 'deny');

  // No dot boundary match
  assertEquals(evaluate(policies, { type: 'pub.polis.com.other', actorDomain: 'x.com' }, {}).decision, 'allow');
});

Deno.test('evaluate: thread-blessed returns false in sync mode', () => {
  const policies: Policy[] = [
    { active: true, policy: 'bless pub.polis.comment from thread-blessed' },
  ];

  // sync eval → thread-blessed skipped → no match → default allow
  const r = evaluate(policies, { type: 'pub.polis.comment', actorDomain: 'alice.com' }, {});
  assertEquals(r.decision, 'allow');
  assertEquals(r.matched, false);
});

Deno.test('evaluate: EvalResult includes rule and index', () => {
  const policies: Policy[] = [
    { active: true, policy: 'bless pub.polis.comment from self' },
    { active: true, policy: 'bless pub.polis.comment from following' },
  ];

  const ctx: EvalContext = { myDomain: 'mysite.com', followingDomains: new Set(['alice.com']) };

  const r1 = evaluate(policies, { type: 'pub.polis.comment', actorDomain: 'mysite.com' }, ctx);
  assertEquals(r1.rule, 'bless pub.polis.comment from self');
  assertEquals(r1.ruleIdx, 0);

  const r2 = evaluate(policies, { type: 'pub.polis.comment', actorDomain: 'alice.com' }, ctx);
  assertEquals(r2.rule, 'bless pub.polis.comment from following');
  assertEquals(r2.ruleIdx, 1);
});

// ============================================================================
// ASYNC EVALUATION TESTS
// ============================================================================

Deno.test('evaluateAsync: thread-blessed resolution', async () => {
  const policies: Policy[] = [
    { active: true, policy: 'bless pub.polis.comment from self' },
    { active: true, policy: 'bless pub.polis.comment from thread-blessed' },
  ];

  const ctx: EvalContext = {
    myDomain: 'mysite.com',
    isThreadBlessed: async (domain: string) => domain === 'bob.com',
  };

  // Self -> bless (sync, before thread-blessed check)
  const r1 = await evaluateAsync(policies, { type: 'pub.polis.comment', actorDomain: 'mysite.com' }, ctx);
  assertEquals(r1.decision, 'bless');

  // bob.com -> thread-blessed -> bless
  const r2 = await evaluateAsync(policies, { type: 'pub.polis.comment', actorDomain: 'bob.com' }, ctx);
  assertEquals(r2.decision, 'bless');
  assertEquals(r2.matched, true);

  // stranger.com -> no match
  const r3 = await evaluateAsync(policies, { type: 'pub.polis.comment', actorDomain: 'stranger.com' }, ctx);
  assertEquals(r3.decision, 'allow');
  assertEquals(r3.matched, false);
});

// ============================================================================
// POLICY FILE PARSING TESTS
// ============================================================================

Deno.test('parsePolicyFile: valid JSONL', () => {
  const content = `{"active":true,"policy":"allow all from all"}
{"active":false,"policy":"deny all from none"}
`;
  const policies = parsePolicyFile(content);
  assertEquals(policies.length, 2);
  assertEquals(policies[0].active, true);
  assertEquals(policies[0].policy, 'allow all from all');
  assertEquals(policies[1].active, false);
});

Deno.test('parsePolicyFile: skips malformed lines and version headers', () => {
  const content = `{"version":2,"generator":"polis-cli-go/0.63.0"}
{"active":true,"policy":"allow all from all"}
not valid json
{"active":true,"policy":"deny all from none"}
`;
  const policies = parsePolicyFile(content);
  assertEquals(policies.length, 2); // version header and malformed skipped
});

Deno.test('parsePolicyFile: empty content', () => {
  assertEquals(parsePolicyFile('').length, 0);
  assertEquals(parsePolicyFile('\n\n').length, 0);
});

// ============================================================================
// DS DEFAULT POLICIES
// ============================================================================

Deno.test('getDSDefaultPolicies: the seeded allows, the inert bless rows and the listing catch-all, last', () => {
  const rules = getDSDefaultPolicies().map(p => p.policy);
  // 4 Layer 3 ingestion allows + 3 bless rows that parse and are never applied
  // + the listing catch-all (list by default), kept last.
  assertEquals(rules.length, 8);
  assertEquals(rules.at(-1), 'allow pub.polis.listing from all');
  for (const t of ['post', 'comment', 'follow', 'site']) {
    assertEquals(rules.includes(`allow pub.polis.${t} from all`), true, t);
  }
  assertEquals(rules.filter(r => r.startsWith('bless pub.polis.comment from ')).length, 3);
  for (const r of rules) {
    assertNotEquals(parseRule(r, 'operator'), null, `failed to parse: ${r}`);
    assertEquals(r.startsWith('emit pub.polis.comment.blessing'), false, `v1 rule leaked into v2 defaults: ${r}`);
  }
});

// ============================================================================
// SPEC EXAMPLES (parity with Go tests)
// ============================================================================

Deno.test('spec: domain blocklist', () => {
  const policies: Policy[] = [
    { active: true, policy: 'deny all from all at evil.corp' },
  ];

  assertEquals(evaluate(policies, { type: 'pub.polis.follow.announced', actorDomain: 'evil.corp' }, {}).decision, 'deny');
  assertEquals(evaluate(policies, { type: 'pub.polis.follow.announced', actorDomain: 'good.com' }, {}).decision, 'allow');
});

Deno.test('spec: comments from following only (v2)', () => {
  const policies: Policy[] = [
    { active: true, policy: 'bless pub.polis.comment from following' },
    { active: true, policy: 'deny pub.polis.comment from all' },
  ];

  const ctx: EvalContext = { followingDomains: new Set(['friend.com']) };

  assertEquals(evaluate(policies, { type: 'pub.polis.comment', actorDomain: 'friend.com' }, ctx).decision, 'bless');
  assertEquals(evaluate(policies, { type: 'pub.polis.comment', actorDomain: 'stranger.com' }, ctx).decision, 'deny');
  assertEquals(evaluate(policies, { type: 'pub.polis.follow.announced', actorDomain: 'stranger.com' }, ctx).decision, 'allow');
});

Deno.test('spec: blessing auto-decision with v2 bless', () => {
  const policies: Policy[] = [
    { active: true, policy: 'bless pub.polis.comment from self' },
    { active: true, policy: 'bless pub.polis.comment from following' },
  ];

  const ctx: EvalContext = {
    myDomain: 'mysite.com',
    followingDomains: new Set(['alice.com']),
  };

  // Self -> bless
  const r1 = evaluate(policies, { type: 'pub.polis.comment', actorDomain: 'mysite.com' }, ctx);
  assertEquals(r1.decision, 'bless');
  assertEquals(r1.matched, true);

  // Following -> bless
  const r2 = evaluate(policies, { type: 'pub.polis.comment', actorDomain: 'alice.com' }, ctx);
  assertEquals(r2.decision, 'bless');

  // Stranger -> no match (pending, default allow decision sentinel)
  const r3 = evaluate(policies, { type: 'pub.polis.comment', actorDomain: 'stranger.com' }, ctx);
  assertEquals(r3.decision, 'allow');
  assertEquals(r3.matched, false);
});

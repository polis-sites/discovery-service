/**
 * The DS's default operator rules have one declaration
 * (DS_DEFAULT_OPERATOR_RULES in policy.ts). The in-memory fallback is built
 * from it; the table seed is SQL, which cannot import it, so this test reads
 * the seed out of schema/postgres.sql and holds the two equal.
 *
 *   deno test --allow-read core/default_policies_test.ts
 */

import { assertEquals, assertNotEquals } from 'https://deno.land/std@0.224.0/assert/mod.ts';

import { DS_DEFAULT_OPERATOR_RULES, getDSDefaultPolicies, parseRule } from './policy.ts';

const SCHEMA = new URL('../schema/postgres.sql', import.meta.url).pathname;

/** The rule strings of the INSERT INTO ds_operator_policies seed, in order. */
function schemaSeed(sql: string): string[] {
  const m = /INSERT INTO ds_operator_policies \(active, policy\)\s*SELECT true, unnest\(ARRAY\[([\s\S]*?)\]\)/.exec(sql);
  if (!m) throw new Error('the ds_operator_policies seed was not found in schema/postgres.sql');
  return [...m[1].matchAll(/'([^']*)'/g)].map((x) => x[1]);
}

Deno.test('DS defaults - the schema seed is exactly the declared defaults, in order', async () => {
  assertEquals(schemaSeed(await Deno.readTextFile(SCHEMA)), [...DS_DEFAULT_OPERATOR_RULES]);
});

Deno.test('DS defaults - the in-memory fallback is exactly the declared defaults, in order, all active', () => {
  const fallback = getDSDefaultPolicies();
  assertEquals(fallback.map((p) => p.policy), [...DS_DEFAULT_OPERATOR_RULES]);
  assertEquals(fallback.every((p) => p.active), true);
});

Deno.test('DS defaults - every declared rule parses with the operator parser', () => {
  for (const rule of DS_DEFAULT_OPERATOR_RULES) {
    assertNotEquals(parseRule(rule, 'operator'), null, rule);
  }
});

Deno.test('DS defaults - there is no second copy: default-policies.jsonl is gone', async () => {
  const gone = await Deno.stat(new URL('./default-policies.jsonl', import.meta.url)).then(() => false, () => true);
  assertEquals(gone, true);
});

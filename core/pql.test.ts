// Golden-driven test for the DS PQL parser. Run with:
//   deno test core/pql.test.ts
//
// Reads the SAME canonical corpus the Go and JS parsers assert against
// (https://github.com/polis-sites/polis/blob/main/docs/general/reference/pql-golden.jsonl) + vocabulary (https://github.com/polis-sites/polis/blob/main/docs/general/reference/pql-vocabulary.json),
// so a grammar drift in any one language fails its golden test. No external
// imports (offline-safe) — plain assertions.

import {
  composePQL,
  composePQLPath,
  explainPQL,
  FIRST_PERSON_SCOPES,
  parsePQL,
  parsePQLPathWithReason,
  parsePQLWithReason,
  sentenceOfPath,
} from "./pql.ts";

function assert(cond: unknown, msg: string): asserts cond {
  if (!cond) throw new Error(msg);
}

function readText(rel: string): string {
  return Deno.readTextFileSync(new URL(rel, import.meta.url));
}

interface GoldenExpected {
  qualifier: string;
  type: string;
  relation: string;
  scope: string;
  modifier: string | null;
}
interface GoldenLine {
  sentence: string;
  url?: string;
  defaultScope?: string;
  expected: GoldenExpected | null;
  notes?: string;
}

Deno.test("golden corpus parse + round-trip", () => {
  const text = readText("../contract/pql-golden.jsonl");
  let checked = 0;
  text.split("\n").forEach((raw, idx) => {
    const line = raw.trim();
    if (!line) return;
    const gl: GoldenLine = JSON.parse(line);
    const got = parsePQL(gl.sentence, gl.defaultScope);
    checked++;
    const where = `line ${idx + 1} ${JSON.stringify(gl.sentence)}`;

    if (gl.expected === null) {
      assert(got === null, `${where}: expected null, got ${JSON.stringify(got)}`);
      return;
    }

    assert(got !== null, `${where}: expected a filter, got null`);
    const wantMod = gl.expected.modifier ?? "";
    assert(
      got!.qualifier === gl.expected.qualifier &&
        got!.type === gl.expected.type &&
        got!.relation === gl.expected.relation &&
        got!.scope === gl.expected.scope &&
        got!.modifier === wantMod,
      `${where}: got ${JSON.stringify(got)}`,
    );

    if (gl.url) {
      const composed = composePQLPath(got!, gl.defaultScope)!;
      assert(composed === gl.url, `${where}: compose round-trip got ${composed}, want ${gl.url}`);
    }
  });
  assert(checked > 0, "golden corpus was empty");
});

Deno.test("vocabulary agreement (behavioral)", () => {
  const vocab = JSON.parse(readText("../contract/pql-vocabulary.json"));

  // Type aliases: each maps to its internal value.
  for (const [alias, internal] of Object.entries(vocab.types as Record<string, string>)) {
    const f = parsePQL(`all ${alias} from all polis`);
    assert(f !== null && f.type === internal, `type alias ${alias} -> ${f?.type}, want ${internal}`);
  }

  // Scope atoms: each parses to its internal value.
  for (const atom of vocab.scope_atoms as { tokens: string[]; value: string }[]) {
    const f = parsePQL(`all posts from ${atom.tokens.join(" ")}`);
    assert(f !== null && f.scope === atom.value, `scope ${atom.tokens.join(" ")} -> ${f?.scope}, want ${atom.value}`);
  }

  // Relations + first-person set match the JSON.
  for (const r of vocab.relations as string[]) {
    // "on" takes a post address, every other relation a handle.
    const scope = r === "on" ? "https://alice.polis.pub/posts/20261113/hello.html" : "alice.polis.pub";
    const f = parsePQL(`all comments ${r} ${scope}`);
    assert(f !== null && f.relation === r, `relation ${r} not parsed`);
  }

  // Adjectives: each sets the modifier, between the qualifier and the type.
  for (const adj of (vocab.adjectives ?? []) as { tokens: string[]; value: string }[]) {
    const f = parsePQL(`all ${adj.tokens.join(" ")} comments from all polis`);
    assert(f !== null && f.modifier === adj.value, `adjective ${adj.tokens.join(" ")} -> ${f?.modifier}, want ${adj.value}`);
  }
  const jsonFP = new Set(vocab.first_person_scopes as string[]);
  assert(jsonFP.size === FIRST_PERSON_SCOPES.size, "first-person scope count mismatch");
  for (const s of jsonFP) assert(FIRST_PERSON_SCOPES.has(s), `first-person ${s} missing from TS`);
});

// ⭐ A sentence that does not parse is answered with why, in the Go parser's
// own words (polis's cli-go/pkg/pql: its parse errors and Explain), so a site and the
// discovery service answer one mistake alike. A reason quotes only the
// caller's own tokens.
Deno.test("a malformed sentence says why, as a site does", () => {
  const cases: [string, string][] = [
    ["all", "sentence too short"],
    ["some posts from all polis", 'unknown qualifier "some"'],
    ["all blessed", "sentence too short"],
    ["all pots from all polis", 'unknown type "pots"'],
    ["all posts frm all polis by date", 'invalid modifier at "frm"'],
    ["all posts from <script>", 'invalid scope at "<script>"'],
    ["all posts from", "a scope is missing"],
    ["all comments on http://x.example/p", "'on' needs a post address (an https URL)"],
    ["all blessed comments from all polis by date", "an adjective and a modifier cannot both be used"],
    ["all posts from all polis by", 'invalid modifier at "by"'],
  ];
  for (const [sentence, want] of cases) {
    const got = parsePQLWithReason(sentence, "all-polis");
    assert(got.error === want, `${sentence}: reason ${JSON.stringify(got.error)}, want ${JSON.stringify(want)}`);
    assert(parsePQL(sentence, "all-polis") === null, `${sentence}: parsePQL accepted it`);
  }
  assert(parsePQLWithReason("all posts", undefined).error === "expected 'from', 'about' or 'on'", "no default scope");
  const ok = parsePQLWithReason("all posts from all polis by date", "all-polis");
  assert(ok.filter?.scope === "all-polis" && ok.error === undefined, "a good sentence parses");
});

Deno.test("'<type> and <type>' is pointed at activity", () => {
  const sentence = "all posts and comments from all polis";
  const got = parsePQLWithReason(sentence, "all-polis");
  const msg = explainPQL(sentence, got.error);
  assert(
    msg === 'invalid PQL sentence: invalid modifier at "and". One type per sentence; activity covers posts and comments together.',
    msg,
  );
  assert(explainPQL("all pots from me", 'unknown type "pots"') === 'invalid PQL sentence: unknown type "pots"', "no hint");
});

Deno.test("a /pql/ path's reason", () => {
  assert(sentenceOfPath("/pql/all+posts+frm+me") === "all posts frm me", "sentence of path");
  assert(parsePQLPathWithReason("/pql/all+pots+from+all+polis").error === 'unknown type "pots"', "path reason");
  assert(parsePQLPathWithReason("/elsewhere").error === "not a /pql/ path", "not a path");
  assert(parsePQLPathWithReason("/pql/%E0%A4%A").error === "not a /pql/ path", "bad escape");
});

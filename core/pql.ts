// =============================================================================
// PQL, polis's query language: the parser this service uses
// =============================================================================
// A PQL sentence is also a URL (/pql/all+posts+by+date). This walks one word by
// word and produces a Filter, which the stream handler maps to StreamQueryFilters
// (see pqlToStreamQueryFilters in handlers/stream.ts).
//
// The canonical vocabulary lives in https://github.com/polis-sites/polis/blob/main/docs/general/reference/pql-vocabulary.json; the
// cross-language contract is https://github.com/polis-sites/polis/blob/main/docs/general/reference/pql-golden.jsonl. Both parsers
// (Go/TS) assert against that golden corpus so the grammar can never drift.
// The tables below are a hand-mirror of the JSON — pql.test.ts asserts they
// match it.
//
// Where the rest of it is:
//   spec      — https://github.com/polis-sites/polis/blob/main/docs/general/reference/pql.md
//   vocab     — https://github.com/polis-sites/polis/blob/main/docs/general/reference/pql-vocabulary.json (canonical) + pql-golden.jsonl
//   Go parser — polis's cli-go/pkg/pql/pql.go (the site's: /pql/<sentence>, /v1/query)
//   TS parser — this file
//
// Grammar: qualifier type relation scope [modifier]
//   relation := "from" (actor) | "about" (involved/target)
//   type     := alias | <fully-qualified event type>
// Type-conditional + scope-resolution rules are NOT enforced here — the parser
// is liberal; the DS dispatcher narrows (e.g. rejects first-person scopes).
// =============================================================================

export interface Filter {
  qualifier: string; // "all" | "new"
  type: string; // internal alias (posts|comments|profiles|dms|drafts|activity) OR a fully-qualified event type
  relation: string; // "from" (actor) | "about" (involved/target) | "on" (replies to a post)
  scope: string; // me|my-network|my-mutuals|all-polis|@handle|@handle:network
  modifier: string; // by-date|by-name|by-activity|with-comments|to-bless|blessed|"" (none)
}

const QUALIFIERS = new Set(["all", "new"]);
// "on" = the replies to one post, whose https address is the scope, kept as
// written (scheme and host lowercased). Only a site's own surface serves it;
// the discovery service parses it so the grammar is one, and declines to
// serve it.
const RELATIONS = new Set(["from", "about", "on"]);

// The scope of "on": https, and none of + ? # or spaces, which would break the
// sentence's URL form.
const POST_ADDRESS_PATTERN = /^https:\/\/[A-Za-z0-9.-]+(\/[^\s+?#]*)?$/;

const TYPE_TO_INTERNAL: Record<string, string> = {
  posts: "posts",
  comments: "comments",
  profiles: "profiles",
  messages: "dms",
  drafts: "drafts",
  activity: "activity",
};
const INTERNAL_TO_TYPE: Record<string, string> = Object.fromEntries(
  Object.entries(TYPE_TO_INTERNAL).map(([tok, val]) => [val, tok]),
);

interface ScopeAtom {
  tokens: string[];
  value: string;
}
const SCOPE_ATOMS: ScopeAtom[] = [
  { tokens: ["me"], value: "me" },
  { tokens: ["my", "network"], value: "my-network" },
  { tokens: ["my", "mutuals"], value: "my-mutuals" },
  { tokens: ["all", "polis"], value: "all-polis" },
];

const MODIFIER_CLAUSES: ScopeAtom[] = [
  { tokens: ["by", "date"], value: "by-date" },
  { tokens: ["by", "name"], value: "by-name" },
  { tokens: ["by", "activity"], value: "by-activity" },
  { tokens: ["with", "comments"], value: "with-comments" },
  { tokens: ["to", "bless"], value: "to-bless" },
];

// Adjectives go between the qualifier and the type ("all blessed comments")
// and set the modifier, so a sentence has one or the other, never both.
const ADJECTIVES: ScopeAtom[] = [
  { tokens: ["blessed"], value: "blessed" },
];

function normalizePostAddress(addr: string): string {
  const rest = addr.replace(/^https:\/\//i, "");
  const slash = rest.indexOf("/");
  const host = slash >= 0 ? rest.slice(0, slash) : rest;
  const path = slash >= 0 ? rest.slice(slash) : "";
  return "https://" + host.toLowerCase() + path;
}

const HANDLE_PATTERN =
  /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/i;
const EVENT_TYPE_PATTERN = /^pub\.polis\.[a-z]+(\.[a-z]+)+$/;

/** Owner-relative scopes that the DS does NOT resolve (the webapp/auth API does). */
export const FIRST_PERSON_SCOPES = new Set(["me", "my-network", "my-mutuals"]);

export function isFirstPerson(scope: string): boolean {
  return FIRST_PERSON_SCOPES.has(scope);
}

export function isFQEventType(type: string): boolean {
  return !Object.prototype.hasOwnProperty.call(INTERNAL_TO_TYPE, type) &&
    EVENT_TYPE_PATTERN.test(type);
}

function resolveType(token: string): string | null {
  if (Object.prototype.hasOwnProperty.call(TYPE_TO_INTERNAL, token)) {
    return TYPE_TO_INTERNAL[token];
  }
  if (EVENT_TYPE_PATTERN.test(token)) return token;
  return null;
}

function typeTokenFor(type: string): string | null {
  if (Object.prototype.hasOwnProperty.call(INTERNAL_TO_TYPE, type)) {
    return INTERNAL_TO_TYPE[type];
  }
  if (EVENT_TYPE_PATTERN.test(type)) return type;
  return null;
}

function matchSequence(tokens: string[], start: number, seq: string[]): boolean {
  if (start + seq.length > tokens.length) return false;
  for (let i = 0; i < seq.length; i++) {
    if (tokens[start + i] !== seq[i]) return false;
  }
  return true;
}

function matchScope(
  tokens: string[],
  start: number,
): { value: string; consumed: number } | null {
  for (const atom of SCOPE_ATOMS) {
    if (matchSequence(tokens, start, atom.tokens)) {
      return { value: atom.value, consumed: atom.tokens.length };
    }
  }
  // Possessive-network form: `<handle>'s network` -> @<handle>:network.
  if (start + 1 < tokens.length && tokens[start + 1] === "network") {
    const pos = tokens[start];
    if (pos.endsWith("'s")) {
      const bare = pos.slice(0, -2);
      if (HANDLE_PATTERN.test(bare)) {
        return { value: "@" + bare + ":network", consumed: 2 };
      }
    }
  }
  // Bare handle -> @<handle>.
  if (start < tokens.length && HANDLE_PATTERN.test(tokens[start])) {
    return { value: "@" + tokens[start], consumed: 1 };
  }
  return null;
}

function matchModifier(
  tokens: string[],
  start: number,
): { value: string; consumed: number } | null {
  for (const clause of MODIFIER_CLAUSES) {
    if (matchSequence(tokens, start, clause.tokens)) {
      return { value: clause.value, consumed: clause.tokens.length };
    }
  }
  return null;
}

/** The result of parsing: a Filter, or why the sentence is not one. */
export type PQLParse = { filter: Filter; error?: undefined } | { filter?: undefined; error: string };

/**
 * parsePQLWithReason is parsePQL saying why a sentence does not parse, in the
 * same words the Go parser uses (polis's cli-go/pkg/pql), so a site and the DS answer
 * one mistake alike. A reason quotes only the caller's own tokens.
 */
export function parsePQLWithReason(sentence: string, defaultScope?: string): PQLParse {
  const fail = (error: string): PQLParse => ({ error });
  if (typeof sentence !== "string") return fail("sentence too short");
  // The original tokens are kept for a post address, whose path is
  // case-sensitive; everything else matches lowercased.
  const original = sentence.trim().split(/\s+/).filter(Boolean);
  const tokens = sentence.trim().toLowerCase().split(/\s+/).filter(Boolean);
  if (tokens.length < 2) return fail("sentence too short");

  let i = 0;
  const qualifier = tokens[i++];
  if (!QUALIFIERS.has(qualifier)) return fail(`unknown qualifier ${JSON.stringify(qualifier)}`);

  let modifier = "";
  for (const adj of ADJECTIVES) {
    if (adj.tokens.every((t, k) => tokens[i + k] === t)) {
      modifier = adj.value;
      i += adj.tokens.length;
    }
  }
  if (i >= tokens.length) return fail("sentence too short");

  const typeToken = tokens[i++];
  const type = resolveType(typeToken);
  if (type === null) return fail(`unknown type ${JSON.stringify(typeToken)}`);

  let relation = "from";
  let scope: string;
  if (i < tokens.length && tokens[i] === "on") {
    relation = "on";
    i++;
    if (i >= original.length || !POST_ADDRESS_PATTERN.test(original[i])) {
      return fail("'on' needs a post address (an https URL)");
    }
    scope = normalizePostAddress(original[i]);
    i++;
  } else if (i < tokens.length && RELATIONS.has(tokens[i])) {
    relation = tokens[i++];
    const sc = matchScope(tokens, i);
    if (!sc) {
      return fail(i < tokens.length ? `invalid scope at ${JSON.stringify(tokens[i])}` : "a scope is missing");
    }
    scope = sc.value;
    i += sc.consumed;
  } else if (defaultScope) {
    scope = defaultScope;
  } else {
    return fail("expected 'from', 'about' or 'on'");
  }

  if (i < tokens.length) {
    if (modifier) return fail("an adjective and a modifier cannot both be used");
    const mod = matchModifier(tokens, i);
    if (!mod) return fail(`invalid modifier at ${JSON.stringify(tokens[i])}`);
    modifier = mod.value;
    i += mod.consumed;
  }
  if (i !== tokens.length) return fail("unconsumed trailing tokens");

  return { filter: { qualifier, type, relation, scope, modifier } };
}

/**
 * parsePQL turns a PQL sentence into a Filter, or null if malformed. When
 * defaultScope is provided (on a site, that site's own domain; the DS
 * passes a placeholder), an omitted from/about clause defaults to
 * { relation: "from", scope: defaultScope }.
 */
export function parsePQL(sentence: string, defaultScope?: string): Filter | null {
  return parsePQLWithReason(sentence, defaultScope).filter ?? null;
}

/** sentenceOfPath is the sentence a /pql/<sentence> path carries ("+" read as spaces), or null. */
export function sentenceOfPath(path: string): string | null {
  const m = path.match(/(?:^|\/)(?:_\/)?pql\/(.+?)\/?$/);
  if (!m) return null;
  try {
    return decodeURIComponent(m[1]).replace(/\+/g, " ");
  } catch {
    return null;
  }
}

/** parsePQLPathWithReason is parsePQLPath saying why a path's sentence does not parse. */
export function parsePQLPathWithReason(path: string, defaultScope?: string): PQLParse {
  const sentence = sentenceOfPath(path);
  if (sentence === null) return { error: "not a /pql/ path" };
  return parsePQLWithReason(sentence, defaultScope);
}

/** parsePQLPath extracts a Filter from a /pql/<sentence> path (tokens joined by +). */
export function parsePQLPath(path: string, defaultScope?: string): Filter | null {
  return parsePQLPathWithReason(path, defaultScope).filter ?? null;
}

// ONE_TYPE_RULE is the limit an AI most often walks into: it writes English
// ("posts and comments"), and a sentence has one type. The Go parser's words.
export const ONE_TYPE_RULE = "One type per sentence; activity covers posts and comments together.";

/**
 * explainPQL is the answer to a sentence that does not parse: the reason, and
 * for "<type> and <type>" the pointer to activity. The same text as the Go
 * parser's Explain, so a site and the DS answer alike.
 */
export function explainPQL(sentence: string, reason?: string): string {
  let msg = "invalid PQL sentence";
  if (reason) msg += ": " + reason;
  const tokens = sentence.toLowerCase().split(/\s+/).filter(Boolean);
  for (let i = 0; i + 1 < tokens.length; i++) {
    if (Object.prototype.hasOwnProperty.call(TYPE_TO_INTERNAL, tokens[i]) && tokens[i + 1] === "and") {
      return msg + ". " + ONE_TYPE_RULE;
    }
  }
  return msg;
}

function scopeToTokens(scope: string): string[] | null {
  if (POST_ADDRESS_PATTERN.test(scope)) return [scope];
  for (const atom of SCOPE_ATOMS) {
    if (atom.value === scope) return atom.tokens.slice();
  }
  if (scope.startsWith("@") && scope.endsWith(":network")) {
    const bare = scope.slice(1, -":network".length);
    return HANDLE_PATTERN.test(bare) ? [bare + "'s", "network"] : null;
  }
  if (scope.startsWith("@")) {
    const bare = scope.slice(1);
    return HANDLE_PATTERN.test(bare) ? [bare] : null;
  }
  return null;
}

function modifierToTokens(modifier: string): string[] | null {
  for (const clause of MODIFIER_CLAUSES) {
    if (clause.value === modifier) return clause.tokens.slice();
  }
  return null;
}

/**
 * composePQL is the inverse of parsePQL. When defaultScope is provided and the
 * filter is the site's own default (relation=from, scope=defaultScope), the
 * relation+scope clause is omitted. Returns null for an invalid filter.
 */
export function composePQL(f: Filter, defaultScope?: string): string | null {
  if (!f) return null;
  const qualifier = f.qualifier || "all";
  if (!QUALIFIERS.has(qualifier)) return null;

  const typeToken = typeTokenFor(f.type);
  if (!typeToken) return null;

  const relation = f.relation || "from";
  if (!RELATIONS.has(relation)) return null;

  const adjective = ADJECTIVES.find((a) => a.value === f.modifier);
  const modTokens = f.modifier && !adjective ? modifierToTokens(f.modifier) : [];
  if (f.modifier && !adjective && (modTokens === null || modTokens.length === 0)) return null;
  const head = [qualifier, ...(adjective ? adjective.tokens : []), typeToken];

  if (defaultScope && relation === "from" && f.scope === defaultScope) {
    return [...head, ...(modTokens ?? [])].join(" ");
  }

  const scopeTokens = scopeToTokens(f.scope);
  if (!scopeTokens) return null;

  return [...head, relation, ...scopeTokens, ...(modTokens ?? [])]
    .join(" ");
}

/**
 * composePQLPath is a filter's URL form: tokens joined by +, a post address's
 * slashes encoded (%2F), because a path holding "//" is cleaned to one slash by
 * HTTP routers, which redirect and break the sentence. Returns null for an
 * invalid filter.
 */
export function composePQLPath(f: Filter, defaultScope?: string): string | null {
  const sentence = composePQL(f, defaultScope);
  if (sentence === null) return null;
  return sentence
    .split(" ")
    .map((t) => (POST_ADDRESS_PATTERN.test(t) ? t.replace(/\//g, "%2F") : t))
    .join("+");
}

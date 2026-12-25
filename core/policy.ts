/**
 * Polis Discovery Service - Policy Engine
 *
 * The same grammar as polis's Go policy parser and evaluator (cli-go/pkg/policy/ there):
 * the same matching rules, and the first rule that matches wins.
 */

// ============================================================================
// TYPES
// ============================================================================

export interface Policy {
  active: boolean;
  policy: string;
  version?: number;
  generator?: string;
}

export interface ParsedRule {
  action: 'allow' | 'deny' | 'emit' | 'omit' | 'bless' | 'review';
  type: string;
  source: 'all' | 'none' | 'following' | 'followers' | 'self' | 'thread-blessed';
  domain?: string;
  /** Operator rules only: `at *.<domain>` covers `domain` and every name under it. */
  subdomains?: true;
  target?: string;
}

export type Decision = 'allow' | 'deny' | 'emit' | 'omit' | 'bless' | 'review';

/**
 * ParseMode indicates which policy layer a rule is being parsed for.
 * Different layers accept different verb + type combinations.
 *
 * - 'tenant': one site's own rules, from its rules.jsonl (Layer 1 + Layer 2).
 * - 'operator': DS operator policies (Layer 3, stream ingestion). Operator
 *   rows may still say bless/review; nothing applies them (see isValidForOperator).
 *
 * See https://github.com/polis-sites/polis/blob/main/docs/general/reference/policy-grammar.md for the authoritative matrix.
 */
export type ParseMode = 'tenant' | 'operator';

export interface EvalContext {
  myDomain?: string;
  followingDomains?: Set<string>;
  followerDomains?: Set<string>;
  /**
   * Resolves `thread-blessed` for one thread. Not DS-specific, and nothing in
   * this service supplies it: a blessing is decided on the post author's own
   * site, which answers this from its own blessed.json. Only the parity test
   * passes one, to pin what the discovery service's removed evaluation computed.
   */
  isThreadBlessed?: (actorDomain: string) => Promise<boolean>;
}

export interface PolicyEvent {
  type: string;
  actorDomain: string;
  targetDomain?: string;
  targetPath?: string;
}

export interface EvalResult {
  decision: Decision;
  matched: boolean;
  rule: string;
  ruleIdx: number;
}

// ============================================================================
// PARSING
// ============================================================================

const VALID_ACTIONS = new Set(['allow', 'deny', 'emit', 'omit', 'bless', 'review']);
const VALID_SOURCES = new Set(['all', 'none', 'following', 'followers', 'self', 'thread-blessed']);

/**
 * Parse a policy rule string into a ParsedRule.
 *
 * Grammar:
 *   <allow|deny|emit|omit|bless|review> <type|all|none> from <all|none|following|followers|self|thread-blessed> [at <domain>] [on <target>]
 *
 * `at <domain>` is exactly that name. In 'operator' mode a DENY may say
 * `at *.<domain>`: that domain AND every name under it. An allow may not, and a
 * site's own rule may not (there it stays a name no actor has).
 *
 * The legacy "emit pub.polis.comment.blessing from X" form parses as if it
 * were "bless pub.polis.comment from X" so historical DS-signed attestations
 * continue to verify. Callers that need the original rule string (for
 * signature verification) should preserve it alongside the parsed form —
 * evaluate() returns the raw input string in EvalResult.rule.
 *
 * Mode selects which layer's validation matrix applies. A site's own files are
 * parsed in 'tenant' mode; DS operator policies in 'operator' mode.
 * Defaults to 'tenant' (the common case). See https://github.com/polis-sites/polis/blob/main/docs/general/reference/policy-grammar.md.
 */
export function parseRule(rule: string, mode: ParseMode = 'tenant'): ParsedRule | null {
  const tokens = rule.trim().split(/\s+/);
  if (tokens.length < 4) return null;

  const action = tokens[0];
  if (!VALID_ACTIONS.has(action)) return null;

  const type = tokens[1];
  if (type !== 'all' && type !== 'none' && !type.includes('.')) return null;

  if (tokens[2] !== 'from') return null;

  const source = tokens[3];
  if (!VALID_SOURCES.has(source)) return null;

  const parsed: ParsedRule = {
    action: action as ParsedRule['action'],
    type,
    source: source as ParsedRule['source'],
  };

  let i = 4;
  while (i < tokens.length) {
    if (tokens[i] === 'at' && i + 1 < tokens.length) {
      parsed.domain = tokens[i + 1];
      i += 2;
    } else if (tokens[i] === 'on' && i + 1 < tokens.length) {
      parsed.target = tokens[i + 1];
      i += 2;
    } else {
      return null; // unexpected token
    }
  }

  // Legacy translation: "emit pub.polis.comment.blessing from X"
  // evaluates as "bless pub.polis.comment from X" under v2 grammar.
  if (parsed.action === 'emit' && parsed.type === 'pub.polis.comment.blessing') {
    parsed.action = 'bless';
    parsed.type = 'pub.polis.comment';
    return parsed;
  }

  if (!isValidForLayer(parsed, mode)) return null;

  if (mode === 'operator' && parsed.domain?.startsWith('*.')) {
    if (parsed.action !== 'deny') return null;
    parsed.domain = parsed.domain.slice(2);
    parsed.subdomains = true;
  }

  return parsed;
}

/** Whether `domain` is `parent` or a name under it (`a.b.example` is under `b.example`; `ab.example` is not). */
export function isAtOrUnder(domain: string, parent: string): boolean {
  const d = domain.toLowerCase();
  const p = parent.toLowerCase();
  return d === p || d.endsWith('.' + p);
}

/**
 * Returns true if a parsed rule's verb + type combination is valid for
 * the given layer. See https://github.com/polis-sites/polis/blob/main/docs/general/reference/policy-grammar.md for the full matrix.
 */
function isValidForLayer(r: ParsedRule, mode: ParseMode): boolean {
  // "all" / "none" catch-alls with allow/deny are permitted in either mode.
  if (r.type === 'all' || r.type === 'none') {
    return r.action === 'allow' || r.action === 'deny';
  }
  return mode === 'operator' ? isValidForOperator(r) : isValidForTenant(r);
}

function isValidForTenant(r: ParsedRule): boolean {
  switch (r.type) {
    case 'pub.polis.dm':
      // Layer 1 inbound (live): allow/deny. Layer 2 outbound (reserved): emit/omit.
      return r.action === 'allow' || r.action === 'deny'
        || r.action === 'emit' || r.action === 'omit';
    case 'pub.polis.comment':
      // Layer 1 inbound (live): bless/review/deny. Layer 2 outbound (reserved): emit/omit.
      // allow is not valid — comments have no acceptance layer.
      return r.action === 'deny' || r.action === 'bless' || r.action === 'review'
        || r.action === 'emit' || r.action === 'omit';
    default:
      // Other pub.polis.* types: Layer 2 outbound (emit/omit) + defensive deny only.
      // allow is a DS-operator concern; bless/review are comment-only.
      return r.action === 'emit' || r.action === 'omit' || r.action === 'deny';
  }
}

function isValidForOperator(r: ParsedRule): boolean {
  // Layer 3: allow/deny gate stream ingestion for any pub.polis.* type — live.
  // bless/review parse for pub.polis.comment and are never applied: this
  // service decides no blessing for a user (they used to be its fallback when a
  // site's rules could not be fetched). Kept accepted so existing seeded rows
  // and stored operator policies still load.
  // emit/omit belong to a site's own outbound layer and are rejected here.
  if (r.action === 'allow' || r.action === 'deny') return true;
  if (r.action === 'bless' || r.action === 'review') {
    return r.type === 'pub.polis.comment';
  }
  return false;
}

// ============================================================================
// MATCHING
// ============================================================================

/**
 * Check if a rule type matches an event type.
 * "all" matches everything. "none" matches nothing.
 * Otherwise, prefix matching with dot boundary.
 */
export function matchesType(ruleType: string, eventType: string): boolean {
  if (ruleType === 'all') return true;
  if (ruleType === 'none') return false;
  if (ruleType === eventType) return true;
  return eventType.startsWith(ruleType + '.');
}

/**
 * Check if the event actor matches the rule source.
 * thread-blessed cannot be answered here — see EvalContext.isThreadBlessed.
 */
function matchesSourceSync(
  source: string,
  actorDomain: string,
  ctx: EvalContext,
): boolean | 'async' {
  switch (source) {
    case 'all': return true;
    case 'none': return false;
    case 'following': return ctx.followingDomains?.has(actorDomain) ?? false;
    case 'followers': return ctx.followerDomains?.has(actorDomain) ?? false;
    case 'self': return ctx.myDomain ? actorDomain === ctx.myDomain : false;
    case 'thread-blessed': return 'async'; // only evaluateAsync can answer it
    default: return false;
  }
}

function matchesSync(rule: ParsedRule, evt: PolicyEvent, ctx: EvalContext): boolean | 'async' {
  if (!matchesType(rule.type, evt.type)) return false;

  const sourceResult = matchesSourceSync(rule.source, evt.actorDomain, ctx);
  if (sourceResult === false) return false;

  if (rule.domain) {
    const named = rule.subdomains
      ? isAtOrUnder(evt.actorDomain, rule.domain)
      : rule.domain.toLowerCase() === evt.actorDomain.toLowerCase();
    if (!named) return false;
  }
  if (rule.target && rule.target !== evt.targetPath) return false;

  // If source check needs async, signal it
  if (sourceResult === 'async') return 'async';

  return true;
}

// ============================================================================
// EVALUATION
// ============================================================================

/**
 * Evaluate policies synchronously; a `thread-blessed` rule never matches here.
 * This is the entry point this service uses, in 'operator' mode, to gate
 * stream ingestion (stream.ts). It decides no blessing for anyone.
 *
 * `mode` selects the parser validation matrix — 'tenant' for a site's
 * own rules.jsonl (the default), 'operator' for DS ds_operator_policies
 * rows. Rules that fail validation for the target layer are skipped.
 */
export function evaluate(
  policies: Policy[],
  evt: PolicyEvent,
  ctx: EvalContext,
  mode: ParseMode = 'tenant',
): EvalResult {
  for (let i = 0; i < policies.length; i++) {
    const p = policies[i];
    if (!p.active || !p.policy) continue;

    const parsed = parseRule(p.policy, mode);
    if (!parsed) continue;

    const result = matchesSync(parsed, evt, ctx);
    if (result === true) {
      return { decision: parsed.action, matched: true, rule: p.policy, ruleIdx: i };
    }
    // 'async' (thread-blessed) → skip in sync mode
  }
  return { decision: 'allow', matched: false, rule: '', ruleIdx: -1 };
}

/**
 * Evaluate policies with async `thread-blessed` resolution.
 *
 * ⛔ Not a production entry point: nothing here may call it. This is the
 * retained reference implementation of the blessing evaluation this service no
 * longer performs: it used to fetch the post author's rules and decide, and
 * that act was removed (it may enforce, never act for a user). It is kept, and
 * must not be deleted, because the shared parity fixture
 * (contract-fixtures/thread-blessed-parity.json, handlers/blessing.test.ts)
 * pins what the removed evaluation computed, and the post author's own
 * implementation is checked against it.
 *
 * Blessing is decided on the post author's site, in polis:
 * webapp/internal/server/rosie.go (the user's agent) and
 * cli-go/pkg/following/social.go (FollowWithBlessing, the user's own act).
 */
export async function evaluateAsync(
  policies: Policy[],
  evt: PolicyEvent,
  ctx: EvalContext,
  mode: ParseMode = 'tenant',
): Promise<EvalResult> {
  for (let i = 0; i < policies.length; i++) {
    const p = policies[i];
    if (!p.active || !p.policy) continue;

    const parsed = parseRule(p.policy, mode);
    if (!parsed) continue;

    const syncResult = matchesSync(parsed, evt, ctx);
    if (syncResult === true) {
      return { decision: parsed.action, matched: true, rule: p.policy, ruleIdx: i };
    }
    if (syncResult === 'async' && ctx.isThreadBlessed) {
      const blessed = await ctx.isThreadBlessed(evt.actorDomain);
      if (blessed) {
        return { decision: parsed.action, matched: true, rule: p.policy, ruleIdx: i };
      }
    }
  }
  return { decision: 'allow', matched: false, rule: '', ruleIdx: -1 };
}

// ============================================================================
// POLICY FILE PARSING
// ============================================================================

/**
 * Parse a JSONL policy file string into Policy entries.
 * Skips malformed lines and version headers (lines without "policy" field).
 */
export function parsePolicyFile(content: string): Policy[] {
  const policies: Policy[] = [];
  for (const line of content.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      const obj = JSON.parse(trimmed);
      if (obj.policy !== undefined) {
        policies.push({
          active: obj.active === true,
          policy: obj.policy,
          ...(obj.version !== undefined && { version: obj.version }),
          ...(obj.generator !== undefined && { generator: obj.generator }),
        });
      }
      // Lines without "policy" field (e.g., version headers) are silently skipped
    } catch {
      // Skip malformed JSON lines
    }
  }
  return policies;
}

// ============================================================================
// DS DEFAULT POLICIES
// ============================================================================

/**
 * The one declaration of the DS's default operator (Layer 3) rules, in
 * evaluation order. Two things are produced from it, and a test holds both to
 * it (default_policies_test.ts):
 *
 *   - the TABLE seed: schema/postgres.sql inserts exactly these rows, in this
 *     order, when ds_operator_policies is empty. SQL cannot import this file,
 *     so the test reads the seed out of the schema and compares.
 *   - the in-memory FALLBACK (getDSDefaultPolicies): at boot, when the table is
 *     EMPTY or unreadable, server/src/index.ts hands these to setDSPolicies().
 *     Nothing writes the table there, and that in-memory set lasts only until
 *     the operator-policy cache next reloads (30s TTL).
 *
 * The four allows are live Layer 3 ingestion policy. The three bless rows are
 * never evaluated: they parse, and this service decides no blessing for anyone
 * (the post author's own site does). They are kept so a fresh install matches
 * existing ones. See https://github.com/polis-sites/polis/blob/main/docs/general/reference/policy-grammar.md.
 */
export const DS_DEFAULT_OPERATOR_RULES: readonly string[] = Object.freeze([
  'allow pub.polis.post from all',
  'allow pub.polis.comment from all',
  'allow pub.polis.follow from all',
  'allow pub.polis.site from all',
  'bless pub.polis.comment from self',
  'bless pub.polis.comment from following',
  'bless pub.polis.comment from thread-blessed',
  // List by default: a site is listed until the operator mutes it (a deny
  // placed ahead of this rule). Kept last.
  'allow pub.polis.listing from all',
]);

/** The defaults as Policy entries, for the in-memory fallback (built once). */
let _dsDefaultPolicies: Policy[] | null = null;

export function getDSDefaultPolicies(): Policy[] {
  if (!_dsDefaultPolicies) {
    _dsDefaultPolicies = DS_DEFAULT_OPERATOR_RULES.map((policy) => ({ active: true, policy }));
  }
  return _dsDefaultPolicies;
}

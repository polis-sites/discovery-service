/**
 * Checking an operator key, and noticing when somebody is guessing one.
 *
 * Every request that presents a wrong key is recorded, without the key, under
 * the caller's daily hash (client-key.ts), so a run of guesses shows in the
 * audit trail and not only once it reaches a limit.
 *
 * The per-client limits (30 an hour) bound one guesser, not a thousand
 * addresses. So past CEILING wrong keys in an hour, from anyone, a client that
 * has already guessed wrong is refused for the rest of that hour without its
 * key being looked at.
 *
 * ⛔ A client that has not guessed wrong is still answered. A ceiling that shut
 * everyone out would let a stranger keep the operator from their own service.
 *
 * Counted in memory, on each machine, on purpose: a guesser gets the ceiling
 * once per machine, and a refusal costs no database work.
 */

import { validateOperatorAuth } from '../../core/validation.ts';

/** Wrong keys an hour, across all clients, before a client that guessed wrong is refused unread. */
export const CEILING = 100;
const HOUR_MS = 3_600_000;
/** The most clients remembered; a bound on memory, far above what the per-client limits let through. */
const MAX_CLIENTS = 10_000;

export interface OperatorKeyDeps {
  keys: () => string | undefined;
  /** The caller's daily hash. */
  client: (req: Request) => Promise<string>;
  /**
   * Record a wrong key. `keep` is false past the ceiling, when it belongs in the
   * log but not in the database: a guesser must not choose how large that grows.
   */
  refused: (req: Request, client: string, keep: boolean) => Promise<void>;
  ceiling?: number;
  now?: () => number;
}

export interface OperatorKeyResult {
  valid: boolean;
  /** Position in the configured keys of the one that matched. */
  keyIndex?: number;
  /** Refused without looking at the key: too many wrong ones this hour. */
  blocked?: boolean;
}

export type OperatorKeyCheck = (req: Request) => Promise<OperatorKeyResult>;

export function operatorKeyCheck(deps: OperatorKeyDeps): OperatorKeyCheck {
  const ceiling = deps.ceiling ?? CEILING;
  const now = deps.now ?? Date.now;
  let hour = -1;
  let wrong = 0;
  let guessers = new Set<string>();

  return async (req) => {
    const header = req.headers.get('Authorization');
    if (header === null) return { valid: false };

    const current = Math.floor(now() / HOUR_MS);
    if (current !== hour) {
      hour = current;
      wrong = 0;
      guessers = new Set();
    }
    const client = await deps.client(req);
    if (wrong >= ceiling && guessers.has(client)) return { valid: false, blocked: true };

    const result = validateOperatorAuth(header, deps.keys());
    if (result.valid) return result;

    wrong++;
    if (guessers.size < MAX_CLIENTS) guessers.add(client);
    await deps.refused(req, client, wrong <= ceiling);
    return { valid: false };
  };
}

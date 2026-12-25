/**
 * Polis Discovery Service — canonical error-response shape.
 *
 * Every DS error response body is `{ error: <message string>, code?: <machine
 * code> }`. `error` is ALWAYS a string so every client can read it uniformly:
 * the Go discovery client unmarshals `error` into a string field, and the
 * `{ error: { code, message } }` object variant that some routes used to emit
 * broke that parse — a 429 then surfaced as "failed to parse response" instead
 * of a rate-limit signal, so the job that re-registers
 * missed posts for polis.pub's sites never backed off, and sent the same posts
 * again on every pass.
 *
 * Keep this the SINGLE constructor for error bodies (server/src/index.ts routes
 * every error through errBody/jsonErr) so the shape can't drift again.
 */

export interface ErrorBody {
  error: string;
  code?: string;
}

/** Builds the canonical error body. `code` is omitted when empty. */
export function errBody(message: string, code?: string): ErrorBody {
  return code ? { error: message, code } : { error: message };
}

/**
 * Reading a request's body without letting its sender choose how much memory
 * that takes.
 *
 * ⛔ Counted as it arrives. `Content-Length` is the sender's word, and a chunked
 * request has none, so a body read whole and measured afterwards is as large as
 * the sender likes. Nothing in the server reads a body any other way
 * (request-input_test.ts).
 */

/** Thrown when a body passes the cap. Nothing past it is read. */
export class BodyTooLargeError extends Error {
  readonly bytesRead: number;
  constructor(bytesRead: number) {
    super('request body too large');
    this.name = 'BodyTooLargeError';
    this.bytesRead = bytesRead;
  }
}

/** The body as text, reading at most `maxBytes` of it. */
export async function readBodyText(req: Request, maxBytes: number): Promise<string> {
  if (!req.body) return '';
  const reader = req.body.getReader();
  const decoder = new TextDecoder();
  let total = 0;
  let text = '';
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) return text + decoder.decode();
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        throw new BodyTooLargeError(total);
      }
      text += decoder.decode(value, { stream: true });
    }
  } finally {
    reader.releaseLock();
  }
}

/** The members that hold a signature, in any request this service takes. */
const SIGNATURE_FIELDS = new Set(['signature', 'transition_sig']);

/**
 * What is wrong with a parsed body before anything reads its fields, or null.
 *
 * It must be an object. No text in it may hold a NUL or half a surrogate pair,
 * which Postgres can't store and answers with an error. No signature may be longer than a signature
 * is: the armour around one is not signed, so it could be padded with anything.
 */
export function bodyProblem(body: unknown, signatureMaxLength: number): string | null {
  if (body === null || typeof body !== 'object') return 'The body must be a JSON object';
  const left: unknown[] = [body];
  while (left.length > 0) {
    const v = left.pop();
    if (typeof v === 'string') {
      if (v.includes('\0')) return 'The body may not contain a NUL character';
      if (!v.isWellFormed()) return 'The body may not contain half a surrogate pair';
    } else if (v !== null && typeof v === 'object') {
      for (const [name, member] of Object.entries(v)) {
        if (SIGNATURE_FIELDS.has(name) && typeof member === 'string' && member.length > signatureMaxLength) {
          return `${name} exceeds maximum length of ${signatureMaxLength} characters`;
        }
        left.push(name, member);
      }
    }
  }
  return null;
}

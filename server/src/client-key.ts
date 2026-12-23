/**
 * The key the per-client rate limits count under: a keyed hash of the client's
 * address, never the address.
 *
 * ⛔ NO DS TABLE HOLDS A CLIENT ADDRESS. The limiter's rows in
 * `admin_rate_limits` would otherwise be the reading history the request log
 * refuses to keep (middleware/logger.ts): which address called which class of
 * public read, hour by hour. So each address is replaced, before anything is
 * stored or logged, by
 *
 *     HMAC-SHA256(daySalt, client), daySalt = HMAC-SHA256(secret, UTC date)
 *
 * truncated to 128 bits. The secret is the `DS_CLIENT_HASH_SECRET` Fly secret,
 * shared by every machine so they count the same client under the same key
 * (the counters live in Postgres). The day's salt is derived in memory and
 * written nowhere, so once a day has passed nobody holding the database (or
 * the logs) can recompute that day's hashes without the secret, and the same
 * client's keys on two different days cannot be linked to each other.
 *
 * ⭐ The salt changes at UTC midnight, which is also the start of an hourly
 * window (windows are aligned to the hour), so the rollover never splits a
 * window and never resets a client's count mid-window.
 *
 * ⛔ The DS refuses to start without the secret, rather than fall back to an
 * unsalted hash: a hash of an IPv4 address without a secret can be reversed by
 * trying all four billion of them. And a validator names the problem, never
 * the value.
 */

import { parseIP } from '../../core/ip.ts';

/** The setting that holds the secret. */
export const CLIENT_HASH_SECRET_ENV = 'DS_CLIENT_HASH_SECRET';

/** The shortest secret accepted, in bytes. */
export const CLIENT_HASH_SECRET_MIN_BYTES = 32;

/** The prefix of every per-client limiter key. Rows keyed `ip:<address>` are the old form, deleted by cleanup. */
export const CLIENT_KEY_PREFIX = 'client:';

/** Turns a client address into the key its limits are counted under. */
export type ClientKeyer = (address: string, now?: Date) => Promise<string>;

/**
 * Takes the secret's value as read from the environment (index.ts reads it)
 * and returns the keyer. Throws, naming the setting and the problem but never
 * the value, when the secret is missing or too short.
 */
export function loadClientKeyer(raw: string | undefined): ClientKeyer {
  if (raw === undefined || raw.trim() === '') {
    throw new Error(`${CLIENT_HASH_SECRET_ENV} is required: the per-client rate limits key on a hash salted with it, and the DS will not store client addresses unsalted`);
  }
  const bytes = new TextEncoder().encode(raw.trim());
  if (bytes.length < CLIENT_HASH_SECRET_MIN_BYTES) {
    throw new Error(`${CLIENT_HASH_SECRET_ENV} is too short: it needs at least ${CLIENT_HASH_SECRET_MIN_BYTES} bytes (for example \`openssl rand -hex 32\`)`);
  }
  return clientKeyer(bytes);
}

/** The keyer for a given secret. Exported for tests. */
export function clientKeyer(secret: Uint8Array<ArrayBuffer>): ClientKeyer {
  const secretKey = crypto.subtle.importKey('raw', secret, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  // The day's salt, held in memory only, re-derived when the UTC date changes.
  let saltDay = '';
  let salt: Promise<CryptoKey> | null = null;

  return async (address: string, now: Date = new Date()): Promise<string> => {
    const day = now.toISOString().slice(0, 10);
    if (salt === null || day !== saltDay) {
      saltDay = day;
      salt = (async () => {
        const raw = await crypto.subtle.sign('HMAC', await secretKey, new TextEncoder().encode(day));
        return crypto.subtle.importKey('raw', raw, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
      })();
    }
    const mac = await crypto.subtle.sign('HMAC', await salt, new TextEncoder().encode(clientOf(address)));
    return CLIENT_KEY_PREFIX + hex(new Uint8Array(mac).slice(0, 16));
  };
}

/**
 * What counts as one client: an IPv4 address, or an IPv6 address's /64. A /64 is
 * the smallest block a connection is given, so limits on single IPv6 addresses
 * would limit nobody.
 */
export function clientOf(address: string): string {
  const ip = parseIP(address);
  if (!ip || ip[1] === 4) return address;
  // An IPv4 address written as IPv6 (::ffff:a.b.c.d) is that IPv4 client.
  if (ip[0] >> 32n === 0xffffn) {
    const v4 = ip[0] & 0xffffffffn;
    return [24n, 16n, 8n, 0n].map((s) => String((v4 >> s) & 0xffn)).join('.');
  }
  return `${(ip[0] >> 64n).toString(16)}/64`;
}

function hex(b: Uint8Array): string {
  return Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
}

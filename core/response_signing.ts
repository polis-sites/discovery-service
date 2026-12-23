/**
 * Polis Discovery Service - Response Signing
 *
 * Signs query response envelopes with the DS private key so clients can verify
 * the response was not tampered with. Uses the same Ed25519 SSH signature format
 * as service attestations.
 *
 * Canonical form: JSON.stringify with keys sorted alphabetically at all levels.
 * Events are sorted by ID. This is deterministic and re-constructible by clients.
 */

import { createServiceAttestation } from './validation.ts';

/**
 * Deep-sort all object keys alphabetically for canonical JSON.
 * Arrays are preserved in order (except events which are sorted by ID upstream).
 */
function sortKeys(value: unknown): unknown {
  if (value === null || value === undefined) return value;
  if (Array.isArray(value)) return value.map(sortKeys);
  if (typeof value === 'object') {
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(value as Record<string, unknown>).sort()) {
      sorted[key] = sortKeys((value as Record<string, unknown>)[key]);
    }
    return sorted;
  }
  return value;
}

/**
 * Build canonical JSON from a response object.
 * Keys are sorted alphabetically at all levels.
 */
export function buildCanonicalJSON(data: Record<string, unknown>): string {
  return JSON.stringify(sortKeys(data));
}

/**
 * Sign a query response with the DS private key.
 * Returns the ds_signature and ds_key_id to merge into the response.
 */
export async function signResponse(
  data: Record<string, unknown>,
  dsPrivateKey: string,
  dsKeyId: string,
): Promise<{ ds_signature: string; ds_key_id: string }> {
  const canonical = buildCanonicalJSON(data);
  const signature = await createServiceAttestation(canonical, dsPrivateKey);
  return { ds_signature: signature, ds_key_id: dsKeyId };
}

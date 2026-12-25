/**
 * Polis Discovery Service - Witness countersignatures
 *
 * The DS already signs "I saw this" for site registrations (sites.ts) — and,
 * historically, for its own autobless decisions, an act it no longer performs
 * (it decides no blessing for a user). This extends the same signature to the
 * observations that matter most and were signed by nothing: a CONTENT
 * registration, a KEY ROTATION, and the post author's own blessing decision
 * (relationships.ts).
 *
 * ⛔ EVIDENCE, NEVER A GATE. A witness record says "at witnessed_at, a party who
 * could sign as this domain presented me these exact values, and the signature
 * verified against the key the domain published then." Nothing may ever require
 * one: an artifact without a witness still verifies on its own signature.
 *
 * ⛔ NOT A SECOND SIGNER. The signature is createServiceAttestation over a
 * canonical JSON object — the same signer, the same SSHSIG envelope, the same
 * sorted-key canonical form as every signed DS response (response_signing.ts).
 * The only thing new here is WHICH fields are signed, and that list is fixed
 * per action below so a verifier can rebuild the bytes from the record alone.
 *
 * ⚠️ The field lists are a WIRE CONTRACT with every verifier, including
 * polis's cli-go/pkg/discovery/witness.go. Adding a field to an action changes the
 * signed bytes of every record of that action written afterwards; removing one
 * breaks verification of every record already carried by a site. Both sides pin
 * the same golden canonical string in tests.
 */

import { createServiceAttestation } from './validation.ts';
import { buildCanonicalJSON } from './response_signing.ts';

export const WITNESS_ACTION_CONTENT = 'content-registration';
export const WITNESS_ACTION_KEY_ROTATION = 'key-rotation';
/**
 * A blessing decision the post author signed. The fields
 * are the request's own (so a verifier holding the request signature can
 * rebuild its bytes), the key it verified against, and what the DS found about
 * a cited grant. `decision` is the request's `action` (grant/deny), renamed
 * because `action` names the witness action.
 */
export const WITNESS_ACTION_RELATIONSHIP = 'relationship-update';
/**
 * A site announcing it branched from another (pub.polis.site.branched). The
 * handover's fields under their key-rotation names, plus both domains: the
 * destination in `domain`, the origin in `source_domain`. ⚠️ `timestamp` is
 * the HANDOVER's valid_from, presented now and possibly long after it was
 * signed; the witness dates the announcement (`witnessed_at`), not the handover.
 */
export const WITNESS_ACTION_SITE_BRANCHED = 'site-branched';

/** The DS identity a witness is made under. All three are needed or nothing is witnessed. */
export interface WitnessSigner {
  dsPrivateKey: string;
  dsKeyId: string;
  /** The DS's public base URL — where a verifier finds the key named by ds_key_id. */
  dsPublicUrl: string;
}

/**
 * The signed fields for each action, in no particular order (the canonical form
 * sorts keys). A field absent or empty on a record is omitted from the canonical
 * object rather than signed as "". Optional: `artifact_hash` on a content
 * registration; `agent`, `grant` and `grant_state` on a relationship update,
 * which are present together for an agent's act and absent for a user's own.
 */
export const WITNESS_FIELDS: Record<string, readonly string[]> = {
  [WITNESS_ACTION_CONTENT]: [
    'action', 'type', 'url', 'version', 'author', 'actor', 'public_key', 'artifact_hash',
    'ds', 'ds_key_id', 'witnessed_at',
  ],
  [WITNESS_ACTION_KEY_ROTATION]: [
    'action', 'domain', 'old_key', 'new_key', 'timestamp', 'transition_sig',
    'ds', 'ds_key_id', 'witnessed_at',
  ],
  [WITNESS_ACTION_SITE_BRANCHED]: [
    'action', 'domain', 'source_domain', 'old_key', 'new_key', 'timestamp', 'transition_sig',
    'ds', 'ds_key_id', 'witnessed_at',
  ],
  [WITNESS_ACTION_RELATIONSHIP]: [
    'action', 'type', 'source_url', 'target_url', 'decision', 'timestamp', 'actor', 'public_key',
    'agent', 'grant', 'grant_state',
    'ds', 'ds_key_id', 'witnessed_at',
  ],
};

export type WitnessRecord = Record<string, string>;

/**
 * Build the exact bytes a witness signature covers: the action's fields, taken
 * from the record, empty ones dropped, keys sorted, no whitespace.
 */
export function buildWitnessCanonicalJSON(record: Record<string, string | undefined>): string {
  const fields = WITNESS_FIELDS[record.action ?? ''];
  if (!fields) {
    throw new Error(`unknown witness action: ${record.action}`);
  }
  const signable: Record<string, string> = {};
  for (const f of fields) {
    const v = record[f];
    if (typeof v === 'string' && v !== '') signable[f] = v;
  }
  return buildCanonicalJSON(signable);
}

/**
 * Countersign an observation. `witnessedAt` is the DS's own clock at the moment
 * it recorded what it saw — the one date in the record the presenter did not
 * choose.
 */
export async function createWitness(
  observation: Record<string, string | undefined>,
  signer: WitnessSigner,
  witnessedAt: Date,
): Promise<WitnessRecord> {
  const record: Record<string, string> = {};
  for (const [k, v] of Object.entries(observation)) {
    if (typeof v === 'string' && v !== '') record[k] = v;
  }
  record.ds = signer.dsPublicUrl;
  record.ds_key_id = signer.dsKeyId;
  record.witnessed_at = witnessedAt.toISOString();
  record.signature = await createServiceAttestation(
    buildWitnessCanonicalJSON(record),
    signer.dsPrivateKey,
  );
  return record;
}

/** The signer, or null when the DS was not given everything it needs to witness. */
export function witnessSigner(
  dsPrivateKey?: string,
  dsKeyId?: string,
  dsPublicUrl?: string,
): WitnessSigner | null {
  if (!dsPrivateKey || !dsKeyId || !dsPublicUrl) return null;
  return { dsPrivateKey, dsKeyId, dsPublicUrl };
}

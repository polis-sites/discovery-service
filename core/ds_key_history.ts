/**
 * Polis Discovery Service - the DS's own key history
 *
 * A site publishes every identity key it has held (`public_key_history`), each
 * entry signed by the key it succeeded, so a signature it made under a retired
 * key stays resolvable from the site alone. This is the same record for the
 * DS's signing keys: `current` + `history`, oldest-first, each handover signed
 * by the PREDECESSOR key, published in the DS's `.well-known/polis` beside
 * `public_key` and `key_id`.
 *
 * ⭐ The handover is signed by the running DS, which holds the outgoing key,
 * BEFORE the new key is installed (`stageHandover`, behind the operator API).
 * The staged entry is not published until a boot finds the DS running the key
 * it names (`reconcileAtBoot`), so the published head is always the key the DS
 * signs with. No second private key is ever handed to the DS.
 *
 * ⛔ A NEW SIGNED FORMAT, SO ITS OWN NAMESPACE. Every existing polis signature is
 * SSHSIG namespace `file`. A handover is signed under DS_KEY_HANDOVER_NAMESPACE,
 * so no `file` signature (a witness, a signed response, a site's rotation) can
 * ever be presented as a handover, nor a handover as any of them.
 *
 * ⛔ APPEND-ONLY. An entry's handover was made by a private key the DS no longer
 * holds, so nothing could reproduce it. Nothing here rewrites or deletes a
 * published row; only a STAGED (unpublished) handover is ever replaced.
 *
 * ⚠️ The canonical form is a WIRE CONTRACT with every verifier, including
 * polis's cli-go/pkg/discovery (dskeyhistory.go). Both sides pin the same golden bytes
 * from contract-fixtures/ds-key-handover.json.
 */

import { buildCanonicalJSON } from './response_signing.ts';
import {
  createServiceAttestation,
  publicKeyBase64FromPrivate,
  rawEd25519PublicKeyBase64,
  verifyEd25519Signature,
} from './validation.ts';

export const DS_KEY_HANDOVER_NAMESPACE = 'pub.polis.ds.key-handover';
export const DS_KEY_HANDOVER_ACTION = 'ds-key-handover';

/** A key id: what `ds_key_id` names. Short, printable, no spaces. */
const KEY_ID_PATTERN = /^[A-Za-z0-9._-]{1,64}$/;

/** One stored row. `staged` rows are signed handovers not yet published. */
export interface DSKeyHistoryRow {
  epoch: number;
  key_id: string;
  public_key: string;
  /** Byte-identical to the string inside the handover's signed message. */
  valid_from: string;
  /** null on genesis: nothing preceded the first key. */
  transition_sig: string | null;
  staged: boolean;
}

/** What a DS stores its key history in. PostgresStorage implements it. */
export interface DSKeyHistoryStore {
  /** Every row, staged included, ordered by epoch ascending. */
  listDSKeyHistory(): Promise<DSKeyHistoryRow[]>;
  insertDSKeyHistoryRow(row: DSKeyHistoryRow): Promise<void>;
  /** Removes staged rows only. Never a published one. */
  deleteStagedDSKeyHistory(): Promise<void>;
  /** Publishes the staged row at this epoch. */
  unstageDSKeyHistory(epoch: number): Promise<void>;
}

/** A published entry, the shape a verifier reads. */
export interface DSKeyHistoryEntry {
  epoch: number;
  key_id: string;
  key: string;
  valid_from: string;
  valid_until?: string;
  transition_sig: string | null;
}

export interface DSKeyHistoryDocument {
  current: DSKeyHistoryEntry;
  history: DSKeyHistoryEntry[];
}

export interface HandoverFields {
  ds: string;
  epoch: number;
  old_key_id: string;
  old_key: string;
  new_key_id: string;
  new_key: string;
  valid_from: string;
}

/**
 * The bytes a handover signature covers: sorted keys, no whitespace, no HTML
 * escaping (buildCanonicalJSON). `ds` is the DS's public base URL with no
 * trailing slash, the address a verifier fetched the history from.
 */
export function handoverCanonicalJSON(f: HandoverFields): string {
  return buildCanonicalJSON({
    action: DS_KEY_HANDOVER_ACTION,
    ds: f.ds.replace(/\/+$/, ''),
    epoch: f.epoch,
    new_key: f.new_key,
    new_key_id: f.new_key_id,
    old_key: f.old_key,
    old_key_id: f.old_key_id,
    valid_from: f.valid_from,
  });
}

/** Whether two keys, each `ssh-ed25519 …` or raw base64, are the same key. */
export function sameKey(a: string, b: string): boolean {
  try {
    return rawEd25519PublicKeyBase64(a) === rawEd25519PublicKeyBase64(b);
  } catch {
    return false;
  }
}

function published(rows: DSKeyHistoryRow[]): DSKeyHistoryRow[] {
  return rows.filter((r) => !r.staged).sort((a, b) => a.epoch - b.epoch);
}

/**
 * The document the DS publishes, from its stored rows; null when it holds no
 * published row. `history` is oldest-first and `[]` (never absent) when the DS
 * has never rotated; genesis carries an explicit null `transition_sig`.
 */
export function buildHistoryDocument(rows: DSKeyHistoryRow[]): DSKeyHistoryDocument | null {
  const pub = published(rows);
  if (pub.length === 0) return null;
  const entries: DSKeyHistoryEntry[] = pub.map((r, i) => {
    const e: DSKeyHistoryEntry = {
      epoch: r.epoch,
      key_id: r.key_id,
      key: r.public_key,
      valid_from: r.valid_from,
      transition_sig: r.transition_sig,
    };
    if (i < pub.length - 1) e.valid_until = pub[i + 1].valid_from;
    return e;
  });
  const current = entries[entries.length - 1];
  return { current, history: entries.slice(0, -1) };
}

export interface RunningKey {
  keyId: string;
  /** The key `.well-known/polis` publishes as `public_key`. */
  publicKey: string;
  /** When the running key became current, used only for a genesis entry. */
  genesisValidFrom: string;
}

export type ReconcileOutcome =
  | { outcome: 'genesis'; epoch: 0 }
  | { outcome: 'unchanged'; epoch: number }
  | { outcome: 'promoted'; epoch: number }
  | { outcome: 'head-mismatch'; epoch: number; head_key_id: string };

/**
 * Run at boot. Writes genesis for a DS that has no history; publishes a staged
 * handover when the DS now runs the key it names; otherwise changes nothing.
 *
 * ⛔ A head that names a different key and no matching staged handover is
 * REPORTED ('head-mismatch'), never repaired: the DS was rotated without a
 * handover, and the only honest record of that is the mismatch itself. A
 * verifier then sees a head that is not the published key and falls back to
 * fetching keys by id, as before the history existed.
 */
export async function reconcileAtBoot(store: DSKeyHistoryStore, running: RunningKey): Promise<ReconcileOutcome> {
  const rows = await store.listDSKeyHistory();
  const pub = published(rows);
  if (pub.length === 0) {
    await store.insertDSKeyHistoryRow({
      epoch: 0,
      key_id: running.keyId,
      public_key: running.publicKey,
      valid_from: running.genesisValidFrom,
      transition_sig: null,
      staged: false,
    });
    return { outcome: 'genesis', epoch: 0 };
  }
  const head = pub[pub.length - 1];
  if (head.key_id === running.keyId && sameKey(head.public_key, running.publicKey)) {
    return { outcome: 'unchanged', epoch: head.epoch };
  }
  const staged = rows.find((r) =>
    r.staged && r.epoch === head.epoch + 1 && r.key_id === running.keyId && sameKey(r.public_key, running.publicKey)
  );
  if (staged) {
    await store.unstageDSKeyHistory(staged.epoch);
    return { outcome: 'promoted', epoch: staged.epoch };
  }
  return { outcome: 'head-mismatch', epoch: head.epoch, head_key_id: head.key_id };
}

export interface HandoverSigner {
  dsPrivateKey: string;
  dsPublicUrl: string;
}

export type StageResult =
  | { ok: true; entry: DSKeyHistoryEntry }
  | { ok: false; status: 400 | 409; error: string };

/**
 * Signs a handover from the DS's running key to a new one and stores it STAGED.
 * The operator then installs the new key; the next boot publishes the entry.
 * Calling it again replaces a staged handover that was never installed.
 */
export async function stageHandover(
  store: DSKeyHistoryStore,
  signer: HandoverSigner,
  request: { key_id?: unknown; public_key?: unknown },
  now: Date = new Date(),
): Promise<StageResult> {
  const newKeyId = typeof request.key_id === 'string' ? request.key_id : '';
  const newKey = typeof request.public_key === 'string' ? request.public_key.trim() : '';
  if (!KEY_ID_PATTERN.test(newKeyId)) {
    return { ok: false, status: 400, error: 'key_id must be 1-64 characters of letters, digits, dot, dash or underscore' };
  }
  if (!newKey.startsWith('ssh-ed25519 ')) {
    return { ok: false, status: 400, error: 'public_key must be an ssh-ed25519 key' };
  }
  try {
    rawEd25519PublicKeyBase64(newKey);
  } catch {
    return { ok: false, status: 400, error: 'public_key is not a valid ssh-ed25519 key' };
  }
  const rows = await store.listDSKeyHistory();
  const pub = published(rows);
  if (pub.length === 0) {
    return { ok: false, status: 409, error: 'the DS has no key history yet; it writes one at boot' };
  }
  const head = pub[pub.length - 1];
  // ⛔ The handover is signed with the key the history names as current, or not
  // at all: a handover signed by any other key appends an entry that never
  // verifies, and a published entry is never rewritten.
  const running = await publicKeyBase64FromPrivate(signer.dsPrivateKey);
  if (!sameKey(head.public_key, running)) {
    return { ok: false, status: 409, error: `the running DS key is not the history's current key (${head.key_id}); restart the DS on that key before handing over` };
  }
  if (pub.some((r) => r.key_id === newKeyId)) {
    return { ok: false, status: 409, error: `key id ${newKeyId} is already in the history; a key id is never reused` };
  }
  if (pub.some((r) => sameKey(r.public_key, newKey))) {
    return { ok: false, status: 409, error: 'that key is already in the history' };
  }
  const fields: HandoverFields = {
    ds: signer.dsPublicUrl,
    epoch: head.epoch + 1,
    old_key_id: head.key_id,
    old_key: head.public_key,
    new_key_id: newKeyId,
    new_key: newKey,
    valid_from: now.toISOString(),
  };
  const sig = await createServiceAttestation(handoverCanonicalJSON(fields), signer.dsPrivateKey, DS_KEY_HANDOVER_NAMESPACE);
  await store.deleteStagedDSKeyHistory();
  await store.insertDSKeyHistoryRow({
    epoch: fields.epoch,
    key_id: newKeyId,
    public_key: newKey,
    valid_from: fields.valid_from,
    transition_sig: sig,
    staged: true,
  });
  return {
    ok: true,
    entry: { epoch: fields.epoch, key_id: newKeyId, key: newKey, valid_from: fields.valid_from, transition_sig: sig },
  };
}

/**
 * Walks a published history the way a verifier does: genesis first with a null
 * signature, consecutive epochs, unique key ids, each later entry's handover
 * verifying against its predecessor under the handover namespace. Returns the
 * first problem, or null. Used by the DS's own tests; the Go verifier is
 * polis's cli-go/pkg/discovery.
 */
export async function verifyHistoryDocument(doc: DSKeyHistoryDocument, ds: string): Promise<string | null> {
  const entries = [...doc.history, doc.current];
  const seen = new Set<string>();
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i];
    if (e.epoch !== i) return `entry ${i} has epoch ${e.epoch}`;
    if (seen.has(e.key_id)) return `key id ${e.key_id} appears twice`;
    seen.add(e.key_id);
    if (i === 0) {
      if (e.transition_sig !== null) return 'genesis carries a transition_sig';
      continue;
    }
    const prev = entries[i - 1];
    if (prev.valid_until !== e.valid_from) return `entry ${i - 1}'s valid_until is not entry ${i}'s valid_from`;
    if (!e.transition_sig) return `entry ${i} has no transition_sig`;
    const msg = handoverCanonicalJSON({
      ds, epoch: e.epoch, old_key_id: prev.key_id, old_key: prev.key, new_key_id: e.key_id, new_key: e.key, valid_from: e.valid_from,
    });
    const prevKey = prev.key.startsWith('ssh-ed25519 ') ? prev.key : sshFromRaw(prev.key);
    if (!(await verifyEd25519Signature(msg, e.transition_sig, prevKey, DS_KEY_HANDOVER_NAMESPACE))) {
      return `entry ${i}'s handover does not verify against ${prev.key_id}`;
    }
  }
  return null;
}

/** An OpenSSH `ssh-ed25519` string for a raw 32-byte base64 key. */
export function sshFromRaw(rawB64: string): string {
  const raw = Uint8Array.from(atob(rawB64.trim()), (c) => c.charCodeAt(0));
  const type = new TextEncoder().encode('ssh-ed25519');
  const lp = (d: Uint8Array) => {
    const l = new Uint8Array(4);
    new DataView(l.buffer).setUint32(0, d.length, false);
    return [...l, ...d];
  };
  const blob = new Uint8Array([...lp(type), ...lp(raw)]);
  return 'ssh-ed25519 ' + btoa(String.fromCharCode(...blob));
}

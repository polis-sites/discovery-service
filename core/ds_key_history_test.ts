import { assert, assertEquals } from 'https://deno.land/std@0.224.0/assert/mod.ts';
import {
  buildHistoryDocument,
  DS_KEY_HANDOVER_NAMESPACE,
  type DSKeyHistoryRow,
  type DSKeyHistoryStore,
  handoverCanonicalJSON,
  reconcileAtBoot,
  sshFromRaw,
  stageHandover,
  verifyHistoryDocument,
} from './ds_key_history.ts';
import { createServiceAttestation, publicKeyBase64FromPrivate, verifyEd25519Signature } from './validation.ts';

const FIXTURE = JSON.parse(
  await Deno.readTextFile(new URL('./contract-fixtures/ds-key-handover.json', import.meta.url)),
);

class MemoryStore implements DSKeyHistoryStore {
  rows: DSKeyHistoryRow[] = [];
  listDSKeyHistory() {
    return Promise.resolve([...this.rows].sort((a, b) => a.epoch - b.epoch).map((r) => ({ ...r })));
  }
  insertDSKeyHistoryRow(row: DSKeyHistoryRow) {
    if (this.rows.some((r) => r.epoch === row.epoch || r.key_id === row.key_id)) {
      return Promise.reject(new Error('unique violation'));
    }
    this.rows.push({ ...row });
    return Promise.resolve();
  }
  deleteStagedDSKeyHistory() {
    this.rows = this.rows.filter((r) => !r.staged);
    return Promise.resolve();
  }
  unstageDSKeyHistory(epoch: number) {
    for (const r of this.rows) if (r.epoch === epoch) r.staged = false;
    return Promise.resolve();
  }
}

const seed = (b: number) => btoa(String.fromCharCode(...new Uint8Array(32).fill(b)));
async function keypair(b: number) {
  const priv = seed(b);
  return { priv, pub: sshFromRaw(await publicKeyBase64FromPrivate(priv)) + ' ds.example' };
}
const DS = 'https://ds.example';

Deno.test('ds key handover: the canonical bytes and signature match the shared fixture', async () => {
  assertEquals(handoverCanonicalJSON(FIXTURE.fields), FIXTURE.canonical);
  const sig = await createServiceAttestation(FIXTURE.canonical, FIXTURE.old_private_key_seed_base64, DS_KEY_HANDOVER_NAMESPACE);
  assertEquals(sig, FIXTURE.transition_sig);
  assert(await verifyEd25519Signature(FIXTURE.canonical, sig, FIXTURE.fields.old_key, DS_KEY_HANDOVER_NAMESPACE));
});

Deno.test('ds key handover: a handover signature never verifies as a file signature, nor the reverse', async () => {
  assert(!(await verifyEd25519Signature(FIXTURE.canonical, FIXTURE.transition_sig, FIXTURE.fields.old_key)));
  const fileSig = await createServiceAttestation(FIXTURE.canonical, FIXTURE.old_private_key_seed_base64);
  assert(!(await verifyEd25519Signature(FIXTURE.canonical, fileSig, FIXTURE.fields.old_key, DS_KEY_HANDOVER_NAMESPACE)));
});

Deno.test('ds key history: the first boot writes genesis, and a never-rotated DS publishes an empty history', async () => {
  const store = new MemoryStore();
  const a = await keypair(1);
  const out = await reconcileAtBoot(store, { keyId: 'ds-a', publicKey: a.pub, genesisValidFrom: '2026-02-01T00:00:00.000Z' });
  assertEquals(out.outcome, 'genesis');
  const doc = buildHistoryDocument(await store.listDSKeyHistory())!;
  assertEquals(doc.history, []);
  assertEquals(doc.current, { epoch: 0, key_id: 'ds-a', key: a.pub, valid_from: '2026-02-01T00:00:00.000Z', transition_sig: null });
  assertEquals(JSON.stringify(doc.current.transition_sig), 'null');
  assertEquals((await reconcileAtBoot(store, { keyId: 'ds-a', publicKey: a.pub, genesisValidFrom: 'x' })).outcome, 'unchanged');
});

Deno.test('ds key history: a rotation is staged by the old key and published only when the DS runs the new one', async () => {
  const store = new MemoryStore();
  const a = await keypair(1);
  const b = await keypair(2);
  await reconcileAtBoot(store, { keyId: 'ds-a', publicKey: a.pub, genesisValidFrom: '2026-02-01T00:00:00.000Z' });

  const staged = await stageHandover(store, { dsPrivateKey: a.priv, dsPublicUrl: DS + '/' }, { key_id: 'ds-b', public_key: b.pub },
    new Date('2027-01-15T12:00:00Z'));
  assert(staged.ok);
  // Staged: not published yet, so the published head is still the running key.
  assertEquals(buildHistoryDocument(await store.listDSKeyHistory())!.current.key_id, 'ds-a');
  // A boot still on the old key changes nothing.
  assertEquals((await reconcileAtBoot(store, { keyId: 'ds-a', publicKey: a.pub, genesisValidFrom: 'x' })).outcome, 'unchanged');

  const out = await reconcileAtBoot(store, { keyId: 'ds-b', publicKey: b.pub, genesisValidFrom: 'x' });
  assertEquals(out.outcome, 'promoted');
  const doc = buildHistoryDocument(await store.listDSKeyHistory())!;
  assertEquals(doc.current.key_id, 'ds-b');
  assertEquals(doc.history[0].key_id, 'ds-a');
  assertEquals(doc.history[0].valid_until, '2027-01-15T12:00:00.000Z');
  assertEquals(await verifyHistoryDocument(doc, DS), null);
});

Deno.test('ds key history: a handover is refused unless the running key is the head, and never reuses an id', async () => {
  const store = new MemoryStore();
  const a = await keypair(1);
  const b = await keypair(2);
  const c = await keypair(3);
  assertEquals((await stageHandover(store, { dsPrivateKey: a.priv, dsPublicUrl: DS }, { key_id: 'ds-b', public_key: b.pub })).ok, false);
  await reconcileAtBoot(store, { keyId: 'ds-a', publicKey: a.pub, genesisValidFrom: '2026-02-01T00:00:00.000Z' });
  const wrong = await stageHandover(store, { dsPrivateKey: c.priv, dsPublicUrl: DS }, { key_id: 'ds-b', public_key: b.pub });
  assert(!wrong.ok && wrong.status === 409);
  const reused = await stageHandover(store, { dsPrivateKey: a.priv, dsPublicUrl: DS }, { key_id: 'ds-a', public_key: b.pub });
  assert(!reused.ok && reused.status === 409);
  const bad = await stageHandover(store, { dsPrivateKey: a.priv, dsPublicUrl: DS }, { key_id: 'ds b', public_key: b.pub });
  assert(!bad.ok && bad.status === 400);
});

Deno.test('ds key history: a DS rotated without a handover reports the mismatch and rewrites nothing', async () => {
  const store = new MemoryStore();
  const a = await keypair(1);
  const b = await keypair(2);
  await reconcileAtBoot(store, { keyId: 'ds-a', publicKey: a.pub, genesisValidFrom: '2026-02-01T00:00:00.000Z' });
  const before = await store.listDSKeyHistory();
  const out = await reconcileAtBoot(store, { keyId: 'ds-b', publicKey: b.pub, genesisValidFrom: 'x' });
  assertEquals(out.outcome, 'head-mismatch');
  assertEquals(await store.listDSKeyHistory(), before);
});

Deno.test('ds key history: a tampered handover is caught by the walk', async () => {
  const store = new MemoryStore();
  const a = await keypair(1);
  const b = await keypair(2);
  await reconcileAtBoot(store, { keyId: 'ds-a', publicKey: a.pub, genesisValidFrom: '2026-02-01T00:00:00.000Z' });
  await stageHandover(store, { dsPrivateKey: a.priv, dsPublicUrl: DS }, { key_id: 'ds-b', public_key: b.pub });
  await reconcileAtBoot(store, { keyId: 'ds-b', publicKey: b.pub, genesisValidFrom: 'x' });
  const doc = buildHistoryDocument(await store.listDSKeyHistory())!;
  doc.current.key_id = 'ds-evil';
  assert((await verifyHistoryDocument(doc, DS)) !== null);
});

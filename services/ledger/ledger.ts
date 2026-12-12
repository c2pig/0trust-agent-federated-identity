import type { EvidenceState, LedgerEvent, SealedBatch } from '../../src/contracts/afiContract.ts';
import type { KmsSigner } from '../kms/signer.ts';
import { canonicalJsonStringify, sha256Hex } from '../shared/crypto.ts';
import { withModule } from '@c2pig/lab-runtime';

export const GENESIS = '0'.repeat(64);
export type NewLedgerEvent = Omit<LedgerEvent, 'seq' | 'at' | 'prev_hash' | 'hash' | 'sig'>;

const body = (e: Omit<LedgerEvent, 'hash' | 'sig'>) => canonicalJsonStringify(e);

export function emptyEvidence(): EvidenceState {
  return { plainLog: [], ledger: [], batches: [], reconciliation: null, lastVerify: null, sampled: null, exportPack: null, auditQueries: [] };
}

/** Pseudonymous user id: stable, not reversible without the lab salt. */
export async function pseudonym(email: string): Promise<string> {
  return `u_${(await sha256Hex(`afi-lab-salt:${email}`)).slice(0, 12)}`;
}

/** Append a hash-chained, KMS-signed row. The ledger writer can only append. */
async function appendLedgerInner0(ev: EvidenceState, signer: KmsSigner, e: NewLedgerEvent): Promise<LedgerEvent> {
  const prev = ev.ledger.length ? ev.ledger[ev.ledger.length - 1] : null;
  const base = { seq: ev.ledger.length + 1, at: new Date().toISOString(), ...e, prev_hash: prev ? prev.hash : GENESIS };
  const hash = await sha256Hex(body(base));
  const { jws } = await signer.sign('ledger+jwt', { hash, seq: base.seq });
  const row: LedgerEvent = { ...base, hash, sig: jws };
  ev.ledger.push(row);
  return row;
}

/** Verify chain links, recomputed hashes and signatures. Returns the first bad sequence number, if any. */
export async function verifyLedger(ev: EvidenceState, signer: KmsSigner): Promise<{ ok: boolean; firstBadSeq: number | null; checked: number }> {
  let prev = GENESIS;
  for (const row of ev.ledger) {
    const { hash, sig, ...rest } = row;
    const recomputed = await sha256Hex(body(rest));
    const s = await signer.verify(sig);
    const signedHash = (s.claims as { hash?: string } | undefined)?.hash;
    if (row.prev_hash !== prev || recomputed !== hash || !s.valid || signedHash !== hash) return { ok: false, firstBadSeq: row.seq, checked: row.seq };
    prev = hash;
  }
  return { ok: true, firstBadSeq: null, checked: ev.ledger.length };
}

async function merkleRoot(hashes: string[]): Promise<string> {
  let level = hashes.length ? hashes : [GENESIS];
  while (level.length > 1) {
    const next: string[] = [];
    for (let i = 0; i < level.length; i += 2) next.push(await sha256Hex(level[i] + (level[i + 1] ?? level[i])));
    level = next;
  }
  return level[0];
}

/** Seal everything appended since the last batch into a signed Merkle batch. Durable and locked when the evidence bucket is configured. */
export interface SealOptions { retentionDays?: number; mode?: SealedBatch['mode'] }
export async function sealBatch(ev: EvidenceState, signer: KmsSigner, opts: SealOptions = {}): Promise<SealedBatch | null> {
  const days = opts.retentionDays ?? 90;
  const mode = opts.mode ?? 'object-lock-emulated';
  const from = (ev.batches.at(-1)?.toSeq ?? 0) + 1;
  const rows = ev.ledger.filter((r) => r.seq >= from);
  if (!rows.length) return null;
  const root = await merkleRoot(rows.map((r) => r.hash));
  const id = `batch_${String(ev.batches.length + 1).padStart(3, '0')}`;
  const { jws } = await signer.sign('batch+jwt', { id, root, from, to: rows.at(-1)!.seq });
  const batch: SealedBatch = {
    id, fromSeq: from, toSeq: rows.at(-1)!.seq, merkleRoot: root, sig: jws,
    retention: mode === 'gcs-retention-lock'
      ? `Retention lock · ${days} days (bucket policy locked; 7 years is the production target, not this claim)`
      : `Emulated retention · ${days} days (no durable bucket in this environment)`,
    mode,
    lockedUntil: new Date(Date.now() + days * 86_400_000).toISOString()
  };
  ev.batches.push(batch);
  return batch;
}

/** Verify sealed batches against the live ledger. */
export async function verifyBatches(ev: EvidenceState, signer: KmsSigner): Promise<boolean> {
  for (const b of ev.batches) {
    const rows = ev.ledger.filter((r) => r.seq >= b.fromSeq && r.seq <= b.toSeq);
    if ((await merkleRoot(rows.map((r) => r.hash))) !== b.merkleRoot) return false;
    if (!(await signer.verify(b.sig)).valid) return false;
  }
  return true;
}

/** Module-level span for the service map: caller to ledger. */
export function appendLedger(...args: Parameters<typeof appendLedgerInner0>) {
  return withModule('ledger', () => appendLedgerInner0(...args));
}

/**
 * Durable evidence store (J09 phase 3). Signed ledger rows and sealed batches are copied to a Cloud Storage bucket with a locked
 * retention policy (WORM): objects cannot be deleted or overwritten until the retention period ends. The runtime service account
 * holds objectCreator only, and every write is create-only (ifGenerationMatch=0). The claim is 90 days (KB, 2026-12-09); 7 years
 * is the production target, not what this bucket promises.
 *
 * Without EVIDENCE_BUCKET (tests, the Pages fallback, local dev) an in-memory double is used and /status says so.
 * Demo choice (KB): a failed evidence write does not fail the action. It is counted and raised as a critical event.
 */
import { getGcpAccessToken, type GcpAuthEnv, tracedFetch } from '@c2pig/lab-runtime';
import type { LedgerEvent, SealedBatch } from '../../src/contracts/afiContract.ts';
import { rid } from '../shared/crypto.ts';
import { count, type TelemetrySink } from '../telemetry/sink.ts';
import { withSessionBucket } from './sessionBucket.ts';

export const EVIDENCE_SCHEMA = 'afi.evidence/v1';
export const DEFAULT_RETENTION_DAYS = 90;

export interface EvidenceEnv extends GcpAuthEnv {
  EVIDENCE_BUCKET?: string; EVIDENCE_RETENTION_DAYS?: string;
  GCP_PROJECT_ID?: string; EVIDENCE_SESSION_BUCKETS?: string; EVIDENCE_SESSION_LOCATION?: string; EVIDENCE_SESSION_DAILY_MAX?: string;
}
export type EvidenceMode = 'gcs-retention-lock' | 'memory-sandbox';
export interface EvidenceStore {
  mode: EvidenceMode;
  retentionDays: number;
  /** Create-only write. Resolves when the object exists with this content (an identical retry is a success). */
  put(key: string, body: unknown): Promise<void>;
}

export type EvidenceItem =
  | { kind: 'rows'; session: string; rows: LedgerEvent[] }
  | { kind: 'batch'; session: string; batch: SealedBatch };

const sessionKey = (s: string) => s.replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 64) || 'default';

/** Object key for an item. Rows carry the last hash so a retry is identical and a reset session never collides. */
export function evidenceKey(item: EvidenceItem): string {
  if (item.kind === 'batch') return `batches/${sessionKey(item.session)}/${item.batch.id}-${item.batch.merkleRoot.slice(0, 12)}.json`;
  const first = item.rows[0], last = item.rows.at(-1)!;
  return `ledger/${sessionKey(item.session)}/${String(first.seq).padStart(6, '0')}-${String(last.seq).padStart(6, '0')}-${last.hash.slice(0, 12)}.json`;
}

export const memoryObjects = new Map<string, string>();

export class MemoryEvidenceStore implements EvidenceStore {
  mode: EvidenceMode = 'memory-sandbox';
  retentionDays: number;
  constructor(retentionDays = DEFAULT_RETENTION_DAYS) { this.retentionDays = retentionDays; }
  async put(key: string, body: unknown): Promise<void> {
    const text = JSON.stringify(body);
    const existing = memoryObjects.get(key);
    if (existing !== undefined && existing !== text) throw new Error('object exists with different content');
    memoryObjects.set(key, text);
  }
}

export class GcsEvidenceStore implements EvidenceStore {
  mode: EvidenceMode = 'gcs-retention-lock';
  retentionDays: number;
  private bucket: string;
  private env: EvidenceEnv;
  private fetchImpl: typeof fetch;
  constructor(env: EvidenceEnv, bucket: string, retentionDays: number, fetchImpl: typeof fetch = fetch) {
    this.env = env; this.bucket = bucket; this.retentionDays = retentionDays; this.fetchImpl = fetchImpl;
  }
  async put(key: string, body: unknown): Promise<void> {
    const token = await getGcpAccessToken(this.env);
    if (!token) throw new Error('no GCP access token');
    const url = `https://storage.googleapis.com/upload/storage/v1/b/${encodeURIComponent(this.bucket)}/o?uploadType=media&ifGenerationMatch=0&name=${encodeURIComponent(key)}`;
    const res = await tracedFetch('gcs', url, { method: 'POST', headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' }, body: JSON.stringify(body) }, { fetchImpl: this.fetchImpl });
    // 412: the object already exists. Keys embed the last hash, so it is the same evidence written by an earlier attempt.
    if (res.ok || res.status === 412) return;
    throw new Error(`evidence write failed: HTTP ${res.status}`);
  }
}

let warned = false;
export function createEvidenceStore(env: EvidenceEnv, fetchImpl?: typeof fetch, leaseId?: string): EvidenceStore {
  const days = Number(env.EVIDENCE_RETENTION_DAYS);
  const retentionDays = Number.isFinite(days) && days > 0 ? Math.floor(days) : DEFAULT_RETENTION_DAYS;
  const bucket = env.EVIDENCE_BUCKET?.trim();
  if (bucket) return withSessionBucket(env, new GcsEvidenceStore(env, bucket, retentionDays, fetchImpl), leaseId, fetchImpl);
  const onCloudRun = Boolean((globalThis as { process?: { env?: Record<string, string | undefined> } }).process?.env?.K_SERVICE);
  if (onCloudRun && !warned) { warned = true; console.warn('[agent-federated-identity] EVIDENCE_BUCKET is not set on Cloud Run: evidence is NOT durable'); }
  return new MemoryEvidenceStore(retentionDays);
}

/** Per-request queue of evidence to persist. The handler commits it before the response returns. */
export interface EvidenceQueue { store: EvidenceStore; items: EvidenceItem[] }

/**
 * Write everything queued. Never throws (demo fails open): a failure is counted as afi.evidence.writes{result=failed} and raised
 * as a critical evidence.store_failed event so it cannot go unnoticed.
 */
export async function commitEvidence(q: EvidenceQueue | undefined, trace: { traceId: string; spanId?: string }, sink?: TelemetrySink): Promise<void> {
  if (!q || !q.items.length) return;
  const items = q.items.splice(0);
  await Promise.all(items.map(async (item) => {
    const key = evidenceKey(item);
    try {
      await q.store.put(key, { schema: EVIDENCE_SCHEMA, session: item.session, written_at: new Date().toISOString(), ...(item.kind === 'rows' ? { rows: item.rows } : { batch: item.batch }) });
      count('afi.evidence.writes', { result: 'ok', kind: item.kind });
    } catch (err) {
      count('afi.evidence.writes', { result: 'failed', kind: item.kind });
      console.error(`[agent-federated-identity] evidence write failed for ${item.kind} (${err instanceof Error ? err.message : 'error'}); continuing, demo fails open`);
      sink?.addEvent({
        schema: 'afi.event/v1', event_id: rid('evt'), at: new Date().toISOString(), lab: 'agent-federated-identity', trace_id: trace.traceId, span_id: trace.spanId, session_id: item.session,
        type: 'evidence.store_failed', system: 'evidence-store', action: `put.${item.kind}`, decision: 'info', reason_code: 'EVIDENCE_STORE_FAILED', severity: 'critical', outcome: 'EVIDENCE_STORE_FAILED',
        actor: { user: 'system', agent: 'platform' }, args_digest: '', policy: 'policy@v1', ledger: { written: true }
      });
    }
  }));
}

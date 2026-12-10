import assert from 'node:assert/strict';
import { beforeEach, describe, it } from 'node:test';
import { MemoryEvidenceStore, GcsEvidenceStore, createEvidenceStore } from '../services/evidence/store.ts';
import { SessionEvidenceStore, parseLeaseId, resetSessionBucketsForTests, sessionBucketName, withSessionBucket } from '../services/evidence/sessionBucket.ts';
import { counterValue, resetTelemetryForTests } from '../services/telemetry/sink.ts';

const LEASE = '0123456789abcdef';
const env = { GCP_PROJECT_ID: 'proj', EVIDENCE_BUCKET: 'proj-afi-evidence', EVIDENCE_SESSION_BUCKETS: 'true', GCP_ACCESS_TOKEN: 'tok' } as never;

/** Fake GCS: records calls, can fail selected steps. */
function fakeGcs(opts: { failCreate?: boolean; failLock?: boolean; failSessionWrite?: boolean } = {}) {
  const calls: string[] = [];
  const objects = new Map<string, string>();
  const fetchImpl = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    const m = init?.method ?? 'GET';
    if (url.includes('/storage/v1/b?project=')) { calls.push('create'); return opts.failCreate ? new Response('no', { status: 403 }) : Response.json({ metageneration: '1' }); }
    if (url.includes('lockRetentionPolicy')) { calls.push(`lock:${url.split('ifMetagenerationMatch=')[1]}`); return opts.failLock ? new Response('no', { status: 403 }) : Response.json({}); }
    if (url.includes('/upload/storage/v1/b/')) {
      const bucket = decodeURIComponent(url.split('/b/')[1].split('/')[0]);
      calls.push(`put:${bucket}`);
      if (bucket.startsWith('afi-ev-') && opts.failSessionWrite) return new Response('no', { status: 403 });
      objects.set(`${bucket}/${decodeURIComponent(url.split('name=')[1])}`, String(init?.body));
      return Response.json({});
    }
    throw new Error(`unexpected ${m} ${url}`);
  }) as typeof fetch;
  return { calls, objects, fetchImpl };
}

describe('per-lease evidence bucket', () => {
  beforeEach(() => { resetSessionBucketsForTests(); resetTelemetryForTests(); });

  it('only a router-minted 16 hex lease id is accepted', () => {
    assert.equal(parseLeaseId(LEASE), LEASE);
    assert.equal(parseLeaseId('0123456789ABCDEF'), LEASE);
    for (const bad of [null, undefined, '', 'abc', 'x'.repeat(16), `${LEASE}0`, '../../etc/passwd', 'a-b']) assert.equal(parseLeaseId(bad), undefined);
    assert.equal(sessionBucketName(LEASE), `afi-ev-${LEASE}`);
  });

  it('is off without the flag, without a lease id, or without the shared bucket', () => {
    const shared = new MemoryEvidenceStore();
    assert.equal(withSessionBucket({ ...(env as object), EVIDENCE_SESSION_BUCKETS: undefined } as never, shared, LEASE), shared);
    const gcs = createEvidenceStore(env, fakeGcs().fetchImpl);
    assert.ok(gcs instanceof SessionEvidenceStore === false);
    assert.ok(createEvidenceStore(env, fakeGcs().fetchImpl, LEASE) instanceof SessionEvidenceStore);
    assert.ok(createEvidenceStore({ GCP_PROJECT_ID: 'p', EVIDENCE_SESSION_BUCKETS: 'true' } as never, undefined, LEASE) instanceof MemoryEvidenceStore);
  });

  it('creates the bucket once, locks it, and writes the session and the shared copy', async () => {
    const g = fakeGcs();
    const store = createEvidenceStore(env, g.fetchImpl, LEASE);
    await store.put('ledger/s/1.json', { a: 1 });
    await store.put('ledger/s/2.json', { a: 2 });
    assert.deepEqual(g.calls.filter((c) => c === 'create' || c.startsWith('lock')), ['create', 'lock:1']);
    assert.equal(g.calls.filter((c) => c === `put:afi-ev-${LEASE}`).length, 2);
    assert.equal(g.calls.filter((c) => c === 'put:proj-afi-evidence').length, 2);
    assert.equal(counterValue('afi.evidence.session_bucket', { result: 'ok' }), 2);
  });

  it('falls back to the shared bucket when create or lock fails, and counts it', async () => {
    for (const opts of [{ failCreate: true }, { failLock: true }, { failSessionWrite: true }]) {
      resetSessionBucketsForTests(); resetTelemetryForTests();
      const g = fakeGcs(opts);
      await createEvidenceStore(env, g.fetchImpl, LEASE).put('k.json', { a: 1 });
      assert.ok(g.objects.has('proj-afi-evidence/k.json'), 'shared copy written');
      assert.equal(counterValue('afi.evidence.session_bucket', { result: 'fallback' }), 1);
    }
  });

  it('stops creating buckets at the daily ceiling but keeps writing to the shared bucket', async () => {
    const g = fakeGcs();
    const e = { ...(env as object), EVIDENCE_SESSION_DAILY_MAX: '1' } as never;
    await createEvidenceStore(e, g.fetchImpl, '1111111111111111').put('a.json', {});
    await createEvidenceStore(e, g.fetchImpl, '2222222222222222').put('b.json', {});
    assert.equal(g.calls.filter((c) => c === 'create').length, 1);
    assert.equal(counterValue('afi.evidence.session_bucket', { result: 'ceiling' }), 1);
    assert.ok(g.objects.has('proj-afi-evidence/b.json'));
  });

  it('a failed shared write still surfaces so commitEvidence reports it', async () => {
    const shared = new GcsEvidenceStore(env, 'proj-afi-evidence', 90, (async () => new Response('no', { status: 500 })) as typeof fetch);
    const store = new SessionEvidenceStore(env, shared, LEASE, fakeGcs().fetchImpl);
    await assert.rejects(store.put('k.json', {}), /evidence write failed/);
  });
});

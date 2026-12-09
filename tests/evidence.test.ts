import assert from 'node:assert/strict';
import { beforeEach, describe, it } from 'node:test';
import { MemoryKvAdapter } from '@c2pig/lab-runtime';
import { createCloudRunApp, runtimeExtras } from '../server/app.ts';
import { GENESIS } from '../services/ledger/ledger.ts';
import { evidenceKey, memoryObjects } from '../services/evidence/store.ts';
import { counterValue, resetTelemetryForTests } from '../services/telemetry/sink.ts';
import { ALL_POLICIES_ON, runAllMissions, type Caller } from './missionFlow.ts';

const P = '/api/agent-federated-identity';
const BASE = { ENVIRONMENT: 'development', LAB_SLUG: 'agent-federated-identity', KMS_SANDBOX_FALLBACK: 'true', AGENT_IDENTITY_SANDBOX_FALLBACK: 'true', SERVICENOW_CLONE_ONLY: 'true' };

function caller(sid: string, env: Record<string, string> = BASE, fetchImpl?: typeof fetch): Caller {
  const app = createCloudRunApp({ env, kv: new MemoryKvAdapter({ labSlug: 'agent-federated-identity' }), fetchImpl });
  return (method, path, body) => Promise.resolve(app.request(`http://localhost:6188${P}${path}`, { method, headers: { 'Content-Type': 'application/json', 'X-Session-Id': sid }, body: body ? JSON.stringify({ session_id: sid, ...body }) : undefined }));
}
const post = async (call: Caller, path: string, body: Record<string, unknown>) => (await call('POST', path, body)).json() as Promise<any>;
const stored = (prefix: string) => [...memoryObjects.entries()].filter(([k]) => k.startsWith(prefix)).map(([k, v]) => ({ key: k, ...JSON.parse(v) }));

beforeEach(() => { memoryObjects.clear(); resetTelemetryForTests(); });

describe('durable evidence store', () => {
  it('copies every signed ledger row and sealed batch to the store, as one continuous chain', async () => {
    const call = caller('ev_flow');
    await post(call, '/policy', { policies: ALL_POLICIES_ON });
    await post(call, '/agent/run', { scenario: 'onboard_po', user: 'maya' });
    await post(call, '/approval/decide', { proposalId: (await (await call('GET', '/state')).json() as any).proposals[0].id, approver: 'sam', decision: 'approve', basis: 'canonical' });
    const sealed = await post(call, '/evidence/seal', {});
    assert.equal(sealed.outcomeCode, 'SEALED');

    const rows = stored('ledger/ev_flow/').flatMap((o) => o.rows as any[]).sort((a, b) => a.seq - b.seq);
    assert.ok(rows.length >= 6);
    let prev = GENESIS;
    rows.forEach((r, i) => { assert.equal(r.seq, i + 1, 'no gaps'); assert.equal(r.prev_hash, prev, `chain breaks at ${r.seq}`); prev = r.hash; });
    const state = (await (await call('GET', '/state')).json()) as any;
    assert.deepEqual(rows.map((r) => r.hash), state.evidence.ledger.map((r: any) => r.hash), 'the store matches the live ledger');

    const [batch] = stored('batches/ev_flow/');
    assert.equal(batch.batch.fromSeq, 1);
    assert.match(batch.batch.retention, /90 days/);
    assert.doesNotMatch(JSON.stringify([...memoryObjects.values()]), /7 years/);
    assert.equal(batch.key, evidenceKey({ kind: 'batch', session: 'ev_flow', batch: batch.batch }));
    assert.ok(counterValue('afi.evidence.writes', { result: 'ok', kind: 'rows' }) >= 1);
  });

  it('stores nothing sensitive: pseudonyms, hashes and signatures only', async () => {
    await runAllMissions(caller('ev_priv'));
    const wire = [...memoryObjects.values()].join('\n');
    assert.ok(wire.length > 2000);
    assert.doesNotMatch(wire, /@fincore\.example|svc-procure-static-key|GB29 NWBK|GB00 EVIL/);
  });

  it('a reset session writes new evidence under new keys and never overwrites the old', async () => {
    const call = caller('ev_reset');
    await post(call, '/policy', { policies: ALL_POLICIES_ON });
    await post(call, '/agent/run', { scenario: 'onboard_po', user: 'maya' });
    const before = new Map(memoryObjects);
    await post(call, '/reset', {});
    await post(call, '/policy', { policies: ALL_POLICIES_ON });
    await post(call, '/agent/run', { scenario: 'onboard_po', user: 'devon' });
    for (const [k, v] of before) assert.equal(memoryObjects.get(k), v, `${k} was changed`);
    assert.ok(memoryObjects.size > before.size);
  });

  it('GCS mode: create-only writes with the runtime identity, batches marked as retention locked', async () => {
    const calls: Array<{ url: string; auth: string | null }> = [];
    const fetchImpl = (async (url: string, init: RequestInit) => { calls.push({ url, auth: new Headers(init.headers).get('authorization') }); return new Response('{}', { status: 200 }); }) as unknown as typeof fetch;
    const call = caller('ev_gcs', { ...BASE, EVIDENCE_BUCKET: 'test-evidence', GCP_ACCESS_TOKEN: 'tok-123' }, fetchImpl);
    await post(call, '/policy', { policies: ALL_POLICIES_ON });
    await post(call, '/agent/run', { scenario: 'onboard_po', user: 'maya' });
    await post(call, '/evidence/seal', {});
    assert.ok(calls.length >= 2);
    for (const c of calls) {
      assert.match(c.url, /^https:\/\/storage\.googleapis\.com\/upload\/storage\/v1\/b\/test-evidence\/o\?uploadType=media&ifGenerationMatch=0&name=/);
      assert.equal(c.auth, 'Bearer tok-123');
    }
    const state = (await (await call('GET', '/state')).json()) as any;
    assert.equal(state.evidence.batches[0].mode, 'gcs-retention-lock');
    assert.ok(Math.abs(Date.parse(state.evidence.batches[0].lockedUntil) - (Date.now() + 90 * 86_400_000)) < 60_000);
    const status = (await (await call('GET', '/status')).json()) as any;
    assert.deepEqual(status.evidence, { mode: 'gcs-retention-lock', retentionDays: 90 });
    assert.equal(memoryObjects.size, 0, 'nothing went to the in-memory double');
  });

  it('GCS mode: an object that already exists counts as written (identical retry)', async () => {
    const fetchImpl = (async () => new Response('exists', { status: 412 })) as unknown as typeof fetch;
    const call = caller('ev_412', { ...BASE, EVIDENCE_BUCKET: 'b', GCP_ACCESS_TOKEN: 't' }, fetchImpl);
    await post(call, '/policy', { policies: ALL_POLICIES_ON });
    assert.equal(counterValue('afi.evidence.writes', { result: 'failed' }), 0);
  });

  it('a failing store never fails the action (demo fails open) and is counted and raised', async () => {
    const fetchImpl = (async () => new Response('denied', { status: 403 })) as unknown as typeof fetch;
    const call = caller('ev_fail', { ...BASE, EVIDENCE_BUCKET: 'b', GCP_ACCESS_TOKEN: 't', OTLP_ENDPOINT: 'https://otlp.test/otlp' }, fetchImpl);
    await post(call, '/policy', { policies: ALL_POLICIES_ON });
    const r = await call('POST', '/agent/run', { scenario: 'onboard_po', user: 'maya' });
    assert.equal(r.status, 200);
    assert.ok(counterValue('afi.evidence.writes', { result: 'failed' }) >= 1);
  });

  it('status reports the in-memory double when no bucket is configured', async () => {
    const status = (await (await caller('ev_status')('GET', '/status')).json()) as any;
    assert.deepEqual(status.evidence, { mode: 'memory-sandbox', retentionDays: 90 });
  });
});

it('Cloud Run env pass-through includes the evidence and OTLP timeout settings', () => {
  const prev = { b: process.env.EVIDENCE_BUCKET, d: process.env.EVIDENCE_RETENTION_DAYS, t: process.env.OTLP_FLUSH_TIMEOUT_MS };
  process.env.EVIDENCE_BUCKET = 'b'; process.env.EVIDENCE_RETENTION_DAYS = '90'; process.env.OTLP_FLUSH_TIMEOUT_MS = '2500';
  try {
    const e = runtimeExtras() as Record<string, string | undefined>;
    assert.equal(e.EVIDENCE_BUCKET, 'b');
    assert.equal(e.EVIDENCE_RETENTION_DAYS, '90');
    assert.equal(e.OTLP_FLUSH_TIMEOUT_MS, '2500');
  } finally {
    for (const [k, v] of [['EVIDENCE_BUCKET', prev.b], ['EVIDENCE_RETENTION_DAYS', prev.d], ['OTLP_FLUSH_TIMEOUT_MS', prev.t]] as const) { if (v === undefined) delete process.env[k]; else process.env[k] = v; }
  }
});

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { AGENT } from '../src/contracts/afiContract.ts';
import { GoogleAgentIdentityVerifier, SandboxAgentIdentity } from '../services/identity/agentIdentity.ts';
import { KmsSigner } from '../services/kms/signer.ts';
import { appendLedger, emptyEvidence, sealBatch, verifyBatches, verifyLedger } from '../services/ledger/ledger.ts';
import { createServiceNowRecord, resetServiceNowCache, resolveServiceNowCredentials } from '../services/targets/servicenow.ts';

const sandbox = () => new KmsSigner({ KMS_SANDBOX_FALLBACK: 'true' }, undefined, 'test');
const row = (action: string) => ({ type: 't', user: 'u_1', agent: 'a', system: 's', action, outcome: 'ok', args_digest: 'd', policy: 'p', trace_id: 't' });

describe('ledger', () => {
  it('chains, verifies, detects edits and re-chaining, seals batches', async () => {
    const signer = sandbox();
    const ev = emptyEvidence();
    for (const a of ['a', 'b', 'c']) await appendLedger(ev, signer, row(a));
    assert.equal((await verifyLedger(ev, signer)).ok, true);
    await sealBatch(ev, signer);
    assert.equal(await verifyBatches(ev, signer), true);
    ev.ledger[1].outcome = 'rejected';
    const bad = await verifyLedger(ev, signer);
    assert.equal(bad.ok, false);
    assert.equal(bad.firstBadSeq, 2);
  });
  it('rejects a deleted middle row', async () => {
    const signer = sandbox();
    const ev = emptyEvidence();
    for (const a of ['a', 'b', 'c']) await appendLedger(ev, signer, row(a));
    ev.ledger.splice(1, 1);
    assert.equal((await verifyLedger(ev, signer)).firstBadSeq, 3);
  });
});

describe('agent identity', () => {
  it('sandbox verifier accepts only registered SPIFFE ids and rejects forgeries', async () => {
    const signer = sandbox();
    const id = new SandboxAgentIdentity(signer);
    assert.equal((await id.verify(await id.issueCredential())).spiffeId, AGENT.spiffeId);
    assert.equal((await id.verify(await id.issueCredential('spiffe://evil.example/agent'))).reason, 'UNKNOWN_SPIFFE_ID');
    const other = new SandboxAgentIdentity(sandbox());
    assert.equal((await id.verify(await other.issueCredential())).reason, 'BAD_SIGNATURE');
    assert.equal((await id.verify('svc-static-key')).ok, false);
  });
  it('Google verifier fails closed on malformed or unknown credentials', async () => {
    const v = new GoogleAgentIdentityVerifier('https://broker.example', {}, (async () => Response.json({ keys: [] })) as typeof fetch);
    assert.equal((await v.verify(undefined)).ok, false);
    assert.equal((await v.verify('a.b')).ok, false);
    assert.equal((await v.verify('x.y.z')).ok, false);
  });
});

describe('servicenow adapter', () => {
  it('uses the clone without credentials and falls back when the PDI is down', async () => {
    assert.equal((await createServiceNowRecord({}, 'sc_request', {})).system, 'servicenow-clone');
    const down = (async () => new Response('x', { status: 503 })) as typeof fetch;
    const r = await createServiceNowRecord({ SERVICENOW_INSTANCE_URL: 'https://pdi.example', SERVICENOW_CREDENTIALS: '{"user":"integ","password":"x"}' }, 'task', {}, down);
    assert.equal(r.system, 'servicenow-clone');
    const up = (async () => Response.json({ result: { number: 'REQ0010001' } }, { status: 201 })) as typeof fetch;
    const r2 = await createServiceNowRecord({ SERVICENOW_INSTANCE_URL: 'https://pdi.example', SERVICENOW_CREDENTIALS: '{"user":"integ","password":"x"}' }, 'sc_request', {}, up);
    assert.deepEqual(r2, { number: 'REQ0010001', system: 'servicenow-pdi' });
  });
});

describe('servicenow credentials from Secret Manager', () => {
  const env = { SERVICENOW_INSTANCE_URL: 'https://pdi.example', GCP_PROJECT_ID: 'p1', GCP_ACCESS_TOKEN: 'tok' };
  it('reads the latest version at runtime and caches it', async () => {
    resetServiceNowCache();
    let calls = 0;
    const sm = (async (url: string | URL | Request) => {
      calls++;
      assert.match(String(url), /projects\/p1\/secrets\/afi-servicenow-integration\/versions\/latest:access$/);
      return Response.json({ payload: { data: btoa('{"user":"integ","password":"x"}') } });
    }) as typeof fetch;
    assert.deepEqual(await resolveServiceNowCredentials(env, sm), { user: 'integ', password: 'x' });
    await resolveServiceNowCredentials(env, sm);
    assert.equal(calls, 1);
  });
  it('stays on the clone when no version exists yet', async () => {
    resetServiceNowCache();
    const none = (async () => new Response('', { status: 404 })) as unknown as typeof fetch;
    assert.equal(await resolveServiceNowCredentials(env, none), null);
    assert.equal((await createServiceNowRecord(env, 'task', {}, none)).system, 'servicenow-clone');
  });
  it('never reads the secret when the clone is forced', async () => {
    resetServiceNowCache();
    const boom = (async () => { throw new Error('should not fetch'); }) as unknown as typeof fetch;
    assert.equal(await resolveServiceNowCredentials({ ...env, SERVICENOW_CLONE_ONLY: 'true' }, boom), null);
  });
});

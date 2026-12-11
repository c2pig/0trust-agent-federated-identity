import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { MemoryKvAdapter } from '@c2pig/lab-runtime';
import { onRequest as pagesOnRequest } from '../functions/api/agent-federated-identity/[[route]].ts';
import { createCloudRunApp } from '../server/app.ts';
import { ALL_POLICIES_ON, checkJwks, checkOnboardRetry, runAllMissions, runExportFlow, type Caller, type R } from './missionFlow.ts';

const P = '/api/agent-federated-identity';
const ENV = { ENVIRONMENT: 'development', LAB_SLUG: 'agent-federated-identity', KMS_SANDBOX_FALLBACK: 'true', AGENT_IDENTITY_SANDBOX_FALLBACK: 'true', SERVICENOW_CLONE_ONLY: 'true' };

function cloudRunCaller(sid: string): Caller {
  const kv = new MemoryKvAdapter({ labSlug: 'agent-federated-identity' });
  const app = createCloudRunApp({ env: ENV, kv });
  return (method, path, body) =>
    Promise.resolve(app.request(`http://localhost:6188${P}${path}`, { method, headers: { 'Content-Type': 'application/json', 'X-Session-Id': sid }, body: body ? JSON.stringify({ session_id: sid, ...body }) : undefined }));
}
function pagesCaller(sid: string): Caller {
  const kv = new MemoryKvAdapter({ labSlug: 'agent-federated-identity' });
  return (method, path, body) =>
    pagesOnRequest({
      request: new Request(`https://lab.0trust.dev${P}${path}`, { method, headers: { 'Content-Type': 'application/json', 'X-Session-Id': sid }, body: body ? JSON.stringify({ session_id: sid, ...body }) : undefined }),
      env: { ENVIRONMENT: 'development', LAB_SLUG: 'agent-federated-identity', STATE_KV: kv }
    });
}

describe('Workbench 5 missions M1-M4 (offline doubles)', () => {
  it('a retried onboarding does not create a second vendor or PO', async () => {
    await checkOnboardRetry(cloudRunCaller('retry_cr'));
  });
  it('an identical request that overlaps a running one is refused with 409 REQUEST_IN_PROGRESS', async () => {
    const call = cloudRunCaller('overlap_cr');
    const body = { scenario: 'onboard_po', user: 'maya' };
    const [a, b] = await Promise.all([call('POST', '/agent/run', body), call('POST', '/agent/run', body)]);
    const codes = [a.status, b.status].sort();
    assert.deepEqual(codes.map((c) => c === 409), [false, true], `statuses ${codes}`);
    const refused = await (a.status === 409 ? a : b).json();
    assert.equal(refused.outcomeCode, 'REQUEST_IN_PROGRESS');
    const after = await call('POST', '/agent/run', body);
    assert.notEqual(after.status, 409, 'the guard releases when the first run finishes');
  });
  it('cloud run origin: all four missions', async () => {
    const state = await runAllMissions(cloudRunCaller('e2e_cr'));
    assert.equal(state.missionAudit.m1.passed, true);
    assert.equal(state.missionAudit.m2.passed, true);
    assert.equal(state.missionAudit.m3.passed, true);
    assert.equal(state.missionAudit.m4.tamperDetected400, true);
    assert.equal(state.missionAudit.m4.archive403, true);
    assert.equal(state.missionAudit.m4.gap409, true);
    assert.equal(state.missionAudit.m4.revoked401, true);
  });

  it('auditor export on an untampered session + ISO/SOX pack', async () => {
    await runExportFlow(cloudRunCaller('e2e_export'));
  });

  it('JWKS endpoint serves the delegated-token public key', async () => {
    await checkJwks(cloudRunCaller('e2e_jwks'));
  });

  it('status endpoint reports which parts are real and which are doubles', async () => {
    const body = (await (await cloudRunCaller('e2e_status')('GET', '/status')).json()) as Record<string, any>;
    assert.deepEqual(body.signers, { token: 'ephemeral-p256-sandbox', approval: 'ephemeral-p256-sandbox', ledger: 'ephemeral-p256-sandbox' });
    assert.equal(body.agentIdentity, 'sandbox-agent-identity');
    assert.equal(body.serviceNow, 'clone');
    assert.equal(body.allReal, false);
  });

  it('pages fallback runs the same hardened flow', async () => {
    const call = pagesCaller('e2e_pages');
    const post = async (path: string, body: Record<string, unknown>) => (await (await call('POST', path, body)).json()) as R;
    await post('/policy', { policies: { identity: ALL_POLICIES_ON.identity } });
    const r = await post('/agent/run', { scenario: 'onboard_po', user: 'maya' });
    assert.equal(r.httpStatus, 200);
    assert.equal(r.state.missionAudit.m1.onboardOk200, true);
  });

  it('GET /state leaves KV empty for uninitialized sessions and pages fallback enforces X-Lab-Router-Secret in production', async () => {
    const kv = new MemoryKvAdapter({ labSlug: 'agent-federated-identity' });
    const app = createCloudRunApp({ env: ENV, kv });
    const stateRes = await app.request(`http://localhost:6188${P}/state?session=uninit_cr`);
    assert.equal(stateRes.status, 200);
    assert.equal(await kv.get('lab:agent-federated-identity:uninit_cr'), null);

    const secret = 'afi-test-router-secret-0123456789';
    const prodMissing = await pagesOnRequest({
      request: new Request(`https://lab.0trust.dev${P}/state?session=uninit_cf`),
      env: { ENVIRONMENT: 'production', LAB_SLUG: 'agent-federated-identity', LAB_ROUTER_SECRET: secret, STATE_KV: kv }
    });
    assert.equal(prodMissing.status, 403);
    assert.deepEqual(await prodMissing.json(), { error: 'FORBIDDEN_DIRECT_ORIGIN' });

    const prodValid = await pagesOnRequest({
      request: new Request(`https://lab.0trust.dev${P}/state?session=uninit_cf`, {
        headers: { 'x-lab-router-secret': secret }
      }),
      env: { ENVIRONMENT: 'production', LAB_SLUG: 'agent-federated-identity', LAB_ROUTER_SECRET: secret, STATE_KV: kv }
    });
    assert.equal(prodValid.status, 200);
    assert.equal(await kv.get('lab:agent-federated-identity:uninit_cf'), null);
  });
});

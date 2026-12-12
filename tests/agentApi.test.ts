import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { MemoryKvAdapter } from '@c2pig/lab-runtime';
import { handleAgentApi } from '../server/agentApi.ts';
import { createDefaultSessionState, loadSessionState, saveSessionState, updatePolicies } from '../server/engine/afiEngine.ts';
import { createRuntime, toDeps } from '../server/engine/runtime.ts';
import type { AfiRuntimeEnv } from '../server/handler.ts';
import { classify } from '../services/telemetry/reasonCodes.ts';
import { counterValue } from '../services/telemetry/sink.ts';
import { ALL_POLICIES_ON } from './missionFlow.ts';

const ENV = { ENVIRONMENT: 'development', LAB_SLUG: 'agent-federated-identity', KMS_SANDBOX_FALLBACK: 'true', AGENT_IDENTITY_SANDBOX_FALLBACK: 'true', SERVICENOW_CLONE_ONLY: 'true' };
const TP = '00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01';

async function setup(enabled = true) {
  const kv = new MemoryKvAdapter({ labSlug: 'agent-federated-identity' });
  const env = { ...ENV, ...(enabled ? { AGENT_API_ENABLED: 'true' } : {}), STATE_KV: kv } as unknown as AfiRuntimeEnv;
  const rt = createRuntime(env);
  const deps = toDeps(rt, env);
  const state = await createDefaultSessionState('s1', deps);
  await saveSessionState(kv, await updatePolicies(state, ALL_POLICIES_ON, TP, deps));
  const call = (path: string, body: unknown, headers: Record<string, string> = {}) =>
    handleAgentApi(new Request(`https://x.example/agent-api/${path}`, { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify(body) }), env, (e) => toDeps(rt, e));
  return { kv, rt, deps, call };
}

describe('agent-only API (release 2.5, PR A)', () => {
  it('is off unless AGENT_API_ENABLED=true', async () => {
    const { call } = await setup(false);
    assert.equal((await call('exchange', {})).status, 404);
  });

  it('rejects an exchange without an attested agent credential', async () => {
    const { call } = await setup();
    const r = await call('exchange', { sessionId: 's1', user: 'maya', audience: 'servicenow', scopes: ['request:create'] });
    assert.equal(r.status, 401);
    assert.equal(((await r.json()) as { error: string }).error, 'UNATTESTED_WORKLOAD');
  });

  it('exchange then MCP tool calls run the onboarding with the delegation token in X-Afi-Delegation', async () => {
    const { call, rt, kv, deps } = await setup();
    const cred = await rt.sandboxIdentity.issueCredential();
    const ex = async (audience: string, scopes: string[], extra: Record<string, unknown> = {}) => {
      const r = await call('exchange', { sessionId: 's1', user: 'maya', audience, scopes, taskId: 't1', ...extra }, { authorization: `Bearer ${cred}` });
      assert.equal(r.status, 200);
      return ((await r.json()) as { token: string }).token;
    };
    const sn = await ex('servicenow', ['request:create', 'task:update']);
    const or = await ex('oracle', ['vendor:create', 'po:create'], { poMax: 18000, maxAmount: 18000 });
    const rpc = (name: string, token: string) => call('mcp', { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: { taskId: 't1' } } }, { 'x-afi-delegation': token, 'x-session-id': 's1' });

    const list = await call('mcp', { jsonrpc: '2.0', id: 1, method: 'tools/list' });
    assert.equal(((await list.json()) as { result: { tools: unknown[] } }).result.tools.length, 2);

    // A ServiceNow token must not work at Oracle (audience binding holds through MCP too).
    assert.equal((await rpc('oracle_create_vendor_and_po', sn)).status, 403);
    assert.equal((await rpc('servicenow_onboard_vendor', sn)).status, 200);
    assert.equal((await rpc('oracle_create_vendor_and_po', or)).status, 200);
    assert.equal((await call('mcp', { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'servicenow_onboard_vendor' } })).status, 401);

    const state = await loadSessionState(kv, 's1', deps);
    assert.equal(state.targets.pos.at(-1)?.status, 'PENDING_APPROVAL');
  });
});

describe('agent runs the onboarding remotely (release 2.5, PR B)', () => {
  it('the handler delegates onboard_po to the agent, which uses only /agent-api, and the lab reloads the session', async () => {
    const { handleAfiRequest } = await import('../server/handler.ts');
    const kv = new MemoryKvAdapter({ labSlug: 'agent-federated-identity' });
    const env = { ...ENV, AGENT_API_ENABLED: 'true', AGENT_RUNS_REMOTE: 'true', AGENT_API_BASE_URL: 'https://run.example', STATE_KV: kv } as unknown as AfiRuntimeEnv;
    const rt = createRuntime(env);
    let agentCalls = 0;
    // Stand-in for agent/procure_agent.py: same steps, same endpoints, over in-process fetches.
    const agentInvoke = async (method: string, input: Record<string, unknown>) => {
      agentCalls++;
      assert.equal(method, 'onboard_po');
      const cred = await rt.sandboxIdentity.issueCredential();
      const post = (path: string, body: unknown, headers: Record<string, string>) =>
        handleAgentApi(new Request(`https://x.example/agent-api/${path}`, { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify(body) }), env, (e) => toDeps(rt, e));
      for (const [aud, scopes, tool, extra] of [['servicenow', ['request:create', 'task:update'], 'servicenow_onboard_vendor', {}], ['oracle', ['vendor:create', 'po:create'], 'oracle_create_vendor_and_po', { poMax: 18000 }]] as const) {
        const ex = await post('exchange', { sessionId: input.session_id, user: input.user, audience: aud, scopes, taskId: 't9', maxAmount: 18000, ...extra }, { authorization: `Bearer ${cred}` });
        if (ex.status !== 200) return { ok: false, status: ex.status, code: ((await ex.json()) as { error: string }).error };
        const { token } = (await ex.json()) as { token: string };
        const t = await post('mcp', { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: tool, arguments: { taskId: 't9' } } }, { 'x-afi-delegation': token, 'x-session-id': String(input.session_id) });
        if (t.status !== 200) return { ok: false, status: t.status, code: 'TOOL_DENIED' };
      }
      return { ok: true, status: 200 };
    };
    const makeDeps = (e: AfiRuntimeEnv) => ({ ...toDeps(rt, e), agentInvoke });
    const post = (path: string, body: Record<string, unknown>) =>
      handleAfiRequest(new Request(`https://x.example/api/agent-federated-identity${path}`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-session-id': 'r1' }, body: JSON.stringify({ session_id: 'r1', ...body }) }), env, makeDeps);

    // Broken default (policies off): the in-process path runs, the agent is not called.
    assert.equal((await post('/agent/run', { scenario: 'onboard_po', user: 'maya' })).status, 200);
    assert.equal(agentCalls, 0);
    await post('/reset', {});
    await post('/policy', { policies: ALL_POLICIES_ON });
    const r = await post('/agent/run', { scenario: 'onboard_po', user: 'maya' });
    const out = (await r.json()) as { outcomeCode: string; detail?: { remote?: boolean }; state: { targets: { pos: Array<{ status: string }> }; proposals: unknown[]; missionAudit: { m1: { onboardOk200: boolean } } } };
    assert.equal(r.status, 200);
    assert.equal(agentCalls, 1);
    assert.equal(out.detail?.remote, true);
    assert.equal(out.state.targets.pos.at(-1)?.status, 'PENDING_APPROVAL');
    assert.equal(out.state.proposals.length, 1);
    assert.equal(out.state.missionAudit.m1.onboardOk200, true);

    // A retry of the same onboarding (for example after a 504 the caller never saw finish) must not run the agent again.
    const retry = await post('/agent/run', { scenario: 'onboard_po', user: 'maya' });
    const retryOut = (await retry.json()) as { message: string; state: { targets: { pos: unknown[]; vendors: unknown[] } } };
    assert.equal(retry.status, 200);
    assert.equal(agentCalls, 1, 'the agent is not called a second time');
    assert.equal(retryOut.state.targets.pos.length, 1);
    assert.equal(retryOut.state.targets.vendors.length, 1);
    assert.match(retryOut.message, /Already done/);
  });
});

describe('agent API authenticates before it touches state', () => {
  it('writes nothing for unattested exchanges or invalid tool tokens, and refuses the legacy path', async () => {
    const { call, kv, rt } = await setup();
    const keys = async () => JSON.stringify(await (kv as unknown as { list?: () => Promise<unknown> }).list?.());
    const before = await keys();
    // Unattested: no credential, and a forged one.
    for (const authorization of [undefined, 'Bearer svc-static-key']) {
      const r = await call('exchange', { sessionId: 'victim', user: 'maya', audience: 'oracle', scopes: ['po:create'] }, authorization ? { authorization } : {});
      assert.equal(r.status, 401);
    }
    const bad = await call('mcp', { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'servicenow_onboard_vendor' } }, { 'x-afi-delegation': 'x.y.z', 'x-session-id': 'victim' });
    assert.equal(bad.status, 401);
    assert.equal(await keys(), before);
    assert.equal(await kv.get('lab:agent-federated-identity:victim'), null);

    // Broken-by-default policies: the legacy wildcard token is never issued over the agent API.
    const kv2 = new MemoryKvAdapter({ labSlug: 'agent-federated-identity' });
    const env2 = { ...ENV, AGENT_API_ENABLED: 'true', STATE_KV: kv2 } as unknown as AfiRuntimeEnv;
    const rt2 = createRuntime(env2);
    const cred = await rt2.sandboxIdentity.issueCredential();
    const r = await handleAgentApi(new Request('https://x.example/agent-api/exchange', { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${cred}` }, body: JSON.stringify({ sessionId: 's2', user: 'maya', audience: 'oracle', scopes: ['po:create'] }) }), env2, (e) => toDeps(rt2, e));
    assert.equal(r.status, 409);
    void rt;
  });
});

describe('platform egress decisions become decision events (J08)', () => {
  it('an egress denial reported by the agent is counted as EGRESS_DENIED and an allow also records the registry entry', async () => {
    const { handleAfiRequest } = await import('../server/handler.ts');
    const kv = new MemoryKvAdapter({ labSlug: 'agent-federated-identity' });
    const env = { ...ENV, AGENT_API_ENABLED: 'true', AGENT_RUNS_REMOTE: 'true', AGENT_API_BASE_URL: 'https://run.example', STATE_KV: kv } as unknown as AfiRuntimeEnv;
    const rt = createRuntime(env);
    let mode: 'deny' | 'allow' = 'deny';
    const agentInvoke = async () => mode === 'deny'
      ? { ok: false, status: 403, code: 'EGRESS_DENIED', message: 'Egress request is not authorized', egress: [{ dest: '/agent-api/exchange', registry: 'afi-p2p-exchange', status: 403, decision: 'deny' }, { dest: '../bad', registry: 'x', status: 200, decision: 'allow' }] }
      : { ok: false, status: 500, code: 'AGENT_RUN_FAILED', egress: [{ dest: '/agent-api/mcp', registry: 'afi-p2p-mcp', status: 200, decision: 'allow' }] };
    const makeDeps = (e: AfiRuntimeEnv) => ({ ...toDeps(rt, e), agentInvoke });
    const post = (path: string, body: Record<string, unknown>) =>
      handleAfiRequest(new Request(`https://x.example/api/agent-federated-identity${path}`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-session-id': 'e1' }, body: JSON.stringify({ session_id: 'e1', ...body }) }), env, makeDeps);
    await post('/policy', { policies: ALL_POLICIES_ON });
    const deniedBefore = counterValue('afi.decisions', { decision: 'deny', reason_code: 'EGRESS_DENIED', system: 'agent-gateway' });
    const r = await post('/agent/run', { scenario: 'onboard_po', user: 'maya' });
    assert.equal(r.status, 403);
    assert.equal(counterValue('afi.decisions', { decision: 'deny', reason_code: 'EGRESS_DENIED', system: 'agent-gateway' }), deniedBefore + 1);
    assert.equal(classify('EGRESS_DENIED').code, 'EGRESS_DENIED');
    mode = 'allow';
    await post('/agent/run', { scenario: 'onboard_po', user: 'devon' });
    assert.equal(counterValue('afi.decisions', { decision: 'allow', reason_code: 'OK', system: 'agent-registry' }) >= 1, true);
  });
});

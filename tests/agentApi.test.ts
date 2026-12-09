import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { MemoryKvAdapter } from '@c2pig/lab-runtime';
import { handleAgentApi } from '../server/agentApi.ts';
import { createDefaultSessionState, loadSessionState, saveSessionState, updatePolicies } from '../server/engine/afiEngine.ts';
import { createRuntime, toDeps } from '../server/engine/runtime.ts';
import type { AfiRuntimeEnv } from '../server/handler.ts';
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

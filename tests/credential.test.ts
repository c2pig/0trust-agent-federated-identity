import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createRealAgent } from '../server/engine/agentRuntime.ts';
import { agentCredential } from '../server/engine/gateway.ts';

describe('agent credential', () => {
  it('is not minted while the shared service account is in use', async () => {
    let calls = 0;
    const ctx = (agentIdentity: boolean) => ({ state: { policies: { identity: { agentIdentity } } }, deps: { agentCredentialSource: async () => { calls++; return 'tok'; } } }) as unknown as Parameters<typeof agentCredential>[0];
    assert.equal(await agentCredential(ctx(false)), '');
    assert.equal(calls, 0);
    assert.equal(await agentCredential(ctx(true)), 'tok');
    assert.equal(calls, 1);
  });

  it('is reused for 4 minutes, then minted again', async (t) => {
    t.mock.timers.enable({ apis: ['Date'], now: 1_000_000 });
    let mints = 0;
    const fetchImpl = (async () => Response.json({ output: `cred-${++mints}` })) as typeof fetch;
    const agent = createRealAgent({
      AGENT_IDENTITY_SANDBOX_FALLBACK: 'false',
      AGENT_IDENTITY_ISSUER: 'https://sts.googleapis.com/v1/projects/1/locations/global/workloadIdentityPools/agents.global.proj-1.system.id.goog',
      AGENT_IDENTITY_AUDIENCE: 'https://broker.example',
      AGENT_ENGINE_RESOURCE: 'projects/1/locations/us-central1/reasoningEngines/9',
      GCP_ACCESS_TOKEN: 'tok'
    } as Parameters<typeof createRealAgent>[0], fetchImpl)!;
    assert.equal(await agent.credentialSource(), 'cred-1');
    t.mock.timers.tick(3 * 60_000);
    assert.equal(await agent.credentialSource(), 'cred-1');
    t.mock.timers.tick(2 * 60_000);
    assert.equal(await agent.credentialSource(), 'cred-2');
  });
});

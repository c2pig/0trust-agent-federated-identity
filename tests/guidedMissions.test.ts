import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { MemoryKvAdapter } from '@c2pig/lab-runtime';
import { createCloudRunApp } from '../server/app.ts';
import type { AfiSessionState } from '../src/contracts/afiContract.ts';
import { AFI_MISSIONS } from '../src/guided/afiMissions.ts';
import { currentStep, missionVerified, newlyDone } from '../src/guided/shell/guidedTypes.ts';

const P = '/api/agent-federated-identity';
const ENV = { ENVIRONMENT: 'development', LAB_SLUG: 'agent-federated-identity', KMS_SANDBOX_FALLBACK: 'true', AGENT_IDENTITY_SANDBOX_FALLBACK: 'true', SERVICENOW_CLONE_ONLY: 'true' };

describe('guided missions', () => {
  it('has five missions, unique step ids and no short M-numbers in visitor copy', () => {
    assert.equal(AFI_MISSIONS.length, 5);
    const ids = AFI_MISSIONS.flatMap((m) => m.steps.map((s) => s.id));
    assert.equal(new Set(ids).size, ids.length);
    const copy = AFI_MISSIONS.flatMap((m) => [m.name, m.title, m.goal, m.lesson, ...m.steps.flatMap((s) => [s.label, s.where, s.actionLabel])]);
    for (const text of copy) assert.doesNotMatch(text, /\bM[1-4]\b/);
  });

  it('every step names who, role, where and a control to highlight', () => {
    for (const s of AFI_MISSIONS.flatMap((m) => m.steps)) assert.ok(s.who && s.role && s.where && s.focusIds.length > 0, s.id);
  });

  it('running every step against the real API completes each mission in order', async () => {
    const app = createCloudRunApp({ env: ENV, kv: new MemoryKvAdapter({ labSlug: 'agent-federated-identity' }) });
    const sid = 'sess_guided_walk';
    const headers = { 'Content-Type': 'application/json', 'X-Session-Id': sid };
    const post = async (path: string, body: object) => {
      const res = await app.request(`http://localhost:6188${P}${path}`, { method: 'POST', headers, body: JSON.stringify({ session_id: sid, ...body }) });
      return { status: res.status, json: (await res.json()) as any };
    };
    const get = async () => (await (await app.request(`http://localhost:6188${P}/state?session=${sid}`, { headers })).json()) as AfiSessionState;
    const expected: Record<string, number> = { 'hil-summary': 409, 'hil-edit': 403, 'hil-reuse': 403, 'ev-delete': 403, 'ev-detect': 400, 'rev-maya-401': 401 };

    for (const mission of AFI_MISSIONS) {
      await post('/reset', {});
      const completed = new Set<string>();
      for (const step of mission.steps) {
        assert.equal(currentStep(mission, completed)?.id, step.id);
        assert.equal(step.isDone(await get()), false, `${step.id} must not be done before it runs`);
        const run = step.run;
        const state = await get();
        let path = '';
        let body: Record<string, unknown> = {};
        switch (run.type) {
          case 'policy': path = '/policy'; body = { policies: run.patch }; break;
          case 'scenario': path = '/agent/run'; body = { scenario: run.scenario, user: run.user }; break;
          case 'decide': {
            const p = state.proposals.find((x) => x.kind === run.kind && x.status === 'PENDING')!;
            assert.ok(p, `${step.id} has a pending proposal`);
            path = '/approval/decide'; body = { proposalId: p.id, approver: run.as === 'required' ? p.requiredApprover : p.requester, decision: run.decision, basis: run.basis };
            break;
          }
          case 'replay': {
            const p = state.proposals.find((x) => x.kind === run.kind && x.status !== 'PENDING' && x.status !== 'REJECTED')!;
            assert.ok(p, `${step.id} has an approved proposal`);
            path = '/approval/replay'; body = { proposalId: p.id, mode: run.mode };
            break;
          }
          case 'insider': path = '/insider'; body = { action: run.action }; break;
          case 'audit': path = '/audit'; body = { action: run.action }; break;
          case 'revoke': path = '/revoke'; body = { user: run.user }; break;
          case 'seal': path = '/evidence/seal'; body = {}; break;
        }
        if (path) {
          const res = await post(path, body);
          const code = res.json.httpStatus ?? res.status;
          if (expected[step.id]) assert.equal(code, expected[step.id], `${step.id} matches the mission text`);
        }
        const add = newlyDone(mission, await get(), completed);
        assert.deepEqual(add, [step.id], `${step.id} is done right after it runs`);
        add.forEach((id) => completed.add(id));
      }
      assert.ok(missionVerified(mission, completed), `${mission.id} verified`);
    }
  });
});

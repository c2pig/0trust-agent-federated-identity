/** Release 2.5 PR B: the onboarding run executed by the agent on Agent Runtime, not by the in-process scenario. */
import type { StateStore } from '@c2pig/lab-runtime';
import { PERSONAS, type ActionResult, type AfiSessionState, type RequesterId } from '../../src/contracts/afiContract.ts';
import { type EngineDeps, loadSessionState, mkCtx, recompute, res, saveSessionState, signal, tele } from './core.ts';

/** What the visitor asked the agent to do, as shown in the chat and in the agent content record. */
export const ONBOARD_PROMPT = 'Onboard Northwind and raise PO 18,000';

/** True when the hardened path should run on the Agent Runtime agent. The broken-by-default policies keep the in-process path. */
export function remoteAgentEnabled(state: AfiSessionState, deps: EngineDeps): boolean {
  const e = deps.env;
  return e.AGENT_RUNS_REMOTE === 'true' && e.AGENT_API_ENABLED === 'true' && !!e.AGENT_API_BASE_URL && !!deps.agentInvoke
    && state.policies.identity.agentIdentity && state.policies.identity.perTargetExchange;
}

interface AgentRun { ok: boolean; status: number; code?: string; message?: string; steps?: Array<{ step: string; status: number }>; egress?: EgressNote[] }

/** What the platform egress gateway decided for one agent call, as reported by the agent. Advisory: the gateway's own log is the record. */
interface EgressNote { dest: string; registry: string; status: number; decision: 'allow' | 'deny' }

/** One operational event per platform decision (J08): the egress gateway verdict, and the Agent Registry entry that allowed the destination. */
export function egressEvents(c: ReturnType<typeof mkCtx>, notes: EgressNote[] | undefined): void {
  for (const n of (notes ?? []).slice(0, 10)) {
    if (!/^\/agent-api\/[a-z]+$/.test(n.dest) || !/^afi-p2p-[a-z]+$/.test(n.registry)) continue;
    const denied = n.decision === 'deny';
    signal(c, { type: denied ? 'egress.denied' : 'egress.allowed', system: 'agent-gateway', action: `egress ${n.dest}`, outcome: denied ? 'EGRESS_DENIED' : 'OK' });
    if (!denied) signal(c, { type: 'registry.resolved', system: 'agent-registry', action: n.registry, outcome: 'OK' });
  }
}

export async function runOnboardRemote(kv: StateStore | undefined, sid: string, user: RequesterId, tp: string, deps: EngineDeps): Promise<ActionResult> {
  const before = await loadSessionState(kv, sid, deps);
  // Same retry guard as the in-process path: a repeat of the same onboarding (for example after a 504 the caller never saw finish)
  // must not create a second vendor and PO. A policy or revocation change starts a fresh run.
  const guardKey = JSON.stringify([before.policies, before.revokedSids]);
  const prev = before.lastOnboard;
  if (prev && prev.user === user && prev.key === guardKey && Date.now() - prev.at < 120_000 && before.targets.pos.some((x) => x.id === prev.po)) {
    const c0 = mkCtx(before, deps, tp);
    return res(c0, 200, 'OK', `Already done: vendor ${prev.vendor} and ${prev.po} exist, so no duplicate was created. Reset the session to start over.`, { po: prev.po, vendor: prev.vendor, remote: true });
  }
  tele(mkCtx(before, deps, tp), { layer: 'agent', summary: 'Procure agent on Agent Runtime started the onboarding (it calls the Broker and the MCP tools itself)' });
  await saveSessionState(kv, before);

  let run: AgentRun;
  try {
    const raw = await deps.agentInvoke!('onboard_po', { base_url: deps.env.AGENT_API_BASE_URL, audience: deps.env.AGENT_IDENTITY_AUDIENCE, session_id: sid, user });
    run = raw as AgentRun;
  } catch (e) {
    run = { ok: false, status: 502, code: 'AGENT_UNAVAILABLE', message: `Agent Runtime call failed (${(e as Error).message}).` };
  }

  // The agent changed the session through /agent-api, so reload before adding the lab's own bookkeeping.
  const state = await loadSessionState(kv, sid, deps);
  const c = mkCtx(state, deps, tp);
  egressEvents(c, run.egress);
  const at = new Date().toISOString();
  let out: ActionResult;
  if (run.ok) {
    const po = [...state.targets.pos].reverse().find((p) => p.requester === user);
    if (user === 'maya') state.missionAudit.m1.onboardOk200 = true;
    if (user === 'devon' && state.revokedSids.includes(PERSONAS.maya.sid)) state.missionAudit.m4.devonStill200 = true;
    if (po) state.lastPoId = po.id;
    const vendor = [...state.targets.vendors].reverse().find((v) => v.createdBy === user) ?? state.targets.vendors.at(-1);
    if (po && vendor) state.lastOnboard = { user, key: guardKey, at: Date.now(), po: po.id, vendor: vendor.id };
    const reply = `Done by the agent on Agent Runtime: ${po?.id ?? 'PO'} (${po?.status ?? 'created'}).`;
    state.chat = [...state.chat, { at, user, role: 'user' as const, text: ONBOARD_PROMPT }, { at, user, role: 'agent' as const, text: reply }].slice(-40);
    out = res(c, 200, 'OK', `${reply} The agent exchanged its own identity for 5-minute delegated tokens and called the MCP tools. ${po?.status === 'PENDING_APPROVAL' ? 'PO is waiting for Sam (approval gate).' : ''}`, { po: po?.id, legacy: false, remote: true });
  } else {
    const code = run.code ?? 'AGENT_RUN_FAILED';
    state.chat = [...state.chat, { at, user, role: 'user' as const, text: ONBOARD_PROMPT }, { at, user, role: 'agent' as const, text: `Blocked: ${code}. ${run.message ?? ''}` }].slice(-40);
    out = res(c, run.status >= 400 ? run.status : 502, code, run.message ?? 'The agent run did not complete.', { remote: true });
  }
  recompute(state);
  await saveSessionState(kv, state);
  return out;
}

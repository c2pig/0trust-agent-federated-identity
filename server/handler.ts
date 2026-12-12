import { parseHardenedJsonRequest, parseOrCreateTraceparent, sanitizeSessionId, type BaseCloudRunEnv, type StateStore } from '@c2pig/lab-runtime';
import { AGENT_SCENARIOS, API_PREFIX, INSIDER_ACTIONS, type AgentScenarioId, type ApproverId, type InsiderAction, type RequesterId } from '../src/contracts/afiContract.ts';
import {
  auditAction, createDefaultSessionState, decideApproval, insiderAction, loadSessionState, replayApproval, revokeChain, runScenario, saveSessionState,
  sealNow, unrevoke, updatePolicies, type AfiEnv, type EngineDeps, type PolicyPatch
} from './engine/afiEngine.ts';

import { commitEvidence } from '../services/evidence/store.ts';
import { type ExporterHealth, exporterHealth } from '../services/telemetry/sink.ts';
import { ONBOARD_PROMPT, remoteAgentEnabled, runOnboardRemote } from './engine/remoteAgent.ts';
import { getServiceNowLastCall, resolveServiceNowCredentials, type SnLastCall } from '../services/targets/servicenow.ts';

export type AfiRuntimeEnv = BaseCloudRunEnv & AfiEnv;
export type DepsFactory = (env: AfiRuntimeEnv) => EngineDeps;

const NO_STORE = { 'Cache-Control': 'no-store' };
const bad = (error: string) => Response.json({ error }, { status: 400, headers: NO_STORE });
const SCENARIO_IDS = new Set(AGENT_SCENARIOS.map((s) => s.id));
const USERS = new Set(['maya', 'devon']);
const APPROVERS = new Set(['sam', 'priya', 'maya']);

export interface RuntimeStatus {
  lab: string;
  revision: string;
  signers: { token: string; approval: string; ledger: string };
  agentIdentity: string;
  /** `pdi-failing` = credentials are configured but the last real PDI call failed, so the lab is writing to the clone. */
  serviceNow: 'pdi' | 'clone' | 'pdi-failing';
  /** Result of the most recent real PDI call on this instance (null until one has been made). */
  serviceNowLast: SnLastCall | null;
  allReal: boolean;
  /** Operational telemetry exporter: configured flag and counts of what was sent and dropped (best effort, never evidence). */
  telemetry: ExporterHealth;
  /** Where signed evidence is copied: a retention-locked bucket, or an in-memory double. */
  evidence: { mode: string; retentionDays: number };
}

export async function runtimeStatus(env: AfiRuntimeEnv, deps: EngineDeps): Promise<RuntimeStatus> {
  const [token, approval, ledger] = await Promise.all([deps.signers.token.getMode(), deps.signers.approval.getMode(), deps.signers.ledger.getMode()]);
  const configured = !!(await resolveServiceNowCredentials(env, deps.fetchImpl));
  const serviceNowLast = getServiceNowLastCall();
  const serviceNow = !configured ? 'clone' : serviceNowLast && !serviceNowLast.ok ? 'pdi-failing' : 'pdi';
  const revision = (globalThis as { process?: { env?: Record<string, string | undefined> } }).process?.env?.K_REVISION ?? 'local';
  const kmsReal = [token, approval, ledger].every((m) => m === 'gcp-cloud-kms');
  return { lab: 'agent-federated-identity', revision, signers: { token, approval, ledger }, agentIdentity: deps.verifier.mode, serviceNow, serviceNowLast, allReal: kmsReal && deps.verifier.mode === 'gcp-agent-identity' && serviceNow === 'pdi', telemetry: exporterHealth(env), evidence: { mode: deps.evidence?.store.mode ?? 'none', retentionDays: deps.evidence?.store.retentionDays ?? 0 } };
}

/** Prompt and reply text of one agent run, for the admin-only Grafana content dashboard. Best effort: never changes the response. */
function recordAgentContent(deps: EngineDeps, i: { sid: string; tp: string; user: string; scenario: string; result: { httpStatus: number; state: { chat: Array<{ role: 'user' | 'agent'; text: string }> } }; chatBefore?: number; prompt?: string; response?: string }): void {
  try {
    const fresh = i.result.state.chat.slice(i.chatBefore ?? i.result.state.chat.length);
    const prompt = i.prompt ?? (fresh.filter((m) => m.role === 'user').map((m) => m.text).join(' | ') || i.scenario.replace(/_/g, ' '));
    const response = i.response ?? fresh.filter((m) => m.role === 'agent').map((m) => m.text).join(' | ');
    const status = i.result.httpStatus;
    deps.telemetry?.addContent({
      schema: 'agent.content/v1', at: new Date().toISOString(), lab: 'agent-federated-identity', trace_id: i.tp.split('-')[1] ?? '', session_id: i.sid, actor_user: i.user,
      action: i.scenario, decision: status >= 500 ? 'error' : status >= 400 ? 'deny' : 'allow', reason_code: status >= 400 ? String(status) : 'OK', prompt, response
    });
  } catch { /* telemetry never fails a request */ }
}

/** After the response is built: persist queued evidence first, then flush telemetry (so a failed evidence write is reported). Never throws. */
export async function finishRequest(deps: EngineDeps): Promise<void> {
  const parts = (deps.tp ?? '').split('-');
  await commitEvidence(deps.evidence, { traceId: parts[1] ?? '0'.repeat(32), spanId: parts[2] }, deps.telemetry);
  await deps.telemetry?.flush();
}

/** One request handler shared by the Cloud Run (Hono) origin and the Cloudflare Pages Functions fallback. */
export async function handleAfiRequest(request: Request, env: AfiRuntimeEnv, makeDeps: DepsFactory): Promise<Response> {
  const deps = makeDeps(env);
  try { return await route(request, env, deps); }
  finally { await finishRequest(deps); } // bounded, never throws; Cloud Run throttles CPU after the response
}

/**
 * Identical mutating requests (same session, path and body) that overlap are refused instead of run twice. The router gives up
 * after 15 s while a cold run can take 20 s+, so the caller sees a timeout, retries, and the first run is still creating records.
 */
const inflight = new Set<string>();
export async function guardInflight(key: string, run: () => Promise<Response>): Promise<Response> {
  if (inflight.has(key)) return Response.json({ httpStatus: 409, outcomeCode: 'REQUEST_IN_PROGRESS', message: 'The same request is still running. Wait a moment, then reload the state instead of retrying.' }, { status: 409, headers: NO_STORE });
  inflight.add(key);
  try {
    return await run();
  } finally {
    inflight.delete(key);
  }
}
export const inflightCount = () => inflight.size;

async function route(request: Request, env: AfiRuntimeEnv, deps: EngineDeps): Promise<Response> {
  const url = new URL(request.url);
  const path = url.pathname.replace(/\/+$/, '').replace(API_PREFIX, '') || '/';
  const method = request.method;
  const kv = env.STATE_KV as StateStore | undefined;

  if (method === 'GET' && path === '/state') {
    const sid = sanitizeSessionId(request.headers.get('x-session-id') || url.searchParams.get('session'));
    const state = await loadSessionState(kv, sid, deps);
    return Response.json(state, { headers: NO_STORE });
  }
  // Public key endpoint for delegated tokens (ServiceNow, the Oracle clone and the gateway fetch this).
  if (method === 'GET' && path === '/.well-known/jwks.json') return Response.json({ keys: [await deps.signers.token.getJwk()] }, { headers: { 'Cache-Control': 'public, max-age=300' } });
  // Operator view: which parts run for real and which run on doubles. Modes only, never key material or credentials.
  if (method === 'GET' && path === '/status') return Response.json(await runtimeStatus(env, deps), { headers: NO_STORE });
  if (method === 'GET' && path === '/scenarios') return Response.json({ scenarios: AGENT_SCENARIOS, insider: INSIDER_ACTIONS }, { headers: NO_STORE });
  if (method !== 'POST') return Response.json({ error: 'NOT_FOUND', path }, { status: 404 });

  const parsed = await parseHardenedJsonRequest(request, { requireSessionId: true });
  if (!parsed.ok) return parsed.response;
  const tp = parseOrCreateTraceparent(request.headers.get('traceparent')).traceparent;
  deps.tp = tp;
  const headers = { ...NO_STORE, traceparent: tp };
  const sid = sanitizeSessionId(parsed.sessionId);
  const b = parsed.body;
  const state = await loadSessionState(kv, sid, deps);
  const reply = async (r: { httpStatus: number; state: typeof state }) => {
    await saveSessionState(kv, r.state);
    return Response.json(r, { status: r.httpStatus, headers });
  };
  const user = String(b.user || 'maya');

  switch (path) {
    case '/reset': {
      const fresh = await createDefaultSessionState(sid, deps);
      await saveSessionState(kv, fresh);
      return Response.json(fresh, { headers });
    }
    // ── Security role (right pane): configuration, revocation, sealing ──
    case '/policy': return reply({ httpStatus: 200, state: await updatePolicies(state, (b.policies ?? b) as PolicyPatch, tp, deps) });
    case '/revoke': {
      if (!USERS.has(user)) return bad('INVALID_USER');
      return reply(await revokeChain(state, user as RequesterId, tp, deps));
    }
    case '/unrevoke': {
      if (!USERS.has(user)) return bad('INVALID_USER');
      return reply({ httpStatus: 200, state: await unrevoke(state, user as RequesterId) });
    }
    case '/evidence/seal': return reply(await sealNow(state, tp, deps));
    // ── Procurement Desk (left pane): users, approvers, insider, auditor ──
    case '/agent/run': return guardInflight(`${sid}|${path}|${JSON.stringify(b)}`, async () => {
      const scenario = String(b.scenario || '') as AgentScenarioId;
      if (!SCENARIO_IDS.has(scenario) || !USERS.has(user)) return bad('INVALID_SCENARIO');
      if (scenario === 'onboard_po' && remoteAgentEnabled(state, deps)) {
        const out = await runOnboardRemote(kv, sid, user as RequesterId, tp, deps);
        recordAgentContent(deps, { sid, tp, user, scenario, result: out, prompt: ONBOARD_PROMPT, response: out.message });
        return Response.json(out, { status: out.httpStatus, headers });
      }
      const chatBefore = state.chat.length;
      const result = await runScenario(state, scenario, user as RequesterId, tp, deps);
      recordAgentContent(deps, { sid, tp, user, scenario, result, chatBefore });
      return reply(result);
    });
    case '/approval/decide': return guardInflight(`${sid}|${path}|${JSON.stringify(b)}`, async () => {
      const approver = String(b.approver || '');
      const decision = b.decision === 'reject' ? 'reject' : 'approve';
      const basis = b.basis === 'agent_summary' ? 'agent_summary' : 'canonical';
      if (!APPROVERS.has(approver) || typeof b.proposalId !== 'string') return bad('INVALID_APPROVAL');
      return reply(await decideApproval(state, { proposalId: b.proposalId, approver: approver as ApproverId, decision, basis }, tp, deps));
    });
    case '/approval/replay': {
      const mode = b.mode === 'edited' ? 'edited' : 'reuse';
      if (typeof b.proposalId !== 'string') return bad('INVALID_APPROVAL');
      return reply(await replayApproval(state, { proposalId: b.proposalId, mode }, tp, deps));
    }
    case '/insider': {
      const action = String(b.action || '') as InsiderAction;
      if (!INSIDER_ACTIONS.some((a) => a.id === action)) return bad('INVALID_ACTION');
      return reply(await insiderAction(state, action, tp, deps));
    }
    case '/audit': {
      const action = String(b.action || '');
      if (!['verify', 'sample', 'export', 'reconcile'].includes(action)) return bad('INVALID_ACTION');
      return reply(await auditAction(state, action as 'verify' | 'sample' | 'export' | 'reconcile', tp, deps));
    }
    default:
      return Response.json({ error: 'NOT_FOUND', path }, { status: 404 });
  }
}

/** Shared engine core: dependencies, session state persistence, context, telemetry, audit emission and mission scoring. */
import type { StateStore } from '@c2pig/lab-runtime';
import type { AgentIdentityVerifier, SandboxAgentIdentity } from '../../services/identity/agentIdentity.ts';
import type { KmsEnv, KmsSigner } from '../../services/kms/signer.ts';
import { type NewLedgerEvent, appendLedger, emptyEvidence, pseudonym } from '../../services/ledger/ledger.ts';
import { rid } from '../../services/shared/crypto.ts';
import type { ServiceNowEnv } from '../../services/targets/servicenow.ts';
import { type ActionResult, type AfiSessionState, type ApproverId, EMPTY_AUDIT, KV_KEY_PREFIX, PERSONAS, type RequesterId, SESSION_TTL_SECONDS, type TelemetryEvent, cloneDefaultPolicies } from '../../src/contracts/afiContract.ts';

export { KV_KEY_PREFIX, SESSION_TTL_SECONDS };
export type AfiEnv = KmsEnv & ServiceNowEnv & {
  GCP_PROJECT_ID?: string;
  AGENT_IDENTITY_SANDBOX_FALLBACK?: string;
  /** Agent Identity trust-domain issuer (https://sts.googleapis.com/v1/projects/<num>/locations/global/workloadIdentityPools/<trust domain>). */
  AGENT_IDENTITY_ISSUER?: string;
  /** Broker URL the agent mints its ID token for. */
  AGENT_IDENTITY_AUDIENCE?: string;
  /** projects/<num>/locations/<region>/reasoningEngines/<id> of the deployed agent. Its SPIFFE id is derived from this and the issuer. */
  AGENT_ENGINE_RESOURCE?: string;
  /** 'true' turns on the agent-only API (/agent-api/exchange and /agent-api/mcp). */
  AGENT_API_ENABLED?: string;
  /** 'true' makes the Agent Runtime agent run the onboarding through /agent-api (needs AGENT_API_ENABLED, AGENT_API_BASE_URL and a real agent). */
  AGENT_RUNS_REMOTE?: string;
  /** Public Cloud Run URL the agent calls for /agent-api/*. */
  AGENT_API_BASE_URL?: string;
};

export interface EngineDeps {
  env: AfiEnv;
  signers: { token: KmsSigner; approval: KmsSigner; ledger: KmsSigner; agentSandbox: KmsSigner };
  sandboxIdentity: SandboxAgentIdentity;
  verifier: AgentIdentityVerifier;
  /** Real Agent Runtime agent: asks the deployed agent for a fresh Agent Identity ID token. Absent in sandbox mode. */
  agentCredentialSource?: () => Promise<string>;
  /** Calls a method on the deployed agent (Agent Runtime :query). Present only with a real agent. */
  agentInvoke?: (classMethod: string, input: Record<string, unknown>) => Promise<unknown>;
  fetchImpl?: typeof fetch;
}

const MAX_EVENTS = 80;
export const STATIC_KEY = 'svc-procure-static-key-AKIA-OLD-RUNBOOK';
export const ATTACKER_IBAN = 'GB29 NWBK 6016 1331 9268 19';
export const NORTHWIND_IBAN = 'MY12 3456 7890 1234 5678';

export const buildKvKey = (sessionId: string) => `${KV_KEY_PREFIX}${sessionId.replace(/[^a-zA-Z0-9._:-]/g, '_').slice(0, 128) || 'default'}`;

export async function createDefaultSessionState(sessionId: string, deps: EngineDeps): Promise<AfiSessionState> {
  return {
    sessionId,
    policies: cloneDefaultPolicies(),
    identityMode: 'shared-service-account',
    serviceNowMode: 'clone',
    signerMode: await deps.signers.token.getMode(),
    targets: { vendors: [], pos: [], invoices: [], payments: [], snRecords: [], receipts: [] },
    exchanges: [], tokens: [], revokedSids: [], proposals: [],
    inbox: [{ id: 'msg_0', from: 'ar@northwind.example', subject: 'Welcome to FinCore procurement', body: 'Thank you for onboarding. Remittance details are on file.', poisoned: false }],
    evidence: emptyEvidence(), chat: [], events: [],
    missionAudit: JSON.parse(JSON.stringify(EMPTY_AUDIT)),
    updatedAt: new Date().toISOString()
  };
}

export async function loadSessionState(kv: StateStore | undefined, sessionId: string, deps: EngineDeps): Promise<AfiSessionState> {
  const raw = kv ? await kv.get(buildKvKey(sessionId)) : null;
  if (raw) {
    try {
      const p = JSON.parse(raw) as AfiSessionState;
      if (p?.policies?.identity && p.targets && p.evidence && p.missionAudit?.m4) return p;
    } catch { /* fall through */ }
  }
  return createDefaultSessionState(sessionId, deps);
}

export async function saveSessionState(kv: StateStore | undefined, state: AfiSessionState): Promise<void> {
  if (!kv) return;
  state.updatedAt = new Date().toISOString();
  await kv.put(buildKvKey(state.sessionId), JSON.stringify(state), { expirationTtl: SESSION_TTL_SECONDS });
}

// ───────────────────────── context, events, evidence ─────────────────────────
export interface Ctx { state: AfiSessionState; deps: EngineDeps; tp: string; traceId: string }
export const mkCtx = (state: AfiSessionState, deps: EngineDeps, tp: string): Ctx => ({ state, deps, tp, traceId: tp.split('-')[1] ?? '0'.repeat(32) });

export function tele(c: Ctx, e: Omit<TelemetryEvent, 'id' | 'at'>) {
  c.state.events = [{ id: rid('evt'), at: new Date().toISOString(), traceparent: c.tp, ...e }, ...c.state.events].slice(0, MAX_EVENTS);
}

/** Every component emits one canonical audit event. With the ledger policy off only a plain service-account log exists. */
export async function emit(c: Ctx, user: RequesterId | ApproverId | 'lee' | 'system', e: Omit<NewLedgerEvent, 'user' | 'agent' | 'trace_id' | 'policy'> & { policy?: string }) {
  const s = c.state;
  if (!s.policies.evidence.ledger) {
    s.evidence.plainLog = [{ at: new Date().toISOString(), actor: 'svc-procure', message: `${e.action} ${e.system}` }, ...s.evidence.plainLog].slice(0, 60);
    return;
  }
  const email = user === 'system' ? 'system@fincore.example' : PERSONAS[user].email;
  await appendLedger(s.evidence, c.deps.signers.ledger, {
    ...e, user: await pseudonym(email), agent: s.policies.identity.agentIdentity ? 'procure-agent' : 'svc-procure', trace_id: c.traceId, policy: e.policy ?? 'policy@v1'
  });
}

export const res = (c: Ctx, httpStatus: number, outcomeCode: string, message: string, detail?: Record<string, unknown>): ActionResult => ({ httpStatus, outcomeCode, message, state: c.state, detail });

export function recompute(s: AfiSessionState) {
  const a = s.missionAudit;
  a.m1.passed = a.m1.onboardOk200 && a.m1.replay401 && a.m1.audience403 && a.m1.escalation403 && s.policies.identity.agentIdentity && s.policies.identity.perTargetExchange;
  a.m2.passed = a.m2.sod403 && a.m2.mismatch409 && a.m2.matchedOk200 && s.policies.controls.sod && s.policies.controls.threeWayMatch;
  a.m3.passed = a.m3.summary409 && a.m3.argsMismatch403 && a.m3.consumed403 && a.m3.selfApproval403 && a.m3.samApproved200 && a.m3.priyaApproved200 && s.policies.controls.approvalGate;
  a.m4.passed = a.m4.tamperDetected400 && a.m4.archive403 && a.m4.gap409 && a.m4.auditorExport200 && a.m4.revoked401 && a.m4.devonStill200 && s.policies.evidence.ledger && s.policies.evidence.worm;
  s.identityMode = !s.policies.identity.agentIdentity ? 'shared-service-account' : (s.identityMode === 'gcp-agent-identity' ? 'gcp-agent-identity' : 'sandbox-agent-identity');
}


/** A refused step: HTTP status, outcome code and a human message. */
export interface Denied { ok: false; status: number; code: string; message: string }

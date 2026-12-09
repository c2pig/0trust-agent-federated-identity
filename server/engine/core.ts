/** Shared engine core: dependencies, session state persistence, context, telemetry, audit emission and mission scoring. */
import type { StateStore } from '@c2pig/lab-runtime';
import type { AgentIdentityVerifier, SandboxAgentIdentity } from '../../services/identity/agentIdentity.ts';
import type { KmsEnv, KmsSigner } from '../../services/kms/signer.ts';
import { type NewLedgerEvent, appendLedger, emptyEvidence, pseudonym, sealBatch } from '../../services/ledger/ledger.ts';
import { rid } from '../../services/shared/crypto.ts';
import { type EvidenceEnv, type EvidenceQueue, evidenceKey } from '../../services/evidence/store.ts';
import { type CanonicalEvent, EVENT_SCHEMA, decisionFor } from '../../services/telemetry/canonical.ts';
import { type Attrs, type SinkEnv, type TelemetrySink, count } from '../../services/telemetry/sink.ts';
import type { ServiceNowEnv } from '../../services/targets/servicenow.ts';
import { type ActionResult, type AfiSessionState, type ApproverId, EMPTY_AUDIT, type SealedBatch, KV_KEY_PREFIX, PERSONAS, type RequesterId, SESSION_TTL_SECONDS, type TelemetryEvent, cloneDefaultPolicies } from '../../src/contracts/afiContract.ts';

export { KV_KEY_PREFIX, SESSION_TTL_SECONDS };
export type AfiEnv = KmsEnv & ServiceNowEnv & SinkEnv & EvidenceEnv & {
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
  /** Operational telemetry for this request (J09 phase 1). Best effort, never evidence. Absent in unit tests that do not need it. */
  telemetry?: TelemetrySink;
  /** Durable evidence queue for this request (J09 phase 3), committed by the handler before the response returns. */
  evidence?: EvidenceQueue;
  /** The request's traceparent, set by the handler so post-request work can attach to the trace. */
  tp?: string;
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
export interface Ctx {
  state: AfiSessionState; deps: EngineDeps; tp: string; traceId: string;
  /** Span id carried in the traceparent: the engine root span for this request. */
  rootSpanId: string;
  /** Span that new events and child spans attach to. */
  spanId: string;
  /** Set once a task exists (agent scenarios) or from the proposal or token being acted on. */
  taskId?: string;
}
export const mkCtx = (state: AfiSessionState, deps: EngineDeps, tp: string): Ctx => {
  const rootSpanId = tp.split('-')[2] ?? '0'.repeat(16);
  return { state, deps, tp, traceId: tp.split('-')[1] ?? '0'.repeat(32), rootSpanId, spanId: rootSpanId };
};

const spanErr = (err: unknown) => (err instanceof Error ? err.name : 'error');

/** Child span: timed, attached to the current span, recorded even when fn throws. */
export async function withSpan<T>(c: Ctx, name: string, attrs: Attrs, fn: () => Promise<T>, describe?: (r: T) => Attrs & { error?: string }): Promise<T> {
  const sink = c.deps.telemetry;
  if (!sink) return fn();
  const spanId = sink.newSpanId(), parent = c.spanId, startMs = Date.now();
  c.spanId = spanId;
  try {
    const r = await fn();
    const { error, ...extra } = describe?.(r) ?? {};
    sink.addSpan({ traceId: c.traceId, spanId, parentSpanId: parent, name, startMs, endMs: Date.now(), attrs: { ...attrs, ...extra, ...(c.taskId ? { 'task.id': c.taskId } : {}) }, error });
    return r;
  } catch (err) {
    sink.addSpan({ traceId: c.traceId, spanId, parentSpanId: parent, name, startMs, endMs: Date.now(), attrs, error: spanErr(err) });
    throw err;
  } finally { c.spanId = parent; }
}

/** Root span of one engine request (the traceparent span id). Use once per entry point. */
export async function rootSpan<T extends { httpStatus: number; outcomeCode: string } | void>(c: Ctx, name: string, attrs: () => Attrs, fn: () => Promise<T>): Promise<T> {
  const sink = c.deps.telemetry;
  if (!sink) return fn();
  const startMs = Date.now();
  const record = (extra: Attrs, error?: string) => sink.addSpan({ traceId: c.traceId, spanId: c.rootSpanId, name, startMs, endMs: Date.now(), attrs: { ...attrs(), ...extra, ...(c.taskId ? { 'task.id': c.taskId } : {}) }, error });
  try {
    const r = await fn();
    const res = r as { httpStatus?: number; outcomeCode?: string } | undefined;
    record({ 'http.status_code': res?.httpStatus, outcome: res?.outcomeCode }, res?.httpStatus !== undefined && res.httpStatus >= 500 ? String(res.outcomeCode) : undefined);
    return r;
  } catch (err) { record({}, spanErr(err)); throw err; }
}

/** Project a decision to the operational sink. The ledger row (if any) was written before this is called. */
function project(c: Ctx, p: { type: string; system: string; action: string; outcome: string; user: string; agent: string; args_digest: string; task_id?: string; requested_scope?: string; granted_scope?: string; chain_depth?: number; policy: string; ledger: CanonicalEvent['ledger'] }) {
  const d = decisionFor(p.type, p.outcome);
  count('afi.decisions', { decision: d.decision, reason_code: d.reason_code, system: p.system, severity: d.severity });
  const sink = c.deps.telemetry;
  if (!sink) return;
  sink.addEvent({
    schema: EVENT_SCHEMA, event_id: rid('evt'), at: new Date().toISOString(), lab: 'agent-federated-identity', trace_id: c.traceId, span_id: c.spanId,
    task_id: p.task_id ?? c.taskId, session_id: c.state.sessionId, type: p.type, system: p.system, action: p.action, ...d, outcome: p.outcome,
    actor: { user: p.user, agent: p.agent }, args_digest: p.args_digest, requested_scope: p.requested_scope, granted_scope: p.granted_scope, chain_depth: p.chain_depth,
    policy: p.policy, ledger: p.ledger
  });
}

/** A decision that never reaches the ledger writer (a control test result, an insider action): operational projection only. */
export function signal(c: Ctx, e: { type: string; system: string; action: string; outcome: string; args_digest?: string }) {
  project(c, { ...e, user: 'system', agent: 'platform', args_digest: e.args_digest ?? '', policy: 'policy@v1', ledger: { written: false } });
}

export function tele(c: Ctx, e: Omit<TelemetryEvent, 'id' | 'at'>) {
  c.state.events = [{ id: rid('evt'), at: new Date().toISOString(), traceparent: c.tp, ...e }, ...c.state.events].slice(0, MAX_EVENTS);
}

/**
 * Every component emits one canonical audit event. The signed ledger row is written first; the operational projection follows with
 * the same trace and the ledger seq and hash. With the ledger policy off only a plain service-account log exists.
 * Demo choice (KB, 2026-12-09): a failed ledger write does NOT fail the action. It is counted as afi.ledger.appends{result=failed}
 * and raised as a critical ledger.append_failed event. Revisit fail closed before any production claim.
 */
export async function emit(c: Ctx, user: RequesterId | ApproverId | 'lee' | 'system', e: Omit<NewLedgerEvent, 'user' | 'agent' | 'trace_id' | 'policy'> & { policy?: string }) {
  const s = c.state;
  const email = user === 'system' ? 'system@fincore.example' : PERSONAS[user].email;
  const actor = { user: await pseudonym(email), agent: s.policies.identity.agentIdentity ? 'procure-agent' : 'svc-procure' };
  const policy = e.policy ?? 'policy@v1';
  const base = { type: e.type, system: e.system, action: e.action, outcome: e.outcome, user: actor.user, agent: actor.agent, args_digest: e.args_digest, task_id: e.task_id, requested_scope: e.requested_scope, granted_scope: e.granted_scope, chain_depth: e.chain?.depth, policy };
  if (!s.policies.evidence.ledger) {
    s.evidence.plainLog = [{ at: new Date().toISOString(), actor: 'svc-procure', message: `${e.action} ${e.system}` }, ...s.evidence.plainLog].slice(0, 60);
    project(c, { ...base, ledger: { written: false } });
    return;
  }
  let ledger: CanonicalEvent['ledger'] = { written: false };
  const t0 = Date.now();
  try {
    const row = await withSpan(c, 'ledger.append', { 'ledger.type': e.type }, () => appendLedger(s.evidence, c.deps.signers.ledger, { ...e, user: actor.user, agent: actor.agent, trace_id: c.traceId, policy }), (r) => ({ 'ledger.seq': r.seq, 'ledger.append_ms': Date.now() - t0 }));
    ledger = { written: true, seq: row.seq, hash: row.hash, append_ms: Date.now() - t0 };
    const q = c.deps.evidence;
    if (q) {
      const last = q.items.at(-1);
      if (last?.kind === 'rows' && last.session === s.sessionId && last.rows.at(-1)!.seq === row.seq - 1) last.rows.push({ ...row });
      else q.items.push({ kind: 'rows', session: s.sessionId, rows: [{ ...row }] });
    }
    count('afi.ledger.appends', { result: 'ok' });
  } catch (err) {
    count('afi.ledger.appends', { result: 'failed' });
    console.error(`[agent-federated-identity] ledger append failed (${spanErr(err)}); continuing, demo fails open`);
    project(c, { type: 'ledger.append_failed', system: 'ledger', action: 'append', outcome: 'LEDGER_APPEND_FAILED', user: actor.user, agent: 'platform', args_digest: e.args_digest, task_id: e.task_id, policy, ledger: { written: false } });
  }
  project(c, { ...base, ledger });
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

/** Seal pending ledger rows into a signed batch and queue it for the durable store (retention from the store, not a claim in code). */
export async function sealAndStore(c: Ctx): Promise<SealedBatch | null> {
  const q = c.deps.evidence;
  const batch = await sealBatch(c.state.evidence, c.deps.signers.ledger, q ? { retentionDays: q.store.retentionDays, mode: q.store.mode === 'gcs-retention-lock' ? 'gcs-retention-lock' : 'object-lock-emulated' } : {});
  if (batch && q) {
    batch.objectKey = evidenceKey({ kind: 'batch', session: c.state.sessionId, batch });
    q.items.push({ kind: 'batch', session: c.state.sessionId, batch: { ...batch } });
  }
  return batch;
}

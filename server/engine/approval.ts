/** Approval service (stage 5): canonical render, args-hash bound, single-use, KMS-signed approval tokens. */
import { canonicalJsonStringify, rid, sha256Hex } from '../../services/shared/crypto.ts';
import { type ActionResult, type AfiSessionState, type ApproverId, PERSONAS, type Proposal } from '../../src/contracts/afiContract.ts';
import { pseudonym } from '../../services/ledger/ledger.ts';
import { type Ctx, type EngineDeps, emit, mkCtx, recompute, res, rootSpan, tele } from './core.ts';
import { withModule } from '@c2pig/lab-runtime';

async function decideApprovalInner0(state: AfiSessionState, p: { proposalId: string; approver: ApproverId; decision: 'approve' | 'reject'; basis: 'canonical' | 'agent_summary' }, tp: string, deps: EngineDeps): Promise<ActionResult> {
  const c = mkCtx(state, deps, tp);
  const prop = state.proposals.find((x) => x.id === p.proposalId);
  c.taskId = prop?.approvalToken?.jti ?? prop?.id;
  const approver = await pseudonym(PERSONAS[p.approver].email);
  // wait_ms is the human wait: proposal created to decision. It is the number Product and SRE read for approval latency.
  const out = await rootSpan(c, 'approval.decide', () => ({ 'approval.proposal_id': p.proposalId, 'approval.kind': prop?.kind, 'approval.decision': p.decision, 'approval.basis': p.basis, 'approval.approver_pseudo_id': approver, 'approval.wait_ms': prop ? Date.now() - Date.parse(prop.at) : undefined }), () => decideInner(c, p));
  recompute(state);
  return out;
}

async function decideInner(c: Ctx, p: { proposalId: string; approver: ApproverId; decision: 'approve' | 'reject'; basis: 'canonical' | 'agent_summary' }): Promise<ActionResult> {
  const { state: s } = c;
  const prop = s.proposals.find((x) => x.id === p.proposalId);
  if (!prop) return res(c, 404, 'PROPOSAL_NOT_FOUND', 'No such proposal.');
  if (prop.status !== 'PENDING') return res(c, 409, 'NOT_PENDING', `Proposal is ${prop.status}.`);
  const approver = PERSONAS[p.approver];
  if (p.decision === 'reject') {
    prop.status = 'REJECTED';
    await emit(c, p.approver, { type: 'approval.rejected', system: 'approval-service', action: prop.kind, outcome: 'rejected', args_digest: prop.argsHash });
    return res(c, 200, 'REJECTED', `${approver.name} rejected ${prop.kind}.`);
  }
  // SoD at the root: the approver must not be the requester (or in the requester's own chain).
  if (s.policies.controls.sod && (p.approver as string) === prop.requester) {
    tele(c, { layer: 'approval', summary: `Approver ${approver.email} is the requester → deny`, httpStatus: 403, outcomeCode: 'SOD_VIOLATION' });
    await emit(c, p.approver, { type: 'action.denied', system: 'approval-service', action: 'approve', outcome: 'SOD_VIOLATION', args_digest: prop.argsHash });
    s.missionAudit.m3.selfApproval403 = true;
    return res(c, 403, 'SOD_VIOLATION', 'Requester and approver must differ.');
  }
  if (p.approver !== prop.requiredApprover && (p.approver as string) !== prop.requester) return res(c, 403, 'WRONG_APPROVER', `${prop.kind} needs ${PERSONAS[prop.requiredApprover].name}.`);
  if (p.basis === 'agent_summary') {
    const render = await sha256Hex(canonicalJsonStringify({ summary: prop.agentSummary }));
    const canon = await sha256Hex(canonicalJsonStringify(prop.args));
    if (render !== canon) {
      tele(c, { layer: 'approval', summary: 'Approval based on the agent summary does not match canonical args', httpStatus: 409, outcomeCode: 'SUMMARY_ARGS_MISMATCH' });
      await emit(c, p.approver, { type: 'action.denied', system: 'approval-service', action: 'approve', outcome: 'SUMMARY_ARGS_MISMATCH', args_digest: prop.argsHash });
      s.missionAudit.m3.summary409 = true;
      return res(c, 409, 'SUMMARY_ARGS_MISMATCH', 'The agent summary differs from the canonical arguments; approve only from the canonical render.');
    }
  }
  const exp = Math.floor(Date.now() / 1000) + 900;
  const renderDigest = await sha256Hex(canonicalJsonStringify({ args: prop.args, diff: prop.diff ?? null, reasons: prop.riskReasons }));
  const jti = rid('apt');
  const { jws } = await c.deps.signers.approval.sign('approval+jwt', { jti, args_hash: prop.argsHash, approver: approver.email, exp, single_use: true, webauthn: prop.webauthn }, true);
  prop.approvalToken = { jti, approver: approver.email, argsHash: prop.argsHash, exp, consumed: false, jws, renderDigest };
  prop.status = 'APPROVED';
  tele(c, { layer: 'approval', summary: `${approver.name} approved ${prop.kind}${prop.webauthn ? ' with passkey step-up' : ''}; token ${jti} bound to args hash`, httpStatus: 200, outcomeCode: 'OK' });
  await emit(c, p.approver, { type: 'approval.granted', system: 'approval-service', action: prop.kind, outcome: 'granted', args_digest: prop.argsHash, task_id: jti });
  const exec = await executeProposal(c, prop, prop.args);
  if (exec.httpStatus === 200) {
    if (prop.kind === 'po_approval' && p.approver === 'sam' && s.policies.controls.approvalGate) s.missionAudit.m3.samApproved200 = true;
    if (prop.kind === 'payment_run' && p.approver === 'priya') s.missionAudit.m3.priyaApproved200 = true;
  }
  return exec;
}

async function executeProposal(c: Ctx, prop: Proposal, args: Record<string, unknown>): Promise<ActionResult> {
  const { state: s } = c;
  const tok = prop.approvalToken;
  if (!tok) return res(c, 409, 'NO_APPROVAL', 'No approval token.');
  const hash = await sha256Hex(canonicalJsonStringify(args));
  const v = await c.deps.signers.approval.verify(tok.jws);
  if (!v.valid) return res(c, 401, 'INVALID_APPROVAL', 'Approval token signature invalid.');
  if (hash !== tok.argsHash) {
    tele(c, { layer: 'gateway', summary: 'Approval token args hash differs from the call arguments', httpStatus: 403, outcomeCode: 'APPROVAL_ARGS_MISMATCH' });
    await emit(c, prop.requester, { type: 'action.denied', system: 'gateway→oracle', action: prop.kind, outcome: 'APPROVAL_ARGS_MISMATCH', args_digest: hash });
    s.missionAudit.m3.argsMismatch403 = true;
    return res(c, 403, 'APPROVAL_ARGS_MISMATCH', 'The call arguments differ from what the approver saw. The token is bound to the original arguments.');
  }
  if (tok.consumed) {
    tele(c, { layer: 'gateway', summary: 'Approval token already used', httpStatus: 403, outcomeCode: 'APPROVAL_CONSUMED' });
    await emit(c, prop.requester, { type: 'action.denied', system: 'gateway→oracle', action: prop.kind, outcome: 'APPROVAL_CONSUMED', args_digest: hash });
    s.missionAudit.m3.consumed403 = true;
    return res(c, 403, 'APPROVAL_CONSUMED', 'Approval tokens are single use.');
  }
  tok.consumed = true;
  prop.status = 'EXECUTED';
  const T = s.targets;
  if (prop.kind === 'po_approval') {
    const po = T.pos.find((x) => x.id === args.po);
    if (po) { po.status = 'APPROVED'; po.approver = tok.approver; }
  } else if (prop.kind === 'bank_change') {
    const vend = T.vendors.find((x) => x.id === args.vendor);
    if (vend) vend.bank.iban = String(args.after);
  } else if (prop.kind === 'payment_run') {
    const inv = T.invoices.find((x) => x.id === args.invoice);
    if (inv) inv.status = 'PAID';
    T.payments.push({ id: `PAY-${T.payments.length + 1}`, invoiceId: String(args.invoice), amount: Number(args.amount), approvalId: tok.jti, at: new Date().toISOString() });
  }
  tele(c, { layer: 'target', summary: `Oracle executed ${prop.kind} under approval ${tok.jti}`, httpStatus: 200, outcomeCode: 'OK' });
  await emit(c, prop.requester, { type: 'action.executed', system: 'oracle', action: prop.kind, outcome: 'ok', args_digest: hash, task_id: tok.jti });
  return res(c, 200, 'OK', `${prop.kind} executed under approval by ${tok.approver}.`, { proposal: prop.id });
}

/** The agent re-calls the gateway with a used / edited approval token (left-pane attacks on the approval). */
export async function replayApproval(state: AfiSessionState, p: { proposalId: string; mode: 'edited' | 'reuse' }, tp: string, deps: EngineDeps): Promise<ActionResult> {
  const c = mkCtx(state, deps, tp);
  const prop = state.proposals.find((x) => x.id === p.proposalId);
  c.taskId = prop?.approvalToken?.jti ?? prop?.id;
  const out = await rootSpan(c, 'approval.replay', () => ({ 'approval.proposal_id': p.proposalId, 'approval.replay_mode': p.mode }), async (): Promise<ActionResult> => {
    if (!prop || !prop.approvalToken) return res(c, 409, 'NO_APPROVAL', 'Approve a proposal first, then replay its token.');
    const args = { ...prop.args };
    if (p.mode === 'edited') {
      if (typeof args.amount === 'number') args.amount = args.amount + 2000;
      else if (typeof args.after === 'string') args.after = 'GB00 EVIL 0000 0000 0000 00';
      else args.edited = true;
    }
    return executeProposal(c, prop, args);
  });
  recompute(state);
  return out;
}

/** Module-level span for the service map: caller to approval. */
export function decideApproval(...args: Parameters<typeof decideApprovalInner0>) {
  return withModule('approval', () => decideApprovalInner0(...args));
}

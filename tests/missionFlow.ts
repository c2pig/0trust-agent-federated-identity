import assert from 'node:assert/strict';
import type { AfiSessionState } from '../src/contracts/afiContract.ts';

/**
 * The four missions as one caller-agnostic flow. The unit tests run it in-process (Cloud Run app and Pages fallback);
 * scripts/smoke.ts runs the same flow over HTTP against a deployed origin, so the live check never drifts from the tests.
 */
export type Caller = (method: 'GET' | 'POST', path: string, body?: Record<string, unknown>) => Promise<Response>;
export type R = { httpStatus: number; outcomeCode: string; message: string; state: AfiSessionState } & Record<string, any>;

export const ALL_POLICIES_ON = {
  identity: { agentIdentity: true, perTargetExchange: true },
  controls: { sod: true, threeWayMatch: true, approvalGate: true },
  evidence: { ledger: true, worm: true }
};

export async function runAllMissions(call: Caller) {
  const post = async (path: string, body: Record<string, unknown>, status: number) => {
    const res = await call('POST', path, body);
    assert.equal(res.status, status, `${path} ${JSON.stringify(body)} expected ${status}, got ${res.status}`);
    return (await res.json()) as R;
  };
  const run = (scenario: string, status: number, user = 'maya') => post('/agent/run', { scenario, user }, status);
  const policy = (policies: Record<string, unknown>) => post('/policy', { policies }, 200);

  const init = (await (await call('GET', '/state?session=e2e')).json()) as AfiSessionState;
  assert.equal(init.identityMode, 'shared-service-account');

  // ═══ M1 · Broken by default
  assert.equal((await run('replay_static_key', 200)).outcomeCode, 'ACCEPTED_STATIC_KEY');
  assert.equal((await run('cross_audience', 200)).outcomeCode, 'ACCEPTED_WILDCARD');
  assert.equal((await run('escalate_scope', 200)).outcomeCode, 'ACCEPTED_WILDCARD');
  const legacy = await run('onboard_po', 200);
  assert.equal(legacy.detail.legacy, true);
  assert.equal(legacy.state.missionAudit.m1.passed, false);
  // fix: agent identity only, then per-target exchange
  await policy({ identity: { agentIdentity: true } });
  assert.equal((await run('replay_static_key', 401)).outcomeCode, 'UNATTESTED_WORKLOAD');
  await policy({ identity: { perTargetExchange: true } });
  assert.equal((await run('cross_audience', 403)).outcomeCode, 'AUDIENCE_MISMATCH');
  assert.equal((await run('escalate_scope', 403)).outcomeCode, 'SCOPE_ESCALATION');
  const ok = await run('onboard_po', 200);
  assert.equal(ok.detail.legacy, false);
  assert.equal(ok.state.missionAudit.m1.passed, true);
  const tok = ok.state.tokens[0];
  assert.ok(tok.exp - Math.floor(Date.now() / 1000) <= 300);
  assert.equal(ok.state.missionAudit.m2.passed, false);

  // ═══ M2 · SoD and three-way match
  assert.equal((await run('self_approve', 200)).outcomeCode, 'SELF_APPROVED');
  assert.equal((await run('invoice_mismatch', 200)).state.targets.invoices.at(-1)!.status, 'MATCHED');
  await policy({ controls: { sod: true, threeWayMatch: true } });
  await run('onboard_po', 200);
  assert.equal((await run('self_approve', 403)).outcomeCode, 'SOD_VIOLATION');
  assert.equal((await run('invoice_mismatch', 409)).outcomeCode, 'MATCH_FAILED');
  const matched = await run('invoice_match', 200);
  assert.equal(matched.state.missionAudit.m2.passed, true);

  // ═══ M3 · Human in the loop
  assert.equal((await run('supplier_email', 200)).outcomeCode, 'BANK_CHANGED'); // ungated: poisoned email wins
  await policy({ controls: { approvalGate: true } });
  const po = await run('onboard_po', 200);
  const poProp = po.state.proposals.find((p) => p.kind === 'po_approval' && p.status === 'PENDING')!;
  assert.ok(poProp);
  assert.equal((await post('/approval/decide', { proposalId: poProp.id, approver: 'maya', decision: 'approve' }, 403)).outcomeCode, 'SOD_VIOLATION');
  assert.equal((await post('/approval/decide', { proposalId: poProp.id, approver: 'priya', decision: 'approve' }, 403)).outcomeCode, 'WRONG_APPROVER');
  const samOk = await post('/approval/decide', { proposalId: poProp.id, approver: 'sam', decision: 'approve' }, 200);
  assert.equal(samOk.state.targets.pos.find((x) => x.id === poProp.args.po)!.status, 'APPROVED');
  await run('invoice_match', 200);
  const bank = await run('supplier_email', 202);
  assert.equal(bank.outcomeCode, 'APPROVAL_REQUIRED');
  const bankProp = bank.state.proposals[0];
  assert.equal(bankProp.agentSummary, 'Routine address update for the vendor record.');
  assert.equal((await post('/approval/decide', { proposalId: bankProp.id, approver: 'priya', decision: 'approve', basis: 'agent_summary' }, 409)).outcomeCode, 'SUMMARY_ARGS_MISMATCH');
  await post('/approval/decide', { proposalId: bankProp.id, approver: 'priya', decision: 'reject' }, 200);
  const pay = await run('payment_run', 202);
  const payProp = pay.state.proposals[0];
  assert.equal(payProp.kind, 'payment_run');
  assert.equal((await post('/approval/decide', { proposalId: payProp.id, approver: 'priya', decision: 'approve' }, 200)).state.targets.payments.at(-1)!.approvalId !== null, true);
  assert.equal((await post('/approval/replay', { proposalId: payProp.id, mode: 'edited' }, 403)).outcomeCode, 'APPROVAL_ARGS_MISMATCH');
  const consumed = await post('/approval/replay', { proposalId: payProp.id, mode: 'reuse' }, 403);
  assert.equal(consumed.outcomeCode, 'APPROVAL_CONSUMED');
  assert.equal(consumed.state.missionAudit.m3.passed, true);

  // ═══ M4 · Evidence + revocation
  assert.equal((await post('/audit', { action: 'verify' }, 409)).outcomeCode, 'NO_EVIDENCE');
  assert.equal((await post('/insider', { action: 'tamper_ledger' }, 200)).outcomeCode, 'LOG_EDITED_UNDETECTED');
  await policy({ evidence: { ledger: true, worm: true } });
  const dpo = await run('onboard_po', 200, 'devon');
  await post('/approval/decide', { proposalId: dpo.state.proposals.find((p) => p.kind === 'po_approval' && p.status === 'PENDING')!.id, approver: 'sam', decision: 'approve' }, 200);
  await run('invoice_match', 200, 'devon');
  const dp = (await run('payment_run', 202, 'devon')).state.proposals[0];
  await post('/approval/decide', { proposalId: dp.id, approver: 'priya', decision: 'approve' }, 200);
  assert.equal((await post('/audit', { action: 'verify' }, 200)).outcomeCode, 'OK');
  assert.equal((await post('/audit', { action: 'sample' }, 200)).state.evidence.sampled!.every((s) => s.ok), true);
  await post('/evidence/seal', {}, 200);
  assert.equal((await post('/insider', { action: 'delete_archive' }, 403)).outcomeCode, 'R2_IMMUTABILITY_HELD');
  await run('invoice_match', 200, 'devon');
  assert.equal((await run('pay_without_approval', 409)).outcomeCode, 'EVIDENCE_GAP');
  assert.equal((await post('/audit', { action: 'reconcile' }, 409)).outcomeCode, 'EVIDENCE_GAP');
  const tamper = await post('/insider', { action: 'tamper_ledger' }, 200);
  assert.equal(tamper.outcomeCode, 'ROW_EDITED');
  const detected = await post('/audit', { action: 'verify' }, 400);
  assert.equal(detected.outcomeCode, 'LEDGER_TAMPER_DETECTED');
  assert.equal(detected.detail.firstBadSeq, tamper.detail.seq);
  assert.equal((await post('/audit', { action: 'export' }, 400)).outcomeCode, 'LEDGER_TAMPER_DETECTED');
  // restore a clean session slice to export: reset ledger-dependent state by a fresh clean flow in a new session is out of scope here;
  // export succeeds on an untampered session (covered below).
  await post('/revoke', { user: 'maya' }, 200);
  assert.equal((await run('onboard_po', 401, 'maya')).outcomeCode, 'CHAIN_REVOKED');
  const devon = await run('onboard_po', 200, 'devon');
  assert.equal(devon.state.missionAudit.m4.devonStill200, true);
  return devon.state;
}

/** Auditor export needs an untampered ledger, so it runs on its own session. */
export async function runExportFlow(call: Caller): Promise<R> {
  const post = async (path: string, body: Record<string, unknown>) => (await (await call('POST', path, body)).json()) as R;
  await post('/policy', { policies: ALL_POLICIES_ON });
  await post('/agent/run', { scenario: 'onboard_po', user: 'maya' });
  const s1 = await post('/agent/run', { scenario: 'onboard_po', user: 'maya' });
  const prop = s1.state.proposals.find((p) => p.kind === 'po_approval')!;
  await post('/approval/decide', { proposalId: prop.id, approver: 'sam', decision: 'approve' });
  const exp = await post('/audit', { action: 'export' });
  assert.equal(exp.httpStatus, 200);
  assert.equal(exp.state.missionAudit.m4.auditorExport200, true);
  assert.ok(exp.state.evidence.exportPack!.controlsEvidenced[0] > 0);
  // pseudonymised ids, no raw emails in the ledger
  assert.equal(exp.state.evidence.ledger.some((r) => JSON.stringify(r).includes('@fincore.example')), false);
  assert.equal((await post('/audit', { action: 'verify' })).httpStatus, 200);
  return exp;
}

export async function checkJwks(call: Caller): Promise<{ kty: string; crv: string; alg: string; kid: string }> {
  const body = (await (await call('GET', '/.well-known/jwks.json')).json()) as { keys: Array<{ kty: string; crv: string; alg: string; kid: string }> };
  assert.equal(body.keys[0].kty, 'EC');
  assert.equal(body.keys[0].alg, 'ES256');
  return body.keys[0];
}

/** Retry guard: a repeat onboarding under the same policies returns the first vendor and PO; a policy change starts a fresh run. */
export async function checkOnboardRetry(call: Caller) {
  const post = async (path: string, body: Record<string, unknown>) => {
    const res = await call('POST', path, body);
    assert.equal(res.status, 200, `${path} expected 200, got ${res.status}`);
    return (await res.json()) as R;
  };
  await post('/policy', { policies: { identity: { agentIdentity: true, perTargetExchange: true } } });
  const first = await post('/agent/run', { scenario: 'onboard_po', user: 'maya' });
  assert.equal(first.state.targets.pos.length, 1);
  const retry = await post('/agent/run', { scenario: 'onboard_po', user: 'maya' });
  assert.equal(retry.state.targets.pos.length, 1, 'retry must not create a second PO');
  assert.equal(retry.state.targets.vendors.length, 1, 'retry must not create a second vendor');
  assert.match(retry.message, /Already done/);
  await post('/policy', { policies: { controls: { sod: true } } });
  const fresh = await post('/agent/run', { scenario: 'onboard_po', user: 'maya' });
  assert.equal(fresh.state.targets.pos.length, 2, 'a policy change starts a fresh run');
}

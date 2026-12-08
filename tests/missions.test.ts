import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { MemoryKvAdapter } from '@c2pig/lab-runtime';
import { onRequest as pagesOnRequest } from '../functions/api/agent-federated-identity/[[route]].ts';
import { createCloudRunApp } from '../server/app.ts';
import type { AfiSessionState } from '../src/contracts/afiContract.ts';

const P = '/api/agent-federated-identity';
type Caller = (method: 'GET' | 'POST', path: string, body?: Record<string, unknown>) => Promise<Response>;
type R = { httpStatus: number; outcomeCode: string; message: string; state: AfiSessionState } & Record<string, any>;
const ENV = { ENVIRONMENT: 'development', LAB_SLUG: 'agent-federated-identity', KMS_SANDBOX_FALLBACK: 'true', AGENT_IDENTITY_SANDBOX_FALLBACK: 'true', SERVICENOW_CLONE_ONLY: 'true' };

function cloudRunCaller(sid: string): Caller {
  const kv = new MemoryKvAdapter({ labSlug: 'agent-federated-identity' });
  const app = createCloudRunApp({ env: ENV, kv });
  return (method, path, body) =>
    Promise.resolve(app.request(`http://localhost:6188${P}${path}`, { method, headers: { 'Content-Type': 'application/json', 'X-Session-Id': sid }, body: body ? JSON.stringify({ session_id: sid, ...body }) : undefined }));
}
function pagesCaller(sid: string): Caller {
  const kv = new MemoryKvAdapter({ labSlug: 'agent-federated-identity' });
  return (method, path, body) =>
    pagesOnRequest({
      request: new Request(`https://new-lab.0trust.dev${P}${path}`, { method, headers: { 'Content-Type': 'application/json', 'X-Session-Id': sid }, body: body ? JSON.stringify({ session_id: sid, ...body }) : undefined }),
      env: { ENVIRONMENT: 'development', LAB_SLUG: 'agent-federated-identity', STATE_KV: kv }
    });
}

async function runAllMissions(call: Caller) {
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

describe('Workbench 5 missions M1-M4 (offline doubles)', () => {
  it('cloud run origin: all four missions', async () => {
    const state = await runAllMissions(cloudRunCaller('e2e_cr'));
    assert.equal(state.missionAudit.m1.passed, true);
    assert.equal(state.missionAudit.m2.passed, true);
    assert.equal(state.missionAudit.m3.passed, true);
    assert.equal(state.missionAudit.m4.tamperDetected400, true);
    assert.equal(state.missionAudit.m4.archive403, true);
    assert.equal(state.missionAudit.m4.gap409, true);
    assert.equal(state.missionAudit.m4.revoked401, true);
  });

  it('auditor export on an untampered session + ISO/SOX pack', async () => {
    const call = cloudRunCaller('e2e_export');
    const post = async (path: string, body: Record<string, unknown>) => (await (await call('POST', path, body)).json()) as R;
    await post('/policy', { policies: { identity: { agentIdentity: true, perTargetExchange: true }, controls: { sod: true, threeWayMatch: true, approvalGate: true }, evidence: { ledger: true, worm: true } } });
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
  });

  it('JWKS endpoint serves the delegated-token public key', async () => {
    const call = cloudRunCaller('e2e_jwks');
    const body = (await (await call('GET', '/.well-known/jwks.json')).json()) as { keys: Array<{ kty: string; crv: string; alg: string; kid: string }> };
    assert.equal(body.keys[0].kty, 'EC');
    assert.equal(body.keys[0].alg, 'ES256');
  });

  it('pages fallback runs the same hardened flow', async () => {
    const call = pagesCaller('e2e_pages');
    const post = async (path: string, body: Record<string, unknown>) => (await (await call('POST', path, body)).json()) as R;
    await post('/policy', { policies: { identity: { agentIdentity: true, perTargetExchange: true } } });
    const r = await post('/agent/run', { scenario: 'onboard_po', user: 'maya' });
    assert.equal(r.httpStatus, 200);
    assert.equal(r.state.missionAudit.m1.onboardOk200, true);
  });
});

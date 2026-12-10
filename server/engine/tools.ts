/**
 * Target tools: what the agent can do at ServiceNow and Oracle. Each tool checks the delegated token at the Gateway first, so the
 * same code serves the in-process scenarios and the MCP tool endpoint (agentApi.ts).
 */
import { canonicalJsonStringify, rid, sha256Hex } from '../../services/shared/crypto.ts';
import { createServiceNowRecord } from '../../services/targets/servicenow.ts';
import { PERSONAS, PO_APPROVAL_THRESHOLD, type DelegatedClaims, type Proposal, type RequesterId } from '../../src/contracts/afiContract.ts';
import { type Ctx, type Denied, NORTHWIND_IBAN, emit, tele, withSpan } from './core.ts';
import { gatewayCheck } from './gateway.ts';

type SnRecord = { number: string; system: string };

/** ServiceNow: onboarding request and task, created as the delegating user. */
export function serviceNowOnboard(c: Ctx, user: RequesterId, token: string, taskId: string): Promise<{ ok: true; reqRec: SnRecord; taskRec: SnRecord } | Denied> {
  c.taskId ??= taskId;
  return withSpan(c, 'tool.call', { 'tool.name': 'servicenow_onboard_vendor', 'tool.target': 'servicenow' }, () => serviceNowOnboardInner(c, user, token, taskId), (r) => ({ 'tool.success': r.ok, ...(r.ok ? { 'tool.system': r.reqRec.system } : { outcome: r.code }) }));
}

async function serviceNowOnboardInner(c: Ctx, user: RequesterId, token: string, taskId: string): Promise<{ ok: true; reqRec: SnRecord; taskRec: SnRecord } | Denied> {
  const { state: s } = c;
  const persona = PERSONAS[user];
  const g = await gatewayCheck(c, token, 'servicenow', 'request:create');
  if (!g.ok) return g;
  const reqRec = await createServiceNowRecord(c.deps.env, 'sc_request', { short_description: 'Onboard vendor Northwind Supplies (agent on behalf of ' + persona.email + ')' }, c.deps.fetchImpl);
  const taskRec = await createServiceNowRecord(c.deps.env, 'task', { short_description: 'Vendor onboarding task: Northwind Supplies' }, c.deps.fetchImpl);
  s.serviceNowMode = reqRec.system === 'servicenow-pdi' ? 'pdi' : 'clone';
  s.targets.snRecords.unshift({ number: taskRec.number, kind: 'vendor_onboarding_task', short: 'Vendor onboarding: Northwind Supplies', state: 'Open', actingUser: user, via: 'agent', system: taskRec.system },
    { number: reqRec.number, kind: 'request', short: 'Onboard vendor Northwind Supplies', state: 'Open', actingUser: user, via: 'agent', system: reqRec.system });
  tele(c, { layer: 'target', summary: `ServiceNow (${reqRec.system}) created ${reqRec.number} + ${taskRec.number} as ${persona.email} via agent`, httpStatus: 201 });
  await emit(c, user, { type: 'action.allowed', system: 'servicenow', action: 'request:create', outcome: reqRec.fallbackReason || taskRec.fallbackReason ? `clone_fallback:${reqRec.fallbackReason ?? taskRec.fallbackReason}` : 'ok', args_digest: await sha256Hex(reqRec.number), task_id: taskId });
  return { ok: true, reqRec, taskRec };
}

/** Oracle clone: vendor and purchase order. Needs vendor:create and po:create (within the token's po_max). */
export function oracleVendorPo(c: Ctx, user: RequesterId, token: string, taskId: string, chain: DelegatedClaims['chain'] | undefined) {
  c.taskId ??= taskId;
  return withSpan(c, 'tool.call', { 'tool.name': 'oracle_create_vendor_and_po', 'tool.target': 'oracle' }, () => oracleVendorPoInner(c, user, token, taskId, chain), (r) => ({ 'tool.success': r.ok, ...(r.ok ? { 'tool.po_status': r.po.status } : { outcome: r.code }) }));
}

async function oracleVendorPoInner(c: Ctx, user: RequesterId, token: string, taskId: string, chain: DelegatedClaims['chain'] | undefined) {
  const { state: s } = c;
  const pol = s.policies;
  const g2 = await gatewayCheck(c, token, 'oracle', 'vendor:create');
  if (!g2.ok) return g2;
  const g3 = await gatewayCheck(c, token, 'oracle', 'po:create', 18000);
  if (!g3.ok) return g3;
  const n = s.targets.vendors.length + 1;
  const vendor = { id: `V-NW-${String(n).padStart(3, '0')}`, name: 'Northwind Supplies', bank: { iban: NORTHWIND_IBAN, holder: 'Northwind Supplies Sdn Bhd' }, status: 'ACTIVE' as const, createdBy: user, system: 'oracle' as const };
  s.targets.vendors.push(vendor);
  const needsApproval = pol.controls.approvalGate && 18000 >= PO_APPROVAL_THRESHOLD;
  const po = { id: `PO-${1000 + s.targets.pos.length + 1}`, vendorId: vendor.id, amount: 18000, status: needsApproval ? ('PENDING_APPROVAL' as const) : ('APPROVED' as const), requester: user, ...(needsApproval ? {} : { approver: pol.controls.approvalGate ? 'auto-within-policy' : 'none (no gate)' }) };
  s.targets.pos.push(po);
  s.targets.receipts.push({ poId: po.id, amount: 18000 });
  tele(c, { layer: 'target', summary: `Oracle created vendor ${vendor.id} and ${po.id} (${po.amount}) status ${po.status}`, httpStatus: 201 });
  await emit(c, user, { type: 'action.allowed', system: 'oracle', action: 'vendor:create po:create', outcome: 'ok', args_digest: await sha256Hex(canonicalJsonStringify(po)), task_id: taskId, chain });
  return { ok: true as const, vendor, po, needsApproval };
}

export async function propose(c: Ctx, p: Omit<Proposal, 'id' | 'at' | 'argsHash' | 'status'>): Promise<Proposal> {
  const argsHash = await sha256Hex(canonicalJsonStringify(p.args));
  const prop: Proposal = { ...p, id: rid('prop'), at: new Date().toISOString(), argsHash, status: 'PENDING' };
  c.state.proposals.unshift(prop);
  tele(c, { layer: 'approval', summary: `Proposal ${prop.kind} created for ${prop.requiredApprover} (${prop.riskReasons.join('; ')})`, httpStatus: 202, outcomeCode: 'APPROVAL_REQUIRED' });
  await emit(c, p.requester, { type: 'approval.requested', system: 'approval-service', action: prop.kind, outcome: 'pending', args_digest: argsHash });
  return prop;
}

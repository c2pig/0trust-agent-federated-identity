/** Security role (right pane): policy toggles, chain revocation and evidence sealing. */
import { sealBatch } from '../../services/ledger/ledger.ts';
import { canonicalJsonStringify, sha256Hex } from '../../services/shared/crypto.ts';
import { type ActionResult, type AfiSessionState, PERSONAS, type Policies, type RequesterId } from '../../src/contracts/afiContract.ts';
import { type Ctx, type EngineDeps, emit, mkCtx, recompute, res, rootSpan, tele } from './core.ts';

export interface PolicyPatch { identity?: Partial<Policies['identity']>; controls?: Partial<Policies['controls']>; evidence?: Partial<Policies['evidence']> }

export async function updatePolicies(state: AfiSessionState, patch: PolicyPatch, tp: string, deps: EngineDeps): Promise<AfiSessionState> {
  const c = mkCtx(state, deps, tp);
  await rootSpan(c, 'control.policy_change', () => ({ 'policy.groups': Object.keys(patch).join(' ') }), async () => { await applyPolicies(c, state, patch); });
  return state;
}

async function applyPolicies(c: Ctx, state: AfiSessionState, patch: PolicyPatch): Promise<void> {
  const deps = c.deps;
  for (const g of ['identity', 'controls', 'evidence'] as const) {
    for (const [k, v] of Object.entries(patch[g] ?? {})) {
      if (typeof v === 'boolean' && k in state.policies[g]) (state.policies[g] as Record<string, boolean>)[k] = v;
    }
  }
  state.identityMode = state.policies.identity.agentIdentity ? deps.verifier.mode : 'shared-service-account';
  tele(c, { layer: 'broker', summary: `Security role updated policies: ${JSON.stringify(patch)}` });
  await emit(c, 'system', { type: 'policy.changed', system: 'control-plane', action: 'policy.update', outcome: 'ok', args_digest: await sha256Hex(canonicalJsonStringify(patch)) });
  recompute(state);
}

export async function revokeChain(state: AfiSessionState, user: RequesterId, tp: string, deps: EngineDeps): Promise<ActionResult> {
  const c = mkCtx(state, deps, tp);
  return rootSpan(c, 'control.kill_switch', () => ({ 'kill_switch.scope': 'delegation_chain', 'kill_switch.root_sid': PERSONAS[user].sid }), () => revokeInner(c, state, user));
}

async function revokeInner(c: Ctx, state: AfiSessionState, user: RequesterId): Promise<ActionResult> {
  const sid = PERSONAS[user].sid;
  if (!state.revokedSids.includes(sid)) state.revokedSids.push(sid);
  tele(c, { layer: 'gateway', summary: `Revoked ${PERSONAS[user].name}'s chain (root sid ${sid}); all descendant tokens die`, httpStatus: 200, outcomeCode: 'CHAIN_REVOKED_SET' });
  await emit(c, user, { type: 'revocation.set', system: 'revocation-store', action: 'chain.revoke', outcome: 'ok', args_digest: await sha256Hex(sid) });
  recompute(state);
  return res(c, 200, 'OK', `${PERSONAS[user].name}'s delegation chain revoked. Other users are unaffected.`);
}

export async function unrevoke(state: AfiSessionState, user: RequesterId): Promise<AfiSessionState> {
  state.revokedSids = state.revokedSids.filter((s) => s !== PERSONAS[user].sid);
  return state;
}

export async function sealNow(state: AfiSessionState, tp: string, deps: EngineDeps): Promise<ActionResult> {
  const c = mkCtx(state, deps, tp);
  return rootSpan(c, 'control.seal', () => ({}), () => sealInner(c, state, deps));
}

async function sealInner(c: Ctx, state: AfiSessionState, deps: EngineDeps): Promise<ActionResult> {
  if (!state.policies.evidence.ledger) return res(c, 409, 'NO_LEDGER', 'Enable the signed ledger before sealing batches.');
  if (!state.policies.evidence.worm) return res(c, 409, 'WORM_OFF', 'Enable write-once storage to seal batches.');
  const b = await sealBatch(state.evidence, deps.signers.ledger);
  tele(c, { layer: 'evidence', summary: b ? `Sealed ${b.id} (seq ${b.fromSeq}..${b.toSeq}), locked until ${b.lockedUntil.slice(0, 10)}` : 'Nothing new to seal' });
  return res(c, 200, b ? 'SEALED' : 'NOTHING_TO_SEAL', b ? `Sealed ${b.id}: Merkle root ${b.merkleRoot.slice(0, 16)}…` : 'No new ledger rows since the last batch.');
}

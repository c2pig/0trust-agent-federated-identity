/** Gateway: verifies signature, audience, scope, limits and chain revocation before any target call. */
import { sha256Hex } from '../../services/shared/crypto.ts';
import { type Audience, type DelegatedClaims, PERSONAS, type RequesterId } from '../../src/contracts/afiContract.ts';
import { type Ctx, type Denied, STATIC_KEY, emit, tele, withSpan } from './core.ts';
import { withModule } from '@c2pig/lab-runtime';

type GatewayResult = { ok: true; user?: RequesterId; claims?: DelegatedClaims } | Denied;

/** Gateway decision with an engine span (target, scope needed, outcome; never the token). */
async function gatewayCheckInner0(c: Ctx, token: string, target: Audience, needScope: string, amount?: number): Promise<GatewayResult> {
  return withSpan(c, 'gateway.decision', { 'gateway.target': target, 'gateway.scope_needed': needScope },
    () => gatewayInner(c, token, target, needScope, amount), (r) => (r.ok ? { outcome: 'OK', 'gateway.chain_depth': r.claims?.chain.depth } : { outcome: r.code, 'http.status_code': r.status }));
}

async function gatewayInner(c: Ctx, token: string, target: Audience, needScope: string, amount?: number): Promise<GatewayResult> {
  const { state: s, deps } = c;
  const denyG = async (status: number, code: string, message: string): Promise<Denied> => {
    if (code === 'CHAIN_REVOKED') s.missionAudit.m4.revoked401 = true;
    tele(c, { layer: 'gateway', summary: `${target}:${needScope} → ${code}`, httpStatus: status, outcomeCode: code });
    await emit(c, 'system', { type: 'action.denied', system: `gateway→${target}`, action: needScope, outcome: code, args_digest: await sha256Hex(needScope) });
    return { ok: false, status, code, message };
  };
  if (token === STATIC_KEY) {
    // Stored shared key: accepted by every target, no user, no limits, not revocable by user session.
    tele(c, { layer: 'gateway', summary: `${target}:${needScope} accepted with the static key (no user, no limits)`, httpStatus: 200, outcomeCode: 'OK_STATIC_KEY' });
    return { ok: true };
  }
  const v = await deps.signers.token.verify(token);
  if (!v.valid || !v.claims) return denyG(401, 'INVALID_TOKEN', 'Delegated token signature invalid.');
  const claims = v.claims as unknown as DelegatedClaims;
  if (claims.exp < Date.now() / 1000) return denyG(401, 'TOKEN_EXPIRED', 'Delegated token expired (5-minute lifetime).');
  if (s.revokedSids.includes(claims.chain.root_sid)) return denyG(401, 'CHAIN_REVOKED', `Root session ${claims.chain.root_sid} is revoked; descendant token rejected.`);
  if (claims.aud !== target) return denyG(403, 'AUDIENCE_MISMATCH', `Token is bound to ${claims.aud}; it cannot be used at ${target}.`);
  if (!claims.scope.split(' ').includes(needScope)) return denyG(403, 'SCOPE_DENIED', `Token scope [${claims.scope}] does not include ${needScope}.`);
  if (amount !== undefined && claims.constraints.po_max !== undefined && amount > claims.constraints.po_max) return denyG(403, 'LIMIT_EXCEEDED', `Amount ${amount} exceeds the token limit ${claims.constraints.po_max}.`);
  const user = (Object.keys(PERSONAS) as Array<keyof typeof PERSONAS>).find((k) => PERSONAS[k].sid === claims.sub) as RequesterId | undefined;
  tele(c, { layer: 'gateway', summary: `${target}:${needScope} allowed (chain depth ${claims.chain.depth}, task ${claims.task.id})`, httpStatus: 200, outcomeCode: 'OK' });
  return { ok: true, user, claims };
}

export async function agentCredential(c: Ctx): Promise<string> {
  // The shared service account never presents an agent credential, so don't wait for the agent to mint one (a cold
  // Agent Runtime can take longer than the request limit).
  if (!c.state.policies.identity.agentIdentity) return '';
  // Real mode: the deployed agent mints a token (the Broker caps token age at 5 minutes). Failure returns '' and the Broker denies.
  if (c.deps.agentCredentialSource) return c.deps.agentCredentialSource().catch(() => '');
  return c.deps.sandboxIdentity.issueCredential();
}

/** Module-level span for the service map: caller to gateway. */
export function gatewayCheck(...args: Parameters<typeof gatewayCheckInner0>) {
  return withModule('gateway', () => gatewayCheckInner0(...args));
}

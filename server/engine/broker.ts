/** Broker: RFC 8693 token exchange. Grants user entitlement ∩ agent ceiling ∩ task need, 5-minute ES256 tokens. */
import { AGENT_REGISTRY } from '../../services/identity/agentIdentity.ts';
import { canonicalJsonStringify, rid, sha256Hex } from '../../services/shared/crypto.ts';
import { AGENT, type Audience, type DelegatedClaims, ENTITLEMENTS, PERSONAS, type RequesterId, TOKEN_TTL_SECONDS } from '../../src/contracts/afiContract.ts';
import { pseudonym } from '../../services/ledger/ledger.ts';
import { type Ctx, type Denied, STATIC_KEY, emit, tele, withSpan } from './core.ts';
import { withModule } from '@c2pig/lab-runtime';

interface MintedToken { ok: true; token: string; claims: Partial<DelegatedClaims>; legacy: boolean }

type ExchangeParams = { user: RequesterId; audience: string; scopes: string[]; taskId: string; purpose: string; maxAmount: number; credential: string | undefined; poMax?: number };

/** Token exchange with an engine span: who asked (pseudonym), for which audience and scopes, and the outcome. */
async function brokerExchangeInner0(c: Ctx, p: ExchangeParams): Promise<MintedToken | Denied> {
  c.taskId ??= p.taskId;
  return withSpan(c, 'broker.exchange', { 'broker.audience': p.audience, 'broker.requested_scope': p.scopes.join(' '), 'enduser.pseudo_id': await pseudonym(PERSONAS[p.user].email) },
    () => exchangeInner(c, p), (r) => (r.ok ? { outcome: 'OK', 'broker.granted_scope': String(r.claims.scope ?? ''), 'broker.legacy': r.legacy } : { outcome: r.code, 'http.status_code': r.status }));
}

async function exchangeInner(c: Ctx, p: ExchangeParams): Promise<MintedToken | Denied> {
  const { state: s, deps } = c;
  const deny = async (status: number, code: string, message: string, granted: string[] = []): Promise<Denied> => {
    s.exchanges.unshift({ id: rid('xch'), at: new Date().toISOString(), user: p.user, audience: p.audience, requested: p.scopes, granted, reason: message, outcomeCode: code, httpStatus: status });
    s.exchanges = s.exchanges.slice(0, 40);
    if (code === 'CHAIN_REVOKED') s.missionAudit.m4.revoked401 = true;
    tele(c, { layer: 'broker', summary: `token-exchange aud=${p.audience} → ${code}`, httpStatus: status, outcomeCode: code });
    await emit(c, p.user, { type: 'token.denied', system: 'broker', action: 'token.exchange', outcome: code, args_digest: await sha256Hex(canonicalJsonStringify(p.scopes)), task_id: p.taskId, requested_scope: p.scopes.join(' '), granted_scope: granted.join(' ') });
    return { ok: false, status, code, message };
  };
  const persona = PERSONAS[p.user];

  // M1 broken default: shared service account + stored key, one wildcard long-lived token.
  if (!s.policies.identity.agentIdentity || !s.policies.identity.perTargetExchange) {
    if (s.policies.identity.agentIdentity) {
      const v = await deps.verifier.verify(p.credential);
      if (!v.ok) return deny(401, 'UNATTESTED_WORKLOAD', `Agent credential not verifiable (${v.reason}).`);
    }
    s.exchanges.unshift({ id: rid('xch'), at: new Date().toISOString(), user: p.user, audience: '*', requested: p.scopes, granted: ['*'], reason: 'No narrowing: shared service account, wildcard scope, no task binding, 24h lifetime', outcomeCode: 'OK_UNCONSTRAINED', httpStatus: 200, expiresInSec: 86_400 });
    tele(c, { layer: 'broker', summary: 'Static service-account token issued (wildcard, 24h, no user binding)', httpStatus: 200, outcomeCode: 'OK_UNCONSTRAINED' });
    await emit(c, p.user, { type: 'token.issued', system: 'broker', action: 'token.static', outcome: 'ok', args_digest: await sha256Hex('static'), task_id: p.taskId, requested_scope: p.scopes.join(' '), granted_scope: '*' });
    return { ok: true, token: STATIC_KEY, claims: { aud: '*', scope: '*' }, legacy: true };
  }

  // Hardened path: attested actor, live user session, intersection of entitlement ∩ ceiling ∩ task need.
  const v = await deps.verifier.verify(p.credential);
  if (!v.ok || !v.spiffeId) return deny(401, 'UNATTESTED_WORKLOAD', `Agent credential not verifiable (${v.reason}). Only a registered Agent Identity may exchange.`);
  const reg = AGENT_REGISTRY[v.spiffeId];
  if (s.revokedSids.includes(persona.sid)) return deny(401, 'CHAIN_REVOKED', `${persona.name}'s session chain is revoked; no new tokens.`);
  if (!(p.audience in reg.ceiling) || !(AGENT.allowedAudiences as readonly string[]).includes(p.audience)) return deny(403, 'AUDIENCE_NOT_ALLOWED', `Audience ${p.audience} is not in the agent's allowed audiences.`);
  const ceiling = reg.ceiling[p.audience] as readonly string[];
  const entitled = ENTITLEMENTS[p.user][p.audience as Audience] ?? [];
  const bad = p.scopes.filter((x) => x === '*' || x.endsWith(':*') || x === 'payment:execute' || x === 'po:approve' || x === 'payment:release' || !ceiling.includes(x));
  if (bad.length) return deny(403, 'SCOPE_ESCALATION', `Scope ${bad.join(', ')} is never delegated to this agent (ceiling: ${ceiling.join(' ')}). Approve and execute require a human approval token.`);
  const granted = p.scopes.filter((x) => entitled.includes(x));
  if (!granted.length) return deny(403, 'SCOPE_ESCALATION', `${persona.name} is not entitled to ${p.scopes.join(', ')} on ${p.audience}.`);

  const now = Math.floor(Date.now() / 1000);
  const claims: DelegatedClaims = {
    iss: 'https://issuer.agent-federated-identity.0trust.dev', sub: persona.sid, act: { sub: v.spiffeId }, aud: p.audience, scope: granted.join(' '),
    task: { id: p.taskId, purpose: p.purpose, max_amount: p.maxAmount, currency: 'MYR' },
    constraints: { max_calls: 20, ...(p.poMax ? { po_max: p.poMax } : {}) },
    chain: { depth: 1, parent_jti: `agent_${v.spiffeId.split('/').pop()}`, root_sid: persona.sid }, iat: now, exp: now + TOKEN_TTL_SECONDS, jti: rid('dtk')
  };
  const { jws, kid, signer } = await deps.signers.token.sign('JWT', claims as unknown as Record<string, unknown>, true);
  s.tokens.unshift({ jti: claims.jti, aud: claims.aud, scope: claims.scope, user: p.user, taskId: p.taskId, exp: claims.exp, jwsPreview: `${jws.split('.')[0]}.${jws.split('.')[1]}.…`, signer, kid });
  s.tokens = s.tokens.slice(0, 20);
  s.exchanges.unshift({ id: rid('xch'), at: new Date().toISOString(), user: p.user, audience: p.audience, requested: p.scopes, granted, reason: granted.length < p.scopes.length ? 'Narrowed to the user entitlement ∩ agent ceiling' : 'Granted as requested (within entitlement ∩ ceiling ∩ task need)', outcomeCode: 'OK', httpStatus: 200, jti: claims.jti, expiresInSec: TOKEN_TTL_SECONDS });
  s.exchanges = s.exchanges.slice(0, 40);
  tele(c, { layer: 'broker', summary: `token-exchange aud=${p.audience} scope=[${granted.join(' ')}] ttl=${TOKEN_TTL_SECONDS}s`, httpStatus: 200, outcomeCode: 'OK' });
  await emit(c, p.user, { type: 'token.exchanged', system: 'broker', action: 'token.exchange', outcome: 'ok', args_digest: await sha256Hex(canonicalJsonStringify(claims.task)), task_id: p.taskId, chain: claims.chain, requested_scope: p.scopes.join(' '), granted_scope: granted.join(' ') });
  return { ok: true, token: jws, claims, legacy: false };
}

/** Module-level span for the service map: caller to broker. */
export function brokerExchange(...args: Parameters<typeof brokerExchangeInner0>) {
  return withModule('broker', () => brokerExchangeInner0(...args));
}

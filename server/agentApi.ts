/**
 * Agent-only API, the trusted side of the Agent Platform pattern (release 2.5, PR A). Off unless AGENT_API_ENABLED=true.
 *
 *   POST /agent-api/exchange   RFC 8693-style exchange. Auth: the agent's own Agent Identity ID token (Authorization: Bearer).
 *   POST /agent-api/mcp        MCP (JSON-RPC 2.0) tool endpoint. Auth: the delegated token, in X-Afi-Delegation, never in
 *                              Authorization (Cloud Run would try to read that as its own sign-in token and answer 401).
 *
 * Both live outside /api/*, so the Cloudflare router secret does not apply: the Agent Runtime agent holds no shared secret.
 * Every call is checked by the same Broker and Gateway code the in-app scenarios use, and fails closed. The session id names the
 * task record that Cloud Run holds; the agent never chooses who the user is beyond the two personas the Broker re-checks.
 */
import { sanitizeSessionId, type StateStore } from '@c2pig/lab-runtime';
import { PERSONAS, PO_APPROVAL_THRESHOLD, type RequesterId } from '../src/contracts/afiContract.ts';
import { rid } from '../services/shared/crypto.ts';
import { loadSessionState, saveSessionState } from './engine/afiEngine.ts';
import { brokerExchange } from './engine/broker.ts';
import { type EngineDeps, mkCtx, recompute, rootSpan } from './engine/core.ts';
import { oracleVendorPo, propose, serviceNowOnboard } from './engine/tools.ts';
import { finishRequest, type AfiRuntimeEnv } from './handler.ts';
import { parseOrCreateTraceparent } from '@c2pig/lab-runtime';

const NO_STORE = { 'Cache-Control': 'no-store' };
const MAX_BODY = 16_384;
const USERS = new Set(['maya', 'devon']);
const DELEGATION_HEADER = 'x-afi-delegation';

const json = (body: unknown, status = 200) => Response.json(body, { status, headers: NO_STORE });
const rpcError = (id: unknown, code: number, message: string) => json({ jsonrpc: '2.0', id: id ?? null, error: { code, message } });
const rpcResult = (id: unknown, result: unknown) => json({ jsonrpc: '2.0', id: id ?? null, result });

export const MCP_TOOLS = [
  { name: 'servicenow_onboard_vendor', description: 'Create the vendor onboarding request and task in ServiceNow as the delegating user.', inputSchema: { type: 'object', properties: { taskId: { type: 'string' } }, required: ['taskId'] } },
  { name: 'oracle_create_vendor_and_po', description: 'Create the vendor and a purchase order in Oracle. POs at or above the threshold stay pending human approval.', inputSchema: { type: 'object', properties: { taskId: { type: 'string' } }, required: ['taskId'] } }
] as const;

async function readJson(request: Request): Promise<Record<string, unknown> | null> {
  const text = await request.text();
  if (text.length > MAX_BODY) return null;
  try {
    const v = JSON.parse(text);
    return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

export async function handleAgentApi(request: Request, env: AfiRuntimeEnv, makeDeps: (env: AfiRuntimeEnv) => EngineDeps): Promise<Response> {
  if (env.AGENT_API_ENABLED !== 'true') return json({ error: 'NOT_FOUND' }, 404);
  const deps = makeDeps(env);
  try { return await agentApiRoute(request, env, deps); }
  finally { await finishRequest(deps); }
}

async function agentApiRoute(request: Request, env: AfiRuntimeEnv, deps: EngineDeps): Promise<Response> {
  const path = new URL(request.url).pathname.replace(/\/+$/, '');
  if (request.method !== 'POST') return json({ error: 'METHOD_NOT_ALLOWED' }, 405);
  const kv = env.STATE_KV as StateStore | undefined;
  const tp = parseOrCreateTraceparent(request.headers.get('traceparent')).traceparent;
  deps.tp = tp;
  const body = await readJson(request);
  if (!body) return json({ error: 'BAD_REQUEST' }, 400);

  if (path.endsWith('/agent-api/exchange')) {
    const sid = sanitizeSessionId(String(body.sessionId || ''));
    const user = String(body.user || '');
    const bearer = /^Bearer (.+)$/.exec(request.headers.get('authorization') ?? '')?.[1];
    if (!sid || !USERS.has(user) || typeof body.audience !== 'string' || !Array.isArray(body.scopes) || !body.scopes.every((x) => typeof x === 'string')) return json({ error: 'BAD_REQUEST' }, 400);
    // Authenticate before touching any session: an unattested caller gets 401 and no state is read, created or written.
    const attested = await deps.verifier.verify(bearer);
    if (!attested.ok) return json({ error: 'UNATTESTED_WORKLOAD', message: `Agent credential not verifiable (${attested.reason}).` }, 401);
    const state = await loadSessionState(kv, sid, deps);
    if (!state.policies.identity.agentIdentity || !state.policies.identity.perTargetExchange) {
      // The legacy broken-by-default path issues a shared wildcard token; it is never available over the agent API.
      return json({ error: 'HARDENED_POLICY_REQUIRED', message: 'The agent API only serves the hardened exchange.' }, 409);
    }
    const c = mkCtx(state, deps, tp);
    const maxAmount = Number(body.maxAmount ?? 0);
    const poMax = body.poMax === undefined ? undefined : Number(body.poMax);
    const audience = body.audience;
    const { r } = await rootSpan(c, 'agent_api.exchange', () => ({ 'agent_api.route': 'exchange', 'broker.audience': audience }), async () => {
      const x = await brokerExchange(c, {
        user: user as RequesterId, audience, scopes: body.scopes as string[], taskId: String(body.taskId || rid('task')),
        purpose: String(body.purpose || 'agent task').slice(0, 200), maxAmount: Number.isFinite(maxAmount) ? maxAmount : 0, ...(poMax !== undefined && Number.isFinite(poMax) ? { poMax } : {}), credential: bearer
      });
      return { httpStatus: x.ok ? 200 : x.status, outcomeCode: x.ok ? 'OK' : x.code, r: x };
    });
    recompute(state);
    await saveSessionState(kv, state);
    if (!r.ok) return json({ error: r.code, message: r.message }, r.status);
    return json({ token: r.token, token_type: 'delegated', expires_in: 300, scope: r.claims.scope, aud: r.claims.aud, act: { sub: r.claims.act?.sub }, sub: PERSONAS[user as RequesterId].sid });
  }

  if (path.endsWith('/agent-api/mcp')) {
    const id = body.id;
    if (body.jsonrpc !== '2.0' || typeof body.method !== 'string') return rpcError(id, -32600, 'Invalid request');
    if (body.method === 'initialize') return rpcResult(id, { protocolVersion: '2025-06-18', capabilities: { tools: {} }, serverInfo: { name: 'afi-procure-tools', version: '1' } });
    if (body.method === 'notifications/initialized') return new Response(null, { status: 202, headers: NO_STORE });
    if (body.method === 'tools/list') return rpcResult(id, { tools: MCP_TOOLS });
    if (body.method !== 'tools/call') return rpcError(id, -32601, 'Method not found');

    const params = (body.params ?? {}) as { name?: string; arguments?: { taskId?: string } };
    const tool = MCP_TOOLS.find((t) => t.name === params.name);
    const token = request.headers.get(DELEGATION_HEADER);
    const sid = sanitizeSessionId(request.headers.get('x-session-id') || '');
    if (!tool) return rpcError(id, -32602, 'Unknown tool');
    if (!token || !sid) return json({ jsonrpc: '2.0', id, error: { code: -32001, message: 'Missing delegation token or session' } }, 401);
    // Authenticate before touching any session: the token's signature and subject are checked first, so an invalid token
    // causes no state read, creation or write. The Gateway then re-checks audience, scope, limits and revocation.
    const who = await deps.signers.token.verify(token);
    const sub = who.valid ? String((who.claims as { sub?: string }).sub ?? '') : '';
    const user = (Object.keys(PERSONAS) as RequesterId[]).find((k) => PERSONAS[k].sid === sub);
    if (!user) return json({ jsonrpc: '2.0', id, error: { code: -32001, message: 'Invalid delegation token' } }, 401);
    const state = await loadSessionState(kv, sid, deps);
    const c = mkCtx(state, deps, tp);
    const taskId = String(params.arguments?.taskId || rid('task'));
    const { out } = await rootSpan(c, 'agent_api.tool_call', () => ({ 'agent_api.route': 'mcp', 'tool.name': tool.name }), async () => {
    const out = tool.name === 'servicenow_onboard_vendor'
      ? await serviceNowOnboard(c, user, token, taskId)
      : await (async () => {
          const claims = (who.claims as unknown as { chain?: { depth: number; parent_jti: string; root_sid: string } }).chain;
          const r = await oracleVendorPo(c, user, token, taskId, claims);
          if (r.ok && r.needsApproval) {
            await propose(c, { kind: 'po_approval', requester: user, requiredApprover: 'sam', webauthn: false, args: { po: r.po.id, vendor: r.vendor.id, amount: r.po.amount, currency: 'MYR' }, agentSummary: `Approve PO ${r.po.id} to Northwind for 18,000`, riskReasons: [`PO ≥ ${PO_APPROVAL_THRESHOLD} needs the department manager`, 'New vendor'], diff: undefined, checklist: ['Vendor registered with tax id', 'Budget available in CC-4410'] });
          }
          return r;
        })();
    return { httpStatus: out.ok ? 200 : out.status, outcomeCode: out.ok ? 'OK' : out.code, out };
    });
    recompute(state);
    await saveSessionState(kv, state);
    if (!out.ok) return json({ jsonrpc: '2.0', id, error: { code: -32001, message: `${out.code}: ${out.message}` } }, out.status);
    const text = 'reqRec' in out ? `ServiceNow ${out.reqRec.number} and ${out.taskRec.number} created` : `Oracle vendor ${out.vendor.id} and ${out.po.id} created (${out.po.status})`;
    return rpcResult(id, { content: [{ type: 'text', text }], isError: false });
  }
  return json({ error: 'NOT_FOUND' }, 404);
}


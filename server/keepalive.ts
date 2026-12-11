import { resolveServiceNowCredentials, type ServiceNowEnv } from '../services/targets/servicenow.ts';
import { pingPdi } from '../services/keepalive/pdiPing.ts';
import { verifyGoogleOidc } from '../services/keepalive/googleOidc.ts';

/** OIDC audience Cloud Scheduler is configured with (infra/terraform/keepalive.tf). Not a secret. */
export const KEEPALIVE_AUDIENCE = 'afi-pdi-keepalive';
export const KEEPALIVE_PATH = '/internal/pdi-keepalive';

export interface KeepaliveEnv extends ServiceNowEnv {
  /** Email of the Cloud Scheduler service account allowed to call this route. Unset = route disabled (404). */
  KEEPALIVE_SCHEDULER_SA?: string;
}

/**
 * POST /internal/pdi-keepalive: outside /api/* (Cloud Scheduler holds no router secret), so it authenticates the caller itself with
 * the scheduler service account's Google OIDC token. Makes one read-only PDI call, logs one JSON line, and (through wrap) emits the standard OTLP request log to Grafana.
 */
export async function handleKeepalive(request: Request, env: KeepaliveEnv, fetchImpl: typeof fetch = fetch): Promise<Response> {
  if (!env.KEEPALIVE_SCHEDULER_SA) return new Response('Not found', { status: 404 });
  const bearer = /^Bearer (.+)$/.exec(request.headers.get('authorization') ?? '')?.[1];
  if (!bearer || !(await verifyGoogleOidc(bearer, { audience: KEEPALIVE_AUDIENCE, email: env.KEEPALIVE_SCHEDULER_SA }, fetchImpl))) {
    return Response.json({ error: 'FORBIDDEN' }, { status: 403 });
  }
  const creds = await resolveServiceNowCredentials(env, fetchImpl);
  if (!creds || !env.SERVICENOW_INSTANCE_URL) {
    console.warn(JSON.stringify({ event: 'pdi_keepalive', ok: false, status: 0, latencyMs: 0, coldStart: false, reason: 'NO_CREDENTIALS_OR_CLONE_ONLY' }));
    return Response.json({ ok: false, reason: 'NO_CREDENTIALS_OR_CLONE_ONLY' }, { status: 502 });
  }
  const result = await pingPdi({ instanceUrl: env.SERVICENOW_INSTANCE_URL, user: creds.user, password: creds.password, fetchImpl });
  (result.ok ? console.log : console.warn)(JSON.stringify(result));
  // 200 = PDI answered with JSON; 502 = asleep/unreachable/auth failure, so Grafana and Cloud Scheduler both show the miss.
  return Response.json(result, { status: result.ok ? 200 : 502 });
}

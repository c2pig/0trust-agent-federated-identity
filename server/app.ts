import { createBaseLabApp, verifyRouterSecret, type StateStore } from '@c2pig/lab-runtime';
import { API_PREFIX } from '../src/contracts/afiContract.ts';
import { handleAfiRequest, type AfiRuntimeEnv } from './handler.ts';
import { handleAgentApi } from './agentApi.ts';
import { createRuntime, toDeps } from './engine/runtime.ts';
import { handleKeepalive, KEEPALIVE_PATH } from './keepalive.ts';
import { parseLeaseId } from '../services/evidence/sessionBucket.ts';

export { verifyRouterSecret };
export type CloudRunEnv = AfiRuntimeEnv;

export const runtimeExtras = (): Partial<CloudRunEnv> => ({
  GCP_PROJECT_ID: process.env.GCP_PROJECT_ID,
  GCP_KMS_TOKEN_KEY_VERSION: process.env.GCP_KMS_TOKEN_KEY_VERSION,
  GCP_KMS_APPROVAL_KEY_VERSION: process.env.GCP_KMS_APPROVAL_KEY_VERSION,
  GCP_KMS_LEDGER_KEY_VERSION: process.env.GCP_KMS_LEDGER_KEY_VERSION,
  KMS_SANDBOX_FALLBACK: process.env.KMS_SANDBOX_FALLBACK,
  KMS_FAIL_CLOSED: process.env.KMS_FAIL_CLOSED,
  AGENT_IDENTITY_SANDBOX_FALLBACK: process.env.AGENT_IDENTITY_SANDBOX_FALLBACK,
  AGENT_IDENTITY_ISSUER: process.env.AGENT_IDENTITY_ISSUER,
  AGENT_IDENTITY_AUDIENCE: process.env.AGENT_IDENTITY_AUDIENCE,
  AGENT_ENGINE_RESOURCE: process.env.AGENT_ENGINE_RESOURCE,
  AGENT_API_ENABLED: process.env.AGENT_API_ENABLED,
  AGENT_RUNS_REMOTE: process.env.AGENT_RUNS_REMOTE,
  AGENT_API_BASE_URL: process.env.AGENT_API_BASE_URL,
  SERVICENOW_INSTANCE_URL: process.env.SERVICENOW_INSTANCE_URL,
  SERVICENOW_CREDENTIALS: process.env.SERVICENOW_CREDENTIALS,
  SERVICENOW_CLONE_ONLY: process.env.SERVICENOW_CLONE_ONLY,
  EVIDENCE_BUCKET: process.env.EVIDENCE_BUCKET,
  EVIDENCE_RETENTION_DAYS: process.env.EVIDENCE_RETENTION_DAYS,
  OTLP_FLUSH_TIMEOUT_MS: process.env.OTLP_FLUSH_TIMEOUT_MS,
  EVIDENCE_SESSION_BUCKETS: process.env.EVIDENCE_SESSION_BUCKETS,
  EVIDENCE_SESSION_LOCATION: process.env.EVIDENCE_SESSION_LOCATION,
  EVIDENCE_SESSION_DAILY_MAX: process.env.EVIDENCE_SESSION_DAILY_MAX
});

export function createCloudRunApp(options?: { env?: CloudRunEnv; kv?: StateStore; fetchImpl?: typeof fetch }) {
  const rtEnv = options?.env ?? (runtimeExtras() as CloudRunEnv);
  const rt = createRuntime(rtEnv);
  if (!options?.env && process.env.GCP_KMS_TOKEN_KEY_VERSION) {
    void rt.signers.token.getMode().then((m) => console.log(`[agent-federated-identity] token signer mode: ${m}`)).catch((err) => console.error('[agent-federated-identity] token signer init failed:', err));
    void rt.signers.ledger.getMode().then((m) => console.log(`[agent-federated-identity] ledger signer mode: ${m}`)).catch((err) => console.error('[agent-federated-identity] ledger signer init failed:', err));
  }
  return createBaseLabApp<CloudRunEnv>({
    labSlug: 'agent-federated-identity',
    env: options?.env,
    kv: options?.kv,
    extraEnv: runtimeExtras(),
    registerRoutes(app, wrap) {
      const handler = wrap(({ request, env }) => handleAfiRequest(request, env, (e) => toDeps(rt, e, options?.fetchImpl, parseLeaseId(request.headers.get('x-lab-lease-id')))));
      app.all(`${API_PREFIX}/*`, handler);
      // Agent-only API: outside /api/* on purpose (the agent holds no router secret). Off unless AGENT_API_ENABLED=true.
      app.all('/agent-api/*', wrap(({ request, env }) => handleAgentApi(request, env, (e) => toDeps(rt, e, options?.fetchImpl))));
      // Hourly PDI keep-alive from Cloud Scheduler (own OIDC auth; off unless KEEPALIVE_SCHEDULER_SA is set).
      // wrap() gives it the same per-request OTLP log as /api/*, so Grafana (Loki) sees status and latency_ms.
      app.post(KEEPALIVE_PATH, wrap(({ request, env }) => handleKeepalive(request, { ...env, KEEPALIVE_SCHEDULER_SA: process.env.KEEPALIVE_SCHEDULER_SA }, options?.fetchImpl)));
    }
  });
}

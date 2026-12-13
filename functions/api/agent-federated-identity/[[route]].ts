import type { BaseCloudRunEnv } from '@c2pig/lab-runtime';
import { verifyRouterAuth } from '@c2pig/lab-runtime/routerToken';
import { handleAfiRequest, type AfiRuntimeEnv } from '../../../server/handler.ts';
import { createRuntime, toDeps, type Runtime } from '../../../server/engine/runtime.ts';

/**
 * Cloudflare Pages Functions deterministic fallback (used ONLY while CLOUD_RUN_ORIGIN_AGENT_FEDERATED_IDENTITY is unset
 * in 0trust-lab-router). Cloud KMS is exclusive to the Cloud Run origin (keyless SA IAM); this path uses ephemeral
 * P-256 signers, the sandbox Agent Identity and the ServiceNow clone. Isolates may restart, which resets the signers.
 */
let rt: Runtime | null = null;

export async function onRequest(context: { request: Request; env: BaseCloudRunEnv }): Promise<Response> {
  if (context.env.ENVIRONMENT === 'production' || Boolean(context.env.LAB_ROUTER_SECRET) || Boolean(context.env.ROUTER_JWKS_URL)) {
    const auth = await verifyRouterAuth({
      headers: context.request.headers,
      labSlug: 'agent-federated-identity',
      expectedSecret: context.env.LAB_ROUTER_SECRET,
      jwksUrl: context.env.ROUTER_JWKS_URL,
      expectedIssuer: context.env.ROUTER_TOKEN_ISSUER
    });
    if (!auth.ok) {
      return Response.json({ error: 'FORBIDDEN_DIRECT_ORIGIN' }, { status: 403 });
    }
  }
  const env = { ...context.env, KMS_SANDBOX_FALLBACK: 'true', AGENT_IDENTITY_SANDBOX_FALLBACK: 'true', SERVICENOW_CLONE_ONLY: 'true' } as AfiRuntimeEnv;
  rt ??= createRuntime(env);
  return handleAfiRequest(context.request, env, (e) => toDeps(rt!, e));
}

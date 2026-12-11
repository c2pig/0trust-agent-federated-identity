import type { BaseCloudRunEnv } from '@c2pig/lab-runtime';
import { handleAfiRequest, type AfiRuntimeEnv } from '../../../server/handler.ts';
import { createRuntime, toDeps, type Runtime } from '../../../server/engine/runtime.ts';

/**
 * Cloudflare Pages Functions deterministic fallback (used ONLY while CLOUD_RUN_ORIGIN_AGENT_FEDERATED_IDENTITY is unset
 * in 0trust-lab-router). Cloud KMS is exclusive to the Cloud Run origin (keyless SA IAM); this path uses ephemeral
 * P-256 signers, the sandbox Agent Identity and the ServiceNow clone. Isolates may restart, which resets the signers.
 */
let rt: Runtime | null = null;

/**
 * Constant-time SHA-256 comparison for X-Lab-Router-Secret using WebCrypto.
 */
async function isValidRouterSecret(provided: string | null, expected: string | undefined): Promise<boolean> {
  if (!provided || !expected) return false;
  const enc = new TextEncoder();
  const [aBuf, bBuf] = await Promise.all([
    crypto.subtle.digest('SHA-256', enc.encode(provided)),
    crypto.subtle.digest('SHA-256', enc.encode(expected))
  ]);
  const a = new Uint8Array(aBuf);
  const b = new Uint8Array(bBuf);
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

export async function onRequest(context: { request: Request; env: BaseCloudRunEnv }): Promise<Response> {
  if (context.env.ENVIRONMENT === 'production' || Boolean(context.env.LAB_ROUTER_SECRET)) {
    const valid = await isValidRouterSecret(context.request.headers.get('x-lab-router-secret'), context.env.LAB_ROUTER_SECRET);
    if (!valid) {
      return Response.json({ error: 'FORBIDDEN_DIRECT_ORIGIN' }, { status: 403 });
    }
  }
  const env = { ...context.env, KMS_SANDBOX_FALLBACK: 'true', AGENT_IDENTITY_SANDBOX_FALLBACK: 'true', SERVICENOW_CLONE_ONLY: 'true' } as AfiRuntimeEnv;
  rt ??= createRuntime(env);
  return handleAfiRequest(context.request, env, (e) => toDeps(rt!, e));
}

import type { BaseCloudRunEnv } from '@c2pig/lab-runtime';
import { handleAfiRequest, type AfiRuntimeEnv } from '../../../server/handler.ts';
import { createRuntime, toDeps, type Runtime } from '../../../server/engine/runtime.ts';

/**
 * Cloudflare Pages Functions deterministic fallback (used ONLY while CLOUD_RUN_ORIGIN_AGENT_FEDERATED_IDENTITY is unset
 * in 0trust-lab-router). Cloud KMS is exclusive to the Cloud Run origin (keyless SA IAM); this path uses ephemeral
 * P-256 signers, the sandbox Agent Identity and the ServiceNow clone. Isolates may restart, which resets the signers.
 */
let rt: Runtime | null = null;

export async function onRequest(context: { request: Request; env: BaseCloudRunEnv }): Promise<Response> {
  const env = { ...context.env, KMS_SANDBOX_FALLBACK: 'true', AGENT_IDENTITY_SANDBOX_FALLBACK: 'true', SERVICENOW_CLONE_ONLY: 'true' } as AfiRuntimeEnv;
  rt ??= createRuntime(env);
  return handleAfiRequest(context.request, env, (e) => toDeps(rt!, e));
}

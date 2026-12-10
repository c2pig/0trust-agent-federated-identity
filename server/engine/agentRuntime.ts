/** Real Vertex AI Agent Runtime wiring: derives the agent SPIFFE id and asks the deployed agent for an Agent Identity ID token. */
import { getGcpAccessToken, type GcpAuthEnv } from '@c2pig/lab-runtime';
import { GoogleAgentIdentityVerifier, registerAgentSpiffeIds } from '../../services/identity/agentIdentity.ts';
import type { AfiEnv } from './core.ts';

/** spiffe://<trust domain>/resources/aiplatform/<engine resource path> (matches the spike's observed `sub`). */
export function agentSpiffeId(issuer: string, engineResource: string): string {
  const trustDomain = issuer.split('/workloadIdentityPools/')[1];
  if (!trustDomain) throw new Error('AGENT_IDENTITY_ISSUER must be a workloadIdentityPools URL');
  return `spiffe://${trustDomain}/resources/aiplatform/${engineResource}`;
}

const CREDENTIAL_REUSE_MS = 4 * 60_000;

export interface RealAgent { verifier: GoogleAgentIdentityVerifier; credentialSource: () => Promise<string>; invoke: (classMethod: string, input: Record<string, unknown>) => Promise<unknown>; spiffeId: string }

export function createRealAgent(env: AfiEnv, fetchImpl: typeof fetch = fetch): RealAgent | null {
  const { AGENT_IDENTITY_ISSUER: issuer, AGENT_IDENTITY_AUDIENCE: audience, AGENT_ENGINE_RESOURCE: resource } = env;
  if (env.AGENT_IDENTITY_SANDBOX_FALLBACK !== 'false' || !issuer || !audience || !resource) return null;
  const spiffeId = agentSpiffeId(issuer, resource);
  registerAgentSpiffeIds(spiffeId);
  const region = resource.split('/locations/')[1]?.split('/')[0] ?? 'us-central1';
  const url = `https://${region}-aiplatform.googleapis.com/v1beta1/${resource}:query`;
  const invoke = async (classMethod: string, input: Record<string, unknown>): Promise<unknown> => {
    const token = await getGcpAccessToken(env as GcpAuthEnv);
    if (!token) throw new Error('NO_GCP_TOKEN');
    const res = await fetchImpl(url, {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ classMethod, input }),
      signal: AbortSignal.timeout(60_000)
    });
    if (!res.ok) throw new Error(`AGENT_QUERY_${res.status}`);
    return ((await res.json()) as { output?: unknown }).output;
  };
  // Reuse a minted credential for 4 minutes (the Broker accepts it for 5), so most requests skip the Agent Runtime round trip.
  let cached: { at: number; token: string } | null = null;
  const credentialSource = async (): Promise<string> => {
    if (cached && Date.now() - cached.at < CREDENTIAL_REUSE_MS) return cached.token;
    const at = Date.now();
    const out = await invoke('mint_credential', { audience });
    if (typeof out !== 'string') throw new Error('AGENT_BAD_OUTPUT');
    cached = { at, token: out };
    return out;
  };
  return { verifier: new GoogleAgentIdentityVerifier({ audience, issuer, fetchImpl }), credentialSource, invoke, spiffeId };
}

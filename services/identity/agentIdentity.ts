import { AGENT } from '../../src/contracts/afiContract.ts';
import { KmsSigner } from '../kms/signer.ts';
import { fromB64, utf8 } from '../shared/crypto.ts';

/**
 * Agent credential verification. The Broker never verifies the agent by network location, only by an attested identity.
 *
 *  - SandboxAgentIdentity: a test-signed JWT with a SPIFFE-style subject (CI, Pages fallback, AGENT_IDENTITY_SANDBOX_FALLBACK=true).
 *  - GoogleAgentIdentityVerifier: verifies a Google-signed OIDC ID token minted for the Vertex AI Agent Engine agent
 *    (audience = broker URL) against Google's public certs, then maps its principal to the policy registry.
 *    [CONFIRM] Google's docs describe SPIFFE IDs (spiffe://agents.global.org-<ORG>.system.id.goog/resources/...), 24h X.509
 *    certificates and certificate-bound access tokens, but not an external verification procedure; the ID-token path is the
 *    working assumption and is validated by the Mac end-to-end check in release 2.
 */
export interface VerifiedAgent { ok: boolean; spiffeId?: string; reason?: string }
export interface AgentIdentityVerifier {
  readonly mode: 'sandbox-agent-identity' | 'gcp-agent-identity';
  verify(credential: string | undefined): Promise<VerifiedAgent>;
}

export interface AgentRegistryEntry { spiffeId: string; ceiling: Record<string, readonly string[]>; maxDepth: number; owner: string; riskTier: string }
export const AGENT_REGISTRY: Record<string, AgentRegistryEntry> = {
  [AGENT.spiffeId]: { spiffeId: AGENT.spiffeId, ceiling: AGENT.scopeCeiling, maxDepth: AGENT.maxDelegationDepth, owner: AGENT.owner, riskTier: AGENT.riskTier }
};

/** Test-only issuer that stands in for GCP Agent Identity. */
export class SandboxAgentIdentity implements AgentIdentityVerifier {
  readonly mode = 'sandbox-agent-identity' as const;
  private readonly signer: KmsSigner;
  constructor(signer: KmsSigner) {
    this.signer = signer;
  }
  /** What the agent runtime would obtain from GCP (here: signed by the sandbox key). */
  async issueCredential(spiffeId: string = AGENT.spiffeId): Promise<string> {
    const now = Math.floor(Date.now() / 1000);
    const { jws } = await this.signer.sign('JWT', { iss: 'https://sandbox.agent-identity.example', sub: spiffeId, aud: 'agent-broker', iat: now, exp: now + 600 }, true);
    return jws;
  }
  async verify(credential: string | undefined): Promise<VerifiedAgent> {
    if (!credential) return { ok: false, reason: 'NO_CREDENTIAL' };
    const v = await this.signer.verify(credential);
    if (!v.valid || !v.claims) return { ok: false, reason: 'BAD_SIGNATURE' };
    const sub = String(v.claims.sub || '');
    if (Number(v.claims.exp) < Date.now() / 1000) return { ok: false, reason: 'EXPIRED' };
    if (!AGENT_REGISTRY[sub]) return { ok: false, reason: 'UNKNOWN_SPIFFE_ID' };
    return { ok: true, spiffeId: sub };
  }
}

interface GoogleJwk { kid: string; n: string; e: string; kty: string }
export class GoogleAgentIdentityVerifier implements AgentIdentityVerifier {
  readonly mode = 'gcp-agent-identity' as const;
  private keys: { at: number; jwks: GoogleJwk[] } | null = null;
  private readonly audience: string;
  private readonly principalToSpiffe: Record<string, string>;
  private readonly fetchImpl: typeof fetch;
  constructor(audience: string, principalToSpiffe: Record<string, string>, fetchImpl: typeof fetch = fetch) {
    this.audience = audience;
    this.principalToSpiffe = principalToSpiffe;
    this.fetchImpl = fetchImpl;
  }
  private async jwks(): Promise<GoogleJwk[]> {
    if (this.keys && Date.now() - this.keys.at < 3_600_000) return this.keys.jwks;
    const res = await this.fetchImpl('https://www.googleapis.com/oauth2/v3/certs', { signal: AbortSignal.timeout(4000) });
    const body = (await res.json()) as { keys: GoogleJwk[] };
    this.keys = { at: Date.now(), jwks: body.keys };
    return body.keys;
  }
  async verify(credential: string | undefined): Promise<VerifiedAgent> {
    if (!credential) return { ok: false, reason: 'NO_CREDENTIAL' };
    const [h, p, s] = credential.split('.');
    if (!h || !p || !s) return { ok: false, reason: 'MALFORMED' };
    try {
      const header = JSON.parse(new TextDecoder().decode(fromB64(h))) as { kid?: string; alg?: string };
      const claims = JSON.parse(new TextDecoder().decode(fromB64(p))) as { iss?: string; aud?: string; exp?: number; email?: string; sub?: string };
      if (header.alg !== 'RS256') return { ok: false, reason: 'BAD_ALG' };
      const jwk = (await this.jwks()).find((k) => k.kid === header.kid);
      if (!jwk) return { ok: false, reason: 'UNKNOWN_KID' };
      const key = await crypto.subtle.importKey('jwk', jwk as JsonWebKey, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
      const ok = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, fromB64(s), utf8(`${h}.${p}`));
      if (!ok) return { ok: false, reason: 'BAD_SIGNATURE' };
      if (claims.iss !== 'https://accounts.google.com' || claims.aud !== this.audience || Number(claims.exp) < Date.now() / 1000) return { ok: false, reason: 'BAD_CLAIMS' };
      const spiffe = this.principalToSpiffe[String(claims.email || claims.sub)];
      return spiffe && AGENT_REGISTRY[spiffe] ? { ok: true, spiffeId: spiffe } : { ok: false, reason: 'UNKNOWN_PRINCIPAL' };
    } catch {
      return { ok: false, reason: 'VERIFY_ERROR' };
    }
  }
}

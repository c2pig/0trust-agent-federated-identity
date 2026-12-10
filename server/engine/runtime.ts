import { SandboxAgentIdentity } from '../../services/identity/agentIdentity.ts';
import { createRealAgent } from './agentRuntime.ts';
import type { AgentIdentityVerifier } from '../../services/identity/agentIdentity.ts';
import { KmsSigner } from '../../services/kms/signer.ts';
import { createEvidenceStore } from '../../services/evidence/store.ts';
import { TelemetrySink } from '../../services/telemetry/sink.ts';
import type { AfiEnv, EngineDeps } from './afiEngine.ts';

type RealInvoke = (classMethod: string, input: Record<string, unknown>) => Promise<unknown>;
export interface Runtime { signers: EngineDeps['signers']; sandboxIdentity: SandboxAgentIdentity; verifier: AgentIdentityVerifier; agentCredentialSource?: () => Promise<string>; agentInvoke?: RealInvoke }

/** One set of signers per instance: three KMS keys (token, approval, ledger) or ephemeral P-256 doubles. */
export function createRuntime(env: AfiEnv): Runtime {
  const agentSandbox = new KmsSigner({ ...env, KMS_SANDBOX_FALLBACK: 'true' }, undefined, 'agent-identity-sandbox');
  const sandboxIdentity = new SandboxAgentIdentity(agentSandbox);
  const real = createRealAgent(env);
  return {
    signers: {
      token: new KmsSigner(env, env.GCP_KMS_TOKEN_KEY_VERSION, 'delegated-token'),
      approval: new KmsSigner(env, env.GCP_KMS_APPROVAL_KEY_VERSION, 'approval'),
      ledger: new KmsSigner(env, env.GCP_KMS_LEDGER_KEY_VERSION, 'ledger'),
      agentSandbox
    },
    sandboxIdentity,
    // Real Agent Runtime agent when AGENT_IDENTITY_SANDBOX_FALLBACK=false and issuer, audience and engine resource are set; else the sandbox.
    verifier: real?.verifier ?? sandboxIdentity,
    agentCredentialSource: real?.credentialSource,
    agentInvoke: real?.invoke
  };
}
export const toDeps = (rt: Runtime, env: AfiEnv, fetchImpl?: typeof fetch, leaseId?: string): EngineDeps => ({ env, signers: rt.signers, sandboxIdentity: rt.sandboxIdentity, verifier: rt.verifier, agentCredentialSource: rt.agentCredentialSource, agentInvoke: rt.agentInvoke, fetchImpl, telemetry: new TelemetrySink(env, fetchImpl), evidence: { store: createEvidenceStore(env, fetchImpl, leaseId), items: [] } });

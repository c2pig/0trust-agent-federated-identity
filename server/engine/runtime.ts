import { SandboxAgentIdentity } from '../../services/identity/agentIdentity.ts';
import { KmsSigner } from '../../services/kms/signer.ts';
import type { AfiEnv, EngineDeps } from './afiEngine.ts';

export interface Runtime { signers: EngineDeps['signers']; sandboxIdentity: SandboxAgentIdentity; verifier: SandboxAgentIdentity }

/** One set of signers per instance: three KMS keys (token, approval, ledger) or ephemeral P-256 doubles. */
export function createRuntime(env: AfiEnv): Runtime {
  const agentSandbox = new KmsSigner({ ...env, KMS_SANDBOX_FALLBACK: 'true' }, undefined, 'agent-identity-sandbox');
  const sandboxIdentity = new SandboxAgentIdentity(agentSandbox);
  return {
    signers: {
      token: new KmsSigner(env, env.GCP_KMS_TOKEN_KEY_VERSION, 'delegated-token'),
      approval: new KmsSigner(env, env.GCP_KMS_APPROVAL_KEY_VERSION, 'approval'),
      ledger: new KmsSigner(env, env.GCP_KMS_LEDGER_KEY_VERSION, 'ledger'),
      agentSandbox
    },
    sandboxIdentity,
    // Release 2: GoogleAgentIdentityVerifier when AGENT_IDENTITY_SANDBOX_FALLBACK=false and a deployed Agent Engine agent exists.
    verifier: sandboxIdentity
  };
}
export const toDeps = (rt: Runtime, env: AfiEnv, fetchImpl?: typeof fetch): EngineDeps => ({ env, signers: rt.signers, sandboxIdentity: rt.sandboxIdentity, verifier: rt.verifier, fetchImpl });

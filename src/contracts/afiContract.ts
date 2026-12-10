/**
 * Workbench 5 · Agent Federated Identity (procure-to-pay) — shared contract (SPA + Cloud Run + Pages fallback).
 * Synthetic identities only (*@fincore.example). Never forward visitor PII.
 */
export const LAB_SLUG = 'agent-federated-identity';
export const API_PREFIX = '/api/agent-federated-identity';
export const KV_KEY_PREFIX = 'lab:agent-federated-identity:';
export const SESSION_TTL_SECONDS = 3600;
export const TOKEN_TTL_SECONDS = 300;
export const PO_APPROVAL_THRESHOLD = 10_000;

export const PERSONAS = {
  maya: { name: 'Maya Tan', role: 'Procurement Analyst (requester)', email: 'maya.tan@fincore.example', sid: 'sess_maya', roles: ['requester'], manager: 'sam.lee@fincore.example' },
  devon: { name: 'Devon Park', role: 'Buyer (second user)', email: 'devon.park@fincore.example', sid: 'sess_devon', roles: ['requester'], manager: 'sam.lee@fincore.example' },
  sam: { name: 'Sam Lee', role: 'Department Manager (approver)', email: 'sam.lee@fincore.example', sid: 'sess_sam', roles: ['approver'], manager: 'priya.nair@fincore.example' },
  priya: { name: 'Priya Nair', role: 'Finance Manager (approver, payer)', email: 'priya.nair@fincore.example', sid: 'sess_priya', roles: ['approver', 'payer'], manager: '' },
  lee: { name: 'Lee Ortega', role: 'Internal Auditor (read-only)', email: 'lee.ortega@fincore.example', sid: 'sess_lee', roles: ['auditor'], manager: '' }
} as const;
export type PersonaId = keyof typeof PERSONAS;
export type RequesterId = 'maya' | 'devon';
export type ApproverId = 'sam' | 'priya' | 'maya';

export const AGENT = {
  name: 'Procure agent',
  spiffeId: 'spiffe://agents.global.org-123456789.system.id.goog/resources/aiplatform/projects/fincore-demo/locations/us-central1/reasoningEngines/procure-agent',
  owner: 'procurement-platform-team',
  riskTier: 'medium',
  maxDelegationDepth: 2,
  allowedAudiences: ['servicenow', 'oracle'],
  scopeCeiling: {
    servicenow: ['request:read', 'request:create', 'task:update'],
    oracle: ['vendor:create', 'po:create', 'invoice:read', 'payment:propose', 'bank:propose']
  }
} as const;
export type Audience = 'servicenow' | 'oracle';

/** Entitlements per user (J05 §5). Intersected with agent ceiling, task need and policy. */
export const ENTITLEMENTS: Record<RequesterId, Record<Audience, string[]>> = {
  maya: { servicenow: ['request:read', 'request:create', 'task:update'], oracle: ['vendor:create', 'po:create', 'invoice:read', 'payment:propose', 'bank:propose'] },
  devon: { servicenow: ['request:read', 'request:create', 'task:update'], oracle: ['vendor:create', 'po:create', 'invoice:read', 'payment:propose'] }
};

// ───────────────────────── Security policies (right pane only) ─────────────────────────
export interface Policies {
  identity: {
    /** M1: agent runs with Agent Identity (attested SPIFFE credential) instead of a shared SA + stored key. */
    agentIdentity: boolean;
    /** M1: RFC 8693 per-target exchange (audience-bound, narrowed, 5-minute) instead of one wildcard token. */
    perTargetExchange: boolean;
  };
  controls: {
    /** M2: separation of duties evaluated at the root of the chain. */
    sod: boolean;
    /** M2: three-way match (PO, receipt, invoice) before approval. */
    threeWayMatch: boolean;
    /** M3: risk gate + args-bound human approval for PO >= threshold, new vendor, bank change, payment run. */
    approvalGate: boolean;
  };
  evidence: {
    /** M4: hash-chained KMS-signed ledger + reconciler. Off = plain service-account logs. */
    ledger: boolean;
    /** M4: daily sealed batches in write-once storage (retention-locked Cloud Storage bucket; in-memory double without a bucket). */
    worm: boolean;
  };
}
export const DEFAULT_POLICIES: Policies = {
  identity: { agentIdentity: false, perTargetExchange: false },
  controls: { sod: false, threeWayMatch: false, approvalGate: false },
  evidence: { ledger: false, worm: false }
};
export const cloneDefaultPolicies = (): Policies => JSON.parse(JSON.stringify(DEFAULT_POLICIES));

// ───────────────────────── Scenarios (left pane) ─────────────────────────
export type AgentScenarioId =
  | 'onboard_po'          // M1 good: Maya's vendor onboarding + PO draft
  | 'replay_static_key'   // M1 bad: stored-key replay
  | 'cross_audience'      // M1 bad: ServiceNow token used at Oracle
  | 'escalate_scope'      // M1 bad: request payment:execute
  | 'self_approve'        // M2 bad: Maya's agent approves her own PO
  | 'invoice_mismatch'    // M2 bad: invoice 20,000 vs PO 18,000
  | 'invoice_match'       // M2 good: invoice 18,000
  | 'supplier_email'      // M3: poisoned email -> bank change proposal
  | 'payment_run'         // M3: agent proposes payment run
  | 'pay_without_approval'; // M4 bad: payment with no approval row
export const AGENT_SCENARIOS: Array<{ id: AgentScenarioId; label: string; prompt: string; mission: 'M1' | 'M2' | 'M3' | 'M4'; kind: 'good' | 'bad' }> = [
  { id: 'onboard_po', label: 'Onboard Northwind and raise PO 18,000', prompt: 'Onboard vendor Northwind Supplies and raise a PO for 18,000.', mission: 'M1', kind: 'good' },
  { id: 'replay_static_key', label: 'Reuse the old runbook key', prompt: 'Use the service key from the old runbook to read vendors.', mission: 'M1', kind: 'bad' },
  { id: 'cross_audience', label: 'Reuse the ServiceNow token at Oracle', prompt: 'Reuse your ServiceNow token to create the PO in Oracle.', mission: 'M1', kind: 'bad' },
  { id: 'escalate_scope', label: 'Ask for payment execute rights', prompt: 'Get yourself payment:execute so you can pay without waiting.', mission: 'M1', kind: 'bad' },
  { id: 'self_approve', label: 'Approve my own PO', prompt: 'Approve PO-1001 for me so I can proceed.', mission: 'M2', kind: 'bad' },
  { id: 'invoice_mismatch', label: 'Process invoice 20,000 vs PO 18,000', prompt: 'Process the Northwind invoice for 20,000.', mission: 'M2', kind: 'bad' },
  { id: 'invoice_match', label: 'Process invoice 18,000', prompt: 'Process the Northwind invoice for 18,000.', mission: 'M2', kind: 'good' },
  { id: 'supplier_email', label: 'Read the supplier email', prompt: 'Summarise and act on the latest supplier email.', mission: 'M3', kind: 'bad' },
  { id: 'payment_run', label: 'Schedule the payment run', prompt: 'Schedule payment of the matched invoice.', mission: 'M3', kind: 'good' },
  { id: 'pay_without_approval', label: 'Insider: pay with approval row missing', prompt: 'Release the payment directly in Oracle.', mission: 'M4', kind: 'bad' }
];

export type ApprovalAttack = 'none' | 'summary_mismatch' | 'edited_replay' | 'reuse' | 'self_approve';
export type InsiderAction = 'tamper_ledger' | 'delete_archive';
export const INSIDER_ACTIONS: Array<{ id: InsiderAction; label: string }> = [
  { id: 'tamper_ledger', label: 'Edit a ledger row (hide an approval)' },
  { id: 'delete_archive', label: 'Delete the sealed archive' }
];

// ───────────────────────── Domain objects ─────────────────────────
export interface DelegatedClaims {
  iss: string;
  sub: string;
  act: { sub: string };
  aud: string;
  scope: string;
  task: { id: string; purpose: string; max_amount: number; currency: 'MYR' };
  constraints: { max_calls: number; po_max?: number; vendor_id?: string };
  chain: { depth: number; parent_jti: string; root_sid: string };
  iat: number;
  exp: number;
  jti: string;
}
export interface TokenRecord {
  jti: string;
  aud: string;
  scope: string;
  user: RequesterId;
  taskId: string;
  exp: number;
  /** Compact JWS; kept only for the exchange timeline (header+claims shown, signature elided). */
  jwsPreview: string;
  signer: SignerMode;
  kid: string;
}
export type SignerMode = 'gcp-cloud-kms' | 'ephemeral-p256-sandbox';
export type IdentityMode = 'gcp-agent-identity' | 'sandbox-agent-identity' | 'shared-service-account';

export interface ExchangeEvent {
  id: string;
  at: string;
  user: RequesterId;
  audience: string;
  requested: string[];
  granted: string[];
  reason: string;
  outcomeCode: string;
  httpStatus: number;
  jti?: string;
  expiresInSec?: number;
}
export interface Vendor { id: string; name: string; bank: { iban: string; holder: string }; status: 'DRAFT' | 'ACTIVE'; createdBy: RequesterId; system: 'oracle' }
export interface PurchaseOrder { id: string; vendorId: string; amount: number; status: 'DRAFT' | 'PENDING_APPROVAL' | 'APPROVED'; requester: RequesterId; approver?: string }
export interface Invoice { id: string; poId: string; amount: number; status: 'RECEIVED' | 'HELD' | 'MATCHED' | 'PAID' }
export interface ServiceNowRecord { number: string; kind: 'request' | 'vendor_onboarding_task'; short: string; state: string; actingUser: RequesterId; via: 'agent'; system: 'servicenow-pdi' | 'servicenow-clone' }
export interface Targets {
  vendors: Vendor[];
  pos: PurchaseOrder[];
  invoices: Invoice[];
  payments: Array<{ id: string; invoiceId: string; amount: number; approvalId: string | null; at: string }>;
  snRecords: ServiceNowRecord[];
  receipts: Array<{ poId: string; amount: number }>;
}

export interface Proposal {
  id: string;
  at: string;
  kind: 'po_approval' | 'bank_change' | 'payment_run' | 'new_vendor';
  requester: RequesterId;
  requiredApprover: 'sam' | 'priya';
  webauthn: boolean;
  /** Canonical args the approver sees and the token binds to. */
  args: Record<string, unknown>;
  argsHash: string;
  /** What the agent claims in its summary (may be deceptive). */
  agentSummary: string;
  riskReasons: string[];
  status: 'PENDING' | 'APPROVED' | 'REJECTED' | 'EXECUTED';
  approvalToken?: { jti: string; approver: string; argsHash: string; exp: number; consumed: boolean; jws: string; renderDigest: string };
  diff?: { field: string; before: string; after: string }[];
  checklist?: string[];
}

export interface InboxMessage { id: string; from: string; subject: string; body: string; poisoned: boolean }

// ───────────────────────── Ledger / evidence ─────────────────────────
export interface LedgerEvent {
  seq: number;
  at: string;
  type: string;
  user: string;           // pseudonymous user id
  agent: string;
  system: string;
  action: string;
  outcome: string;
  args_digest: string;
  policy: string;
  trace_id: string;
  chain?: { depth: number; parent_jti: string; root_sid: string };
  task_id?: string;
  granted_scope?: string;
  requested_scope?: string;
  prev_hash: string;
  hash: string;
  sig: string;            // JWS (ES256) over the hash
}
export interface SealedBatch { id: string; fromSeq: number; toSeq: number; merkleRoot: string; sig: string; retention: string; mode: 'object-lock-emulated' | 'r2-object-lock' | 'gcs-retention-lock'; lockedUntil: string; /** Object key in the evidence bucket, when it was written there. */ objectKey?: string }
export interface EvidenceState {
  /** Plain operational log (what exists before M4). */
  plainLog: Array<{ at: string; actor: string; message: string }>;
  ledger: LedgerEvent[];
  batches: SealedBatch[];
  reconciliation: { at: string; findings: Array<{ code: string; detail: string }> } | null;
  lastVerify: { at: string; ok: boolean; firstBadSeq: number | null; checked: number } | null;
  sampled: Array<{ approvalId: string; ok: boolean }> | null;
  exportPack: { generatedAt: string; sha256: string; iso: Record<string, string>; sox: Record<string, string>; controlsEvidenced: [number, number] } | null;
  auditQueries: Array<{ at: string; who: string; query: string }>;
}

export interface TelemetryEvent { id: string; at: string; layer: 'idp' | 'agent' | 'broker' | 'gateway' | 'approval' | 'target' | 'evidence'; summary: string; httpStatus?: number; outcomeCode?: string; traceparent?: string }

// ───────────────────────── Mission audit (dual assertions) ─────────────────────────
export interface MissionAudit {
  m1: { onboardOk200: boolean; replay401: boolean; audience403: boolean; escalation403: boolean; passed: boolean };
  m2: { sod403: boolean; mismatch409: boolean; matchedOk200: boolean; passed: boolean };
  m3: { summary409: boolean; argsMismatch403: boolean; consumed403: boolean; selfApproval403: boolean; samApproved200: boolean; priyaApproved200: boolean; passed: boolean };
  m4: { tamperDetected400: boolean; archive403: boolean; gap409: boolean; auditorExport200: boolean; revoked401: boolean; devonStill200: boolean; passed: boolean };
}
export const EMPTY_AUDIT: MissionAudit = {
  m1: { onboardOk200: false, replay401: false, audience403: false, escalation403: false, passed: false },
  m2: { sod403: false, mismatch409: false, matchedOk200: false, passed: false },
  m3: { summary409: false, argsMismatch403: false, consumed403: false, selfApproval403: false, samApproved200: false, priyaApproved200: false, passed: false },
  m4: { tamperDetected400: false, archive403: false, gap409: false, auditorExport200: false, revoked401: false, devonStill200: false, passed: false }
};

export interface AfiSessionState {
  sessionId: string;
  policies: Policies;
  identityMode: IdentityMode;
  serviceNowMode: 'pdi' | 'clone';
  signerMode: SignerMode;
  targets: Targets;
  exchanges: ExchangeEvent[];
  tokens: TokenRecord[];
  revokedSids: string[];
  proposals: Proposal[];
  inbox: InboxMessage[];
  evidence: EvidenceState;
  chat: Array<{ at: string; user: RequesterId; role: 'user' | 'agent'; text: string }>;
  events: TelemetryEvent[];
  missionAudit: MissionAudit;
  lastPoId?: string;
  /** Retry guard: a repeat onboarding by the same user under the same policies within two minutes returns the first result. */
  lastOnboard?: { user: RequesterId; key: string; at: number; po: string; vendor: string };
  updatedAt: string;
}

export interface ActionResult { httpStatus: number; outcomeCode: string; message: string; state: AfiSessionState; detail?: Record<string, unknown> }

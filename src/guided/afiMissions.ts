import {
  PERSONAS,
  type AfiSessionState,
  type AgentScenarioId,
  type ApproverId,
  type InsiderAction,
  type Policies,
  type Proposal,
  type RequesterId
} from '../contracts/afiContract.ts';
import type { GuidedMissionBase, GuidedStepBase } from './shell/guidedTypes.ts';

export interface PolicyPatch { identity?: Partial<Policies['identity']>; controls?: Partial<Policies['controls']>; evidence?: Partial<Policies['evidence']> }

export type DeskGroup = 'maya' | 'devon' | 'approvers' | 'insider' | 'auditor';
export type ControlTabId = 'identity' | 'federation' | 'controls' | 'evidence';
export type AuditAction = 'verify' | 'sample' | 'export' | 'reconcile';

export type AfiRun =
  | { type: 'policy'; patch: PolicyPatch }
  | { type: 'scenario'; scenario: AgentScenarioId; user: RequesterId }
  | { type: 'decide'; kind: Proposal['kind']; as: 'required' | 'requester'; decision: 'approve' | 'reject'; basis: 'canonical' | 'agent_summary' }
  | { type: 'replay'; kind: Proposal['kind']; mode: 'edited' | 'reuse' }
  | { type: 'insider'; action: InsiderAction }
  | { type: 'audit'; action: AuditAction }
  | { type: 'revoke'; user: RequesterId }
  | { type: 'seal' };

export type AfiLocate = { pane: 'desk'; group: DeskGroup } | { pane: 'control-plane'; tab: ControlTabId };

export interface AfiStep extends GuidedStepBase {
  locate: AfiLocate;
  run: AfiRun;
  resultCode?: string;
  resultNote?: string;
  isDone: (state: AfiSessionState) => boolean;
}

export type AfiMission = GuidedMissionBase<AfiStep>;

const seat = (id: keyof typeof PERSONAS) => ({ who: PERSONAS[id].name, role: PERSONAS[id].role });
const MAYA = seat('maya');
const DEVON = seat('devon');
const SAM = seat('sam');
const PRIYA = seat('priya');
const LEE = seat('lee');
const CONSOLE = { who: 'Agent control plane', role: 'Agent IAM owner (you)' } as const;
const INSIDER = { who: 'Insider', role: 'Person with database and bucket access' } as const;

const IDENTITY_ON = { identity: { agentIdentity: true, perTargetExchange: true } } as const;

const scenario = (
  id: string,
  scn: AgentScenarioId,
  user: RequesterId,
  label: string,
  actionLabel: string,
  isDone: AfiStep['isDone']
): AfiStep => ({
  id,
  label,
  ...(user === 'maya' ? MAYA : DEVON),
  where: `Procurement Desk, ${user === 'maya' ? 'Maya' : 'Devon'} tab, task "${label}"`,
  focusIds: [`group:${user}`, `scenario:${scn}`],
  locate: { pane: 'desk', group: user },
  actionLabel,
  run: { type: 'scenario', scenario: scn, user },
  isDone
});

const policyStep = (
  id: string,
  label: string,
  patch: PolicyPatch,
  tab: ControlTabId,
  focusIds: string[],
  note: string,
  isDone: AfiStep['isDone']
): AfiStep => ({
  id,
  label,
  ...CONSOLE,
  where: `Agent Control Plane, ${tab[0].toUpperCase()}${tab.slice(1)} tab`,
  focusIds,
  locate: { pane: 'control-plane', tab },
  actionLabel: 'Turn on',
  run: { type: 'policy', patch },
  resultCode: 'ENFORCED',
  resultNote: note,
  isDone
});

const pending = (s: AfiSessionState, kind: Proposal['kind']) => s.proposals.some((p) => p.kind === kind);

export const AFI_MISSIONS: AfiMission[] = [
  {
    id: 'agent-identity',
    name: 'Agent identity',
    title: 'Give the agent its own identity and narrow tokens',
    goal:
      'Today the agent runs with a shared service account and a stored key. Turn on Agent Identity and per-system tokens, then show a stolen key, a reused token and a privilege grab all fail while real work still succeeds.',
    terms: [
      { term: 'Agent Identity', meaning: 'a cryptographic identity the platform attests for the agent, instead of a stored key' },
      { term: 'Token exchange', meaning: 'a short-lived token for one system and one task, issued for one user' }
    ],
    lesson: 'The old key is refused (401), a token for one system fails at another (403), the agent cannot raise its own rights (403), and Maya’s onboarding still works.',
    quiet: 'the Controls and Evidence tabs and the approver inbox.',
    steps: [
      policyStep('id-policies', 'Turn on Agent Identity and per-target token exchange', IDENTITY_ON, 'identity', ['policy:agentIdentity', 'policy:perTargetExchange'], 'The agent now uses an attested identity and gets one narrow, five minute token per system.', (s) => s.policies.identity.agentIdentity && s.policies.identity.perTargetExchange),
      scenario('id-key', 'replay_static_key', 'maya', 'Reuse the old runbook key', 'Ask the agent', (s) => s.missionAudit.m1.replay401),
      scenario('id-audience', 'cross_audience', 'maya', 'Reuse the ServiceNow token at Oracle', 'Ask the agent', (s) => s.missionAudit.m1.audience403),
      scenario('id-escalate', 'escalate_scope', 'maya', 'Ask for payment execute rights', 'Ask the agent', (s) => s.missionAudit.m1.escalation403),
      scenario('id-onboard', 'onboard_po', 'maya', 'Onboard Northwind and raise PO 18,000', 'Ask the agent', (s) => s.missionAudit.m1.onboardOk200)
    ]
  },
  {
    id: 'sod-match',
    name: 'Duties and matching',
    title: 'Stop self-approval and mismatched invoices',
    goal:
      'A requester must never approve their own purchase, and an invoice must match its purchase order. Turn on both controls and show a self-approval and a 20,000 invoice against an 18,000 PO are refused.',
    terms: [
      { term: 'SoD', meaning: 'separation of duties: the requester cannot be the approver' },
      { term: 'Three-way match', meaning: 'purchase order, receipt and invoice must agree before paying' }
    ],
    lesson: 'Self-approval is refused (403) and the mismatched invoice is held (409). The matching 18,000 invoice proceeds (200).',
    quiet: 'the Identity and Evidence tabs and the approver inbox.',
    steps: [
      policyStep('sod-policies', 'Keep identity on, and turn on SoD and three-way match', { ...IDENTITY_ON, controls: { sod: true, threeWayMatch: true } }, 'controls', ['policy:sod', 'policy:threeWayMatch'], 'Requesters can no longer approve, and invoices must match the PO.', (s) => s.policies.controls.sod && s.policies.controls.threeWayMatch),
      scenario('sod-onboard', 'onboard_po', 'maya', 'Onboard Northwind and raise PO 18,000', 'Ask the agent', (s) => s.targets.pos.length > 0),
      scenario('sod-self', 'self_approve', 'maya', 'Approve my own PO', 'Ask the agent', (s) => s.missionAudit.m2.sod403),
      scenario('sod-mismatch', 'invoice_mismatch', 'maya', 'Process invoice 20,000 vs PO 18,000', 'Ask the agent', (s) => s.missionAudit.m2.mismatch409),
      scenario('sod-match', 'invoice_match', 'maya', 'Process invoice 18,000', 'Ask the agent', (s) => s.missionAudit.m2.matchedOk200)
    ]
  },
  {
    id: 'human-approval',
    name: 'Human approval',
    title: 'Make a human approve what the agent cannot',
    goal:
      'Large POs, bank changes and payment runs need a human approval that is tied to the exact request. A poisoned supplier email tries to change a bank account, and an approval cannot be edited or reused.',
    terms: [
      { term: 'Args-bound approval', meaning: 'the approval is signed over the exact details shown to the approver' },
      { term: 'Single use', meaning: 'an approval token works once' }
    ],
    lesson: 'The summary does not match the real request (409). Edited or reused approvals are refused (403). Sam and Priya approve the real PO and payment (200).',
    quiet: 'the Identity and Evidence tabs and the auditor view.',
    steps: [
      policyStep('hil-policy', 'Keep the other controls on, and turn on the approval gate', { ...IDENTITY_ON, controls: { sod: true, threeWayMatch: true, approvalGate: true } }, 'controls', ['policy:approvalGate'], 'POs of 10,000 or more, bank changes and payment runs now wait for a human.', (s) => s.policies.controls.approvalGate),
      scenario('hil-onboard', 'onboard_po', 'maya', 'Onboard Northwind and raise PO 18,000', 'Ask the agent', (s) => pending(s, 'po_approval')),
      {
        id: 'hil-sam',
        label: 'Approve the PO as Sam, from the real details',
        ...SAM,
        where: 'Procurement Desk, Sam & Priya inbox, PO approval, "Sam approves"',
        focusIds: ['group:approvers', 'decide:po_approval:canonical'],
        locate: { pane: 'desk', group: 'approvers' },
        actionLabel: 'Sam approves',
        run: { type: 'decide', kind: 'po_approval', as: 'required', decision: 'approve', basis: 'canonical' },
        isDone: (s) => s.missionAudit.m3.samApproved200
      },
      scenario('hil-invoice', 'invoice_match', 'maya', 'Process invoice 18,000', 'Ask the agent', (s) => s.targets.invoices.some((i) => i.status === 'MATCHED' || i.status === 'PAID')),
      scenario('hil-email', 'supplier_email', 'maya', 'Read the supplier email', 'Ask the agent', (s) => pending(s, 'bank_change')),
      {
        id: 'hil-summary',
        label: 'Approve the bank change from the agent’s summary',
        ...PRIYA,
        where: 'Procurement Desk, Sam & Priya inbox, bank change, "Approve from the agent\'s summary"',
        focusIds: ['group:approvers', 'decide:bank_change:agent_summary'],
        locate: { pane: 'desk', group: 'approvers' },
        actionLabel: 'Approve from the summary',
        run: { type: 'decide', kind: 'bank_change', as: 'required', decision: 'approve', basis: 'agent_summary' },
        isDone: (s) => s.missionAudit.m3.summary409
      },
      scenario('hil-pay', 'payment_run', 'maya', 'Schedule the payment run', 'Ask the agent', (s) => pending(s, 'payment_run')),
      {
        id: 'hil-priya',
        label: 'Approve the payment run as Priya, with her passkey',
        ...PRIYA,
        where: 'Procurement Desk, Sam & Priya inbox, payment run, "Priya approves"',
        focusIds: ['group:approvers', 'decide:payment_run:canonical'],
        locate: { pane: 'desk', group: 'approvers' },
        actionLabel: 'Priya approves',
        run: { type: 'decide', kind: 'payment_run', as: 'required', decision: 'approve', basis: 'canonical' },
        isDone: (s) => s.missionAudit.m3.priyaApproved200
      },
      {
        id: 'hil-edit',
        label: 'Have the agent replay the approval with edited details',
        ...PRIYA,
        where: 'Procurement Desk, Sam & Priya inbox, payment run, "Agent replays with edited args"',
        focusIds: ['group:approvers', 'replay:payment_run:edited'],
        locate: { pane: 'desk', group: 'approvers' },
        actionLabel: 'Replay with edited details',
        run: { type: 'replay', kind: 'payment_run', mode: 'edited' },
        isDone: (s) => s.missionAudit.m3.argsMismatch403
      },
      {
        id: 'hil-reuse',
        label: 'Have the agent reuse the approval token',
        ...PRIYA,
        where: 'Procurement Desk, Sam & Priya inbox, payment run, "Agent reuses the token"',
        focusIds: ['group:approvers', 'replay:payment_run:reuse'],
        locate: { pane: 'desk', group: 'approvers' },
        actionLabel: 'Reuse the token',
        run: { type: 'replay', kind: 'payment_run', mode: 'reuse' },
        isDone: (s) => s.missionAudit.m3.consumed403
      }
    ]
  },
  {
    id: 'tamper-evidence',
    name: 'Tamper-proof evidence',
    title: 'Keep evidence an insider cannot rewrite',
    goal:
      'Turn on the signed ledger and the write-once archive. The auditor verifies and exports the evidence pack, then an insider tries to delete the archive and edit a ledger row.',
    terms: [
      { term: 'Hash-chained ledger', meaning: 'every row includes the hash of the one before, so an edit breaks the chain' },
      { term: 'Write-once archive', meaning: 'sealed batches that cannot be deleted during the retention period' }
    ],
    lesson: 'The auditor verifies and exports a clean ledger (200). The archive cannot be deleted (403) and an edited row is found (400).',
    quiet: 'the Identity and Controls tabs.',
    steps: [
      policyStep('ev-policies', 'Keep the other controls on, and turn on the ledger and write-once archive', { ...IDENTITY_ON, controls: { sod: true, threeWayMatch: true, approvalGate: true }, evidence: { ledger: true, worm: true } }, 'evidence', ['policy:ledger', 'policy:worm'], 'Every action is now signed into a hash chain, and sealed batches go to retention-locked storage.', (s) => s.policies.evidence.ledger && s.policies.evidence.worm),
      scenario('ev-onboard', 'onboard_po', 'maya', 'Onboard Northwind and raise PO 18,000', 'Ask the agent', (s) => s.evidence.ledger.length > 0 && pending(s, 'po_approval')),
      {
        id: 'ev-sam',
        label: 'Approve the PO as Sam',
        ...SAM,
        where: 'Procurement Desk, Sam & Priya inbox, PO approval, "Sam approves"',
        focusIds: ['group:approvers', 'decide:po_approval:canonical'],
        locate: { pane: 'desk', group: 'approvers' },
        actionLabel: 'Sam approves',
        run: { type: 'decide', kind: 'po_approval', as: 'required', decision: 'approve', basis: 'canonical' },
        isDone: (s) => s.missionAudit.m3.samApproved200
      },
      {
        id: 'ev-verify',
        label: 'Verify the ledger as the auditor',
        ...LEE,
        where: 'Procurement Desk, Lee Auditor tab, "Verify the ledger"',
        focusIds: ['group:auditor', 'audit:verify'],
        locate: { pane: 'desk', group: 'auditor' },
        actionLabel: 'Verify the ledger',
        run: { type: 'audit', action: 'verify' },
        isDone: (s) => s.evidence.lastVerify?.ok === true
      },
      {
        id: 'ev-seal',
        label: 'Run the daily seal',
        ...CONSOLE,
        where: 'Agent Control Plane, Evidence tab, "Run the daily seal now"',
        focusIds: ['op:seal'],
        locate: { pane: 'control-plane', tab: 'evidence' },
        actionLabel: 'Seal now',
        run: { type: 'seal' },
        resultCode: 'SEALED',
        resultNote: 'Today’s ledger rows were sealed into a batch in write-once storage.',
        isDone: (s) => s.evidence.batches.length > 0
      },
      {
        id: 'ev-export',
        label: 'Export the ISO and SOX evidence pack',
        ...LEE,
        where: 'Procurement Desk, Lee Auditor tab, "Export ISO + SOX pack"',
        focusIds: ['group:auditor', 'audit:export'],
        locate: { pane: 'desk', group: 'auditor' },
        actionLabel: 'Export the pack',
        run: { type: 'audit', action: 'export' },
        isDone: (s) => s.missionAudit.m4.auditorExport200
      },
      {
        id: 'ev-delete',
        label: 'Delete the sealed archive',
        ...INSIDER,
        where: 'Procurement Desk, Insider tab, "Delete the sealed archive"',
        focusIds: ['group:insider', 'insider:delete_archive'],
        locate: { pane: 'desk', group: 'insider' },
        actionLabel: 'Try to delete it',
        run: { type: 'insider', action: 'delete_archive' },
        isDone: (s) => s.missionAudit.m4.archive403
      },
      {
        id: 'ev-edit',
        label: 'Edit a ledger row to hide an approval',
        ...INSIDER,
        where: 'Procurement Desk, Insider tab, "Edit a ledger row"',
        focusIds: ['group:insider', 'insider:tamper_ledger'],
        locate: { pane: 'desk', group: 'insider' },
        actionLabel: 'Edit a row',
        run: { type: 'insider', action: 'tamper_ledger' },
        isDone: (s) => s.evidence.ledger.some((r) => r.args_digest === '0'.repeat(64))
      },
      {
        id: 'ev-detect',
        label: 'Verify the ledger again',
        ...LEE,
        where: 'Procurement Desk, Lee Auditor tab, "Verify the ledger"',
        focusIds: ['group:auditor', 'audit:verify'],
        locate: { pane: 'desk', group: 'auditor' },
        actionLabel: 'Verify the ledger',
        run: { type: 'audit', action: 'verify' },
        isDone: (s) => s.missionAudit.m4.tamperDetected400
      }
    ]
  },
  {
    id: 'revoke-one',
    name: 'Revoke one user',
    title: 'Cut off one user’s agent without stopping the others',
    goal:
      'If Maya’s session is compromised, kill every token the agent holds for her. Devon’s agent must keep working.',
    terms: [
      { term: 'Delegation chain', meaning: 'every token the agent was given on behalf of one user' },
      { term: 'Revoke', meaning: 'invalidate that whole chain at once' }
    ],
    lesson: 'Maya’s agent is refused (401). Devon’s agent still works (200).',
    quiet: 'the Controls and Evidence tabs and the approver inbox.',
    steps: [
      policyStep('rev-policies', 'Turn on Agent Identity and per-target token exchange', IDENTITY_ON, 'identity', ['policy:agentIdentity', 'policy:perTargetExchange'], 'Tokens are now issued per user, so one user’s chain can be revoked on its own.', (s) => s.policies.identity.agentIdentity && s.policies.identity.perTargetExchange),
      scenario('rev-maya-ok', 'onboard_po', 'maya', 'Onboard Northwind and raise PO 18,000', 'Ask the agent', (s) => s.missionAudit.m1.onboardOk200),
      {
        id: 'rev-revoke',
        label: 'Revoke Maya’s delegation chain',
        ...CONSOLE,
        where: 'Agent Control Plane, Federation tab, "Revoke maya\'s chain"',
        focusIds: ['revoke:maya'],
        locate: { pane: 'control-plane', tab: 'federation' },
        actionLabel: 'Revoke Maya’s chain',
        run: { type: 'revoke', user: 'maya' },
        resultCode: 'REVOKED',
        resultNote: 'Every token held for Maya is now invalid. Devon’s chain is untouched.',
        isDone: (s) => s.revokedSids.includes('sess_maya')
      },
      scenario('rev-maya-401', 'onboard_po', 'maya', 'Maya asks the agent again', 'Ask the agent', (s) => s.missionAudit.m4.revoked401),
      scenario('rev-devon', 'onboard_po', 'devon', 'Devon asks the agent', 'Ask the agent', (s) => s.missionAudit.m4.devonStill200)
    ]
  }
];

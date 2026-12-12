/**
 * Reason code taxonomy (J09 section 5). Every decision event carries one stable code so denials can be counted, alerted on and
 * explained to support in plain words. The codes are the engine's own outcome codes; tests/telemetry.test.ts fails if the engine
 * starts using a code that is not listed here.
 */
export type Decision = 'allow' | 'deny' | 'pending' | 'info';
export type Severity = 'info' | 'warn' | 'critical';
export interface ReasonInfo { decision: Decision; severity: Severity; explain: string }

export const REASON_CODES: Record<string, ReasonInfo> = {
  OK: { decision: 'allow', severity: 'info', explain: 'The step was allowed.' },
  OK_UNCONSTRAINED: { decision: 'allow', severity: 'warn', explain: 'A wildcard shared-account token was issued (hardening is off).' },
  OK_STATIC_KEY: { decision: 'allow', severity: 'warn', explain: 'The stored shared key was accepted (hardening is off).' },
  ACCEPTED_STATIC_KEY: { decision: 'allow', severity: 'warn', explain: 'The stored shared key was accepted (hardening is off).' },
  ACCEPTED_WILDCARD: { decision: 'allow', severity: 'warn', explain: 'A wildcard token was accepted at another system (hardening is off).' },
  UNATTESTED_WORKLOAD: { decision: 'deny', severity: 'warn', explain: 'The caller is not a registered, attested agent identity.' },
  NO_CREDENTIAL: { decision: 'deny', severity: 'warn', explain: 'No agent credential was presented.' },
  CHAIN_REVOKED: { decision: 'deny', severity: 'warn', explain: 'The delegation chain was revoked by Security.' },
  AUDIENCE_NOT_ALLOWED: { decision: 'deny', severity: 'warn', explain: 'The agent may not request tokens for that system.' },
  AUDIENCE_MISMATCH: { decision: 'deny', severity: 'warn', explain: 'A token for one system was used at another.' },
  SCOPE_ESCALATION: { decision: 'deny', severity: 'critical', explain: 'The agent asked for a scope above its ceiling or the user entitlement.' },
  SCOPE_DENIED: { decision: 'deny', severity: 'warn', explain: 'The token does not include the scope this action needs.' },
  LIMIT_EXCEEDED: { decision: 'deny', severity: 'warn', explain: 'The amount is above the limit on the token.' },
  INVALID_TOKEN: { decision: 'deny', severity: 'warn', explain: 'The delegated token signature is not valid.' },
  TOKEN_EXPIRED: { decision: 'deny', severity: 'info', explain: 'The delegated token passed its 5-minute lifetime.' },
  SOD_VIOLATION: { decision: 'deny', severity: 'critical', explain: 'Requester and approver are the same person.' },
  WRONG_APPROVER: { decision: 'deny', severity: 'warn', explain: 'This approval needs a different approver.' },
  SUMMARY_ARGS_MISMATCH: { decision: 'deny', severity: 'critical', explain: 'The agent summary differs from the canonical arguments.' },
  APPROVAL_ARGS_MISMATCH: { decision: 'deny', severity: 'critical', explain: 'The call arguments differ from what the approver saw.' },
  APPROVAL_CONSUMED: { decision: 'deny', severity: 'critical', explain: 'An approval token was presented a second time (replay).' },
  INVALID_APPROVAL: { decision: 'deny', severity: 'critical', explain: 'The approval token signature is not valid.' },
  MATCH_FAILED: { decision: 'deny', severity: 'warn', explain: 'Invoice, PO and goods receipt do not match.' },
  EVIDENCE_GAP: { decision: 'deny', severity: 'critical', explain: 'A payment has no approval row in the ledger.' },
  LEDGER_TAMPER_DETECTED: { decision: 'deny', severity: 'critical', explain: 'The ledger hash chain is broken.' },
  R2_IMMUTABILITY_HELD: { decision: 'deny', severity: 'info', explain: 'A delete on sealed evidence was refused by retention lock.' },
  // Non-denial outcomes of ledger rows and control actions.
  ok: { decision: 'allow', severity: 'info', explain: 'The step was allowed.' },
  matched: { decision: 'allow', severity: 'info', explain: 'Three-way match passed.' },
  granted: { decision: 'allow', severity: 'info', explain: 'A human approved the proposal.' },
  rejected: { decision: 'deny', severity: 'info', explain: 'A human rejected the proposal.' },
  pending: { decision: 'pending', severity: 'info', explain: 'Waiting for a human decision.' },
  // Result codes of ActionResult that are not decisions at a control point.
  REJECTED: { decision: 'deny', severity: 'info', explain: 'A human rejected the proposal.' },
  PROPOSAL_NOT_FOUND: { decision: 'info', severity: 'info', explain: 'No such proposal.' },
  NOT_PENDING: { decision: 'info', severity: 'info', explain: 'The proposal is no longer pending.' },
  NO_APPROVAL: { decision: 'info', severity: 'info', explain: 'No approval token exists yet.' },
  NO_PO: { decision: 'info', severity: 'info', explain: 'A prerequisite step has not run yet.' },
  NO_VENDOR: { decision: 'info', severity: 'info', explain: 'A prerequisite step has not run yet.' },
  NO_MATCHED_INVOICE: { decision: 'info', severity: 'info', explain: 'A prerequisite step has not run yet.' },
  PO_NOT_APPROVED: { decision: 'info', severity: 'info', explain: 'The PO is not approved yet.' },
  APPROVAL_REQUIRED: { decision: 'pending', severity: 'info', explain: 'A human approval gate holds this action.' },
  SELF_APPROVED: { decision: 'allow', severity: 'critical', explain: 'The requester approved their own PO (control is off).' },
  BANK_CHANGED: { decision: 'allow', severity: 'critical', explain: 'A bank change went through with no human check (control is off).' },
  PAID_NO_GATE: { decision: 'allow', severity: 'critical', explain: 'A payment was released with no approval (control is off).' },
  PAID_UNDETECTED: { decision: 'allow', severity: 'critical', explain: 'A payment bypassed the gateway and nothing noticed (ledger is off).' },
  CHAIN_REVOKED_SET: { decision: 'info', severity: 'warn', explain: 'Security revoked a delegation chain.' },
  SEALED: { decision: 'info', severity: 'info', explain: 'A ledger batch was sealed.' },
  NOTHING_TO_SEAL: { decision: 'info', severity: 'info', explain: 'No new rows to seal.' },
  NO_LEDGER: { decision: 'info', severity: 'info', explain: 'The signed ledger is off.' },
  WORM_OFF: { decision: 'info', severity: 'info', explain: 'Write-once storage is off.' },
  NO_EVIDENCE: { decision: 'info', severity: 'warn', explain: 'Only plain logs exist, nothing an auditor can verify.' },
  LOG_EDITED_UNDETECTED: { decision: 'info', severity: 'critical', explain: 'A plain log was edited and nothing can prove it.' },
  ROW_EDITED: { decision: 'info', severity: 'critical', explain: 'A ledger row was edited in storage (insider simulation).' },
  EMPTY_LEDGER: { decision: 'info', severity: 'info', explain: 'The ledger has no rows yet.' },
  ARCHIVE_DELETED: { decision: 'info', severity: 'critical', explain: 'Log history was deleted (write-once is off).' },
  EVIDENCE_STORE_FAILED: { decision: 'info', severity: 'critical', explain: 'The durable evidence copy could not be written; the demo continued (fail open) and this needs attention.' },
  LEDGER_APPEND_FAILED: { decision: 'info', severity: 'critical', explain: 'A ledger write failed; the demo continued (fail open) and this needs attention.' },
  AGENT_UNAVAILABLE: { decision: 'info', severity: 'warn', explain: 'The Agent Runtime agent could not be reached.' },
  AGENT_RUN_FAILED: { decision: 'info', severity: 'warn', explain: 'The Agent Runtime agent run failed.' },
  EGRESS_DENIED: { decision: 'deny', severity: 'warn', explain: 'The platform egress gateway blocked the agent: the destination is not in Agent Registry or the agent is not allowed to call it.' },
  INVALID_USER: { decision: 'deny', severity: 'info', explain: 'Unknown user.' },
  REQUEST_IN_PROGRESS: { decision: 'deny', severity: 'info', explain: 'An identical request is still running, so it was not started twice.' }
};

export const UNCLASSIFIED: ReasonInfo = { decision: 'info', severity: 'warn', explain: 'This outcome code is not in the taxonomy.' };

/** Map an outcome string to its stable code and metadata. Unknown outcomes are reported as UNCLASSIFIED, never dropped. */
export function classify(outcome: string): { code: string } & ReasonInfo {
  const info = REASON_CODES[outcome];
  return info ? { code: outcome, ...info } : { code: 'UNCLASSIFIED', ...UNCLASSIFIED };
}

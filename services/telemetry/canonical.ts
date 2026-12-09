/**
 * Canonical decision event (J09 section 3). One event is created at the decision point. The signed ledger row is written first
 * (when the ledger policy is on); the operational projection below carries the same ids plus the ledger seq and hash, so Grafana
 * can link to evidence without being evidence. It holds pseudonymous ids and hashes only: no tokens, no payloads, no emails.
 */
import { type Decision, type Severity, classify } from './reasonCodes.ts';

export const EVENT_SCHEMA = 'afi.event/v1';

export interface CanonicalEvent {
  schema: typeof EVENT_SCHEMA;
  event_id: string;
  at: string;
  lab: 'agent-federated-identity';
  trace_id: string;
  span_id?: string;
  task_id?: string;
  session_id: string;
  type: string;
  system: string;
  action: string;
  decision: Decision;
  reason_code: string;
  severity: Severity;
  outcome: string;
  actor: { user: string; agent: string };
  args_digest: string;
  requested_scope?: string;
  granted_scope?: string;
  chain_depth?: number;
  policy: string;
  ledger: { written: boolean; seq?: number; hash?: string; append_ms?: number };
}

/** Types that are denials whatever the outcome string says. */
const ALWAYS_DENY = new Set(['token.denied', 'action.denied', 'approval.rejected']);

export function decisionFor(type: string, outcome: string): { decision: Decision; reason_code: string; severity: Severity } {
  const c = classify(outcome);
  const decision = ALWAYS_DENY.has(type) ? 'deny' : c.decision;
  return { decision, reason_code: c.code, severity: c.severity };
}

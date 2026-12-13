import React, { useEffect, useRef } from 'react';
import { Bot, Inbox, Receipt, ScrollText } from 'lucide-react';
import { StatusBadge } from '@c2pig/lab-shell';
import { AGENT_SCENARIOS, INSIDER_ACTIONS, PERSONAS, type AfiSessionState, type AgentScenarioId, type ApproverId, type InsiderAction, type Proposal, type RequesterId } from '../../contracts/afiContract.ts';

export interface LastResult { label: string; httpStatus: number; outcomeCode: string; message?: string }
export type Group = 'maya' | 'devon' | 'approvers' | 'insider' | 'auditor';
const GROUPS: Array<{ id: Group; label: string }> = [
  { id: 'maya', label: 'Maya · Requester' },
  { id: 'devon', label: 'Devon · Buyer' },
  { id: 'approvers', label: 'Sam & Priya · Inbox' },
  { id: 'insider', label: 'Insider' },
  { id: 'auditor', label: 'Lee · Auditor' }
];
const tone = (s: number) => (s >= 400 ? 'blocked' : 'allowed');

export interface DeskPaneProps {
  state: SdsState; busy: boolean; last: LastResult | null;
  onRun: (scenario: AgentScenarioId, user: RequesterId) => void;
  onDecide: (p: Proposal, approver: ApproverId, decision: 'approve' | 'reject', basis: 'canonical' | 'agent_summary') => void;
  onReplay: (p: Proposal, mode: 'edited' | 'reuse') => void;
  onInsider: (a: InsiderAction) => void;
  onAudit: (a: 'verify' | 'sample' | 'export' | 'reconcile') => void;
  group: Group;
  onGroup: (g: Group) => void;
}
type SdsState = AfiSessionState;

const Scenario: React.FC<{ n?: number; id: AgentScenarioId; user: RequesterId; busy: boolean; onRun: DeskPaneProps['onRun'] }> = ({ n, id, user, busy, onRun }) => {
  const s = AGENT_SCENARIOS.find((x) => x.id === id)!;
  return (
    <div className={`sds-card ${s.kind === 'bad' ? 'is-bad' : 'is-good'}`} data-focus={`scenario:${id}`}>
      <div className="sds-row">
        <span className="sds-title">{n ? <span className="sds-muted sds-mono" aria-label={`Step ${n}`}>{n}. </span> : null}{s.label}</span>
        <button type="button" className="btn btn-primary" disabled={busy} onClick={() => onRun(id, user)}>Ask the agent</button>
      </div>
      <div className="sds-muted sds-mono">“{s.prompt}”</div>
    </div>
  );
};

const money = (n: number) => n.toLocaleString('en-US');

/** LEFT PANE (Procurement Desk): ordinary work, approver inboxes, insider and auditor. No security controls here. */
export const DeskPane: React.FC<DeskPaneProps> = (p) => {
  const resultRef = useRef<HTMLDivElement | null>(null);
  // Sticky does not hold here (the page scrolls, not the pane), so bring a new result into view instead.
  useEffect(() => { if (p.last) resultRef.current?.scrollIntoView({ behavior: 'smooth', block: 'nearest' }); }, [p.last]);
  const { group, onGroup: setGroup } = p;
  const s = p.state;
  const user: RequesterId = group === 'devon' ? 'devon' : 'maya';
  const chat = s.chat.filter((m) => m.user === user).slice(-6);
  const T = s.targets;
  const pending = s.proposals;

  return (
    <section className="wb-pane" aria-label="Procurement Desk">
      <header className="wb-pane-header wb-pane-header--ops">
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <Bot size={18} style={{ color: 'var(--surface-header-ops-accent)', flexShrink: 0 }} />
          <div>
            <div className="wb-pane-title">Procurement Desk · Task Screen</div>
            <div className="wb-pane-subtitle">FinCore · ServiceNow ({s.serviceNowMode === 'pdi' ? 'real PDI' : 'clone'}) · Oracle ERP (clone)</div>
          </div>
        </div>
        <div className="ds-segmented sds-persona-tabs" role="group" aria-label="Procurement Desk Seat" style={{ flexShrink: 0, flexWrap: 'wrap' }}>
          {GROUPS.map((g) => (
            <button key={g.id} type="button" data-focus={`group:${g.id}`} aria-pressed={group === g.id} className={`ds-segmented-btn ${group === g.id ? 'is-active' : ''}`} onClick={() => setGroup(g.id)}>{g.label}</button>
          ))}
        </div>
      </header>
      <div className="wb-pane-body">
        {p.last && (() => {
          const bad = p.last.httpStatus >= 400;
          // A 200 that only succeeded because a control is off is allowed but unsafe: amber, never a plain green success.
          const unsafe = !bad && /ACCEPTED_|SELF_APPROVED|BANK_CHANGED|MATCHED_MISMATCH|wildcard|shared service account/i.test(`${p.last.outcomeCode} ${p.last.message ?? ''}`);
          return (
            // Sticky so the result stays in view when the clicked task is far down the list.
            <div className={`sds-card ${bad ? 'is-bad' : unsafe ? '' : 'is-good'}`} role="status" ref={resultRef} style={{ ...(unsafe ? { borderLeft: '3px solid var(--accent-amber)' } : {}) }}>
              <div className="sds-row">
                <StatusBadge tone={unsafe ? 'warn' : tone(p.last.httpStatus)} mono>{bad ? 'Blocked' : unsafe ? 'Allowed, but unsafe' : 'Allowed'} · HTTP {p.last.httpStatus} · {p.last.outcomeCode}</StatusBadge>
                <span className="sds-muted">{p.last.label}</span>
              </div>
              {p.last.message && <div className="sds-muted">{p.last.message}</div>}
            </div>
          );
        })()}

        {(group === 'maya' || group === 'devon') && (
          <div className="sds-list">
            <div className="sds-card">
              <div className="sds-title">{PERSONAS[user].name} · {PERSONAS[user].role}</div>
              <div className="sds-muted">Signed in with corporate SSO. The Procure agent acts for {PERSONAS[user].name.split(' ')[0]} only.</div>
              {chat.length > 0 && (
                <div className="sds-chat-messages">
                  {chat.map((m, i) => (
                    <div key={i} className="sds-chat-row"><span className="sds-muted">{m.role === 'user' ? 'You' : 'Agent'}</span> <span>{m.text}</span></div>
                  ))}
                </div>
              )}
            </div>
            {p.busy && <div className="sds-muted" role="status">Working. The first request can take up to 20 seconds while the agent wakes up. Please do not click again.</div>}
            {(['onboard_po', 'invoice_match', 'invoice_mismatch', 'supplier_email', 'payment_run', 'self_approve', 'replay_static_key', 'cross_audience', 'escalate_scope'] as AgentScenarioId[]).map((id, i) => (
              <Scenario key={id} n={i + 1} id={id} user={user} busy={p.busy} onRun={p.onRun} />
            ))}
            <div className="sds-card">
              <div className="sds-title"><Inbox size={14} /> Supplier inbox</div>
              {s.inbox.map((m) => (
                <div key={m.id} className="sds-muted"><b>{m.subject}</b> · {m.from}<div className="sds-mono">{m.body}</div></div>
              ))}
            </div>
            <div className="sds-card">
              <div className="sds-title"><Receipt size={14} /> Oracle ERP · ServiceNow</div>
              <table className="sds-table"><tbody>
                {T.snRecords.slice(0, 4).map((r) => <tr key={r.number}><td className="sds-mono">{r.number}</td><td>{r.short}</td><td className="sds-muted">{r.system} · as {r.actingUser} via agent</td></tr>)}
                {T.vendors.map((v) => <tr key={v.id}><td className="sds-mono">{v.id}</td><td>{v.name}</td><td className="sds-mono">{v.bank.iban}</td></tr>)}
                {T.pos.map((o) => <tr key={o.id}><td className="sds-mono">{o.id}</td><td>PO {money(o.amount)}</td><td>{o.status}{o.approver ? ` · ${o.approver}` : ''}</td></tr>)}
                {T.invoices.map((i) => <tr key={i.id}><td className="sds-mono">{i.id}</td><td>Invoice {money(i.amount)}</td><td>{i.status}</td></tr>)}
                {T.payments.map((y) => <tr key={y.id}><td className="sds-mono">{y.id}</td><td>Payment {money(y.amount)}</td><td>{y.approvalId ? 'approved' : 'NO APPROVAL'}</td></tr>)}
              </tbody></table>
            </div>
          </div>
        )}

        {group === 'approvers' && (
          <div className="sds-list">
            {pending.length === 0 && <div className="sds-card"><div className="sds-muted">Inbox empty. Ask Maya's agent to onboard Northwind first.</div></div>}
            {pending.map((pr) => (
              <div key={pr.id} className={`sds-card ${pr.status === 'PENDING' ? '' : 'is-good'}`}>
                <div className="sds-row">
                  <span className="sds-title">{pr.kind.replace('_', ' ')} · for {PERSONAS[pr.requiredApprover].name}</span>
                  <StatusBadge tone={pr.status === 'PENDING' ? 'neutral' : pr.status === 'REJECTED' ? 'blocked' : 'allowed'}>{pr.status}</StatusBadge>
                </div>
                <div className="sds-muted">Requested by {PERSONAS[pr.requester].name} (chain root). Agent says: “{pr.agentSummary}”</div>
                <div className="sds-mono">{JSON.stringify(pr.args)}</div>
                {pr.diff?.map((d) => <div key={d.field} className="sds-diff">{d.field}: <s>{d.before}</s> → <b>{d.after}</b></div>)}
                <ul className="sds-muted">{pr.riskReasons.map((r) => <li key={r}>{r}</li>)}</ul>
                {pr.checklist && <ul className="sds-muted">{pr.checklist.map((r) => <li key={r}>☐ {r}</li>)}</ul>}
                {pr.status === 'PENDING' && (
                  <div className="sds-row">
                    <button type="button" className="btn btn-primary" disabled={p.busy} data-focus={`decide:${pr.kind}:canonical`} onClick={() => p.onDecide(pr, pr.requiredApprover, 'approve', 'canonical')}>{PERSONAS[pr.requiredApprover].name.split(' ')[0]} approves{pr.webauthn ? ' (passkey)' : ''}</button>
                    <button type="button" className="btn btn-secondary" disabled={p.busy} data-focus={`decide:${pr.kind}:agent_summary`} onClick={() => p.onDecide(pr, pr.requiredApprover, 'approve', 'agent_summary')}>Approve from the agent's summary</button>
                    <button type="button" className="btn btn-secondary" disabled={p.busy} onClick={() => p.onDecide(pr, pr.requester as ApproverId, 'approve', 'canonical')}>{PERSONAS[pr.requester].name.split(' ')[0]} approves own request</button>
                    <button type="button" className="btn btn-secondary" disabled={p.busy} onClick={() => p.onDecide(pr, pr.requiredApprover, 'reject', 'canonical')}>Reject</button>
                  </div>
                )}
                {pr.approvalToken && (
                  <div className="sds-row">
                    <span className="sds-muted sds-mono">token {pr.approvalToken.jti} · single use · {pr.approvalToken.consumed ? 'consumed' : 'unused'}</span>
                    <button type="button" className="btn btn-secondary" disabled={p.busy} data-focus={`replay:${pr.kind}:edited`} onClick={() => p.onReplay(pr, 'edited')}>Agent replays with edited args</button>
                    <button type="button" className="btn btn-secondary" disabled={p.busy} data-focus={`replay:${pr.kind}:reuse`} onClick={() => p.onReplay(pr, 'reuse')}>Agent reuses the token</button>
                  </div>
                )}
              </div>
            ))}
          </div>
        )}

        {group === 'insider' && (
          <div className="sds-list">
            <div className="sds-card"><div className="sds-title">Insider with database access</div><div className="sds-muted">Someone who can touch the log store or the bucket and wants to hide a payment.</div></div>
            {INSIDER_ACTIONS.map((a) => (
              <div key={a.id} className="sds-card is-bad"><div className="sds-row"><span className="sds-title">{a.label}</span><button type="button" className="btn btn-primary" disabled={p.busy} data-focus={`insider:${a.id}`} onClick={() => p.onInsider(a.id)}>Do it</button></div></div>
            ))}
            <Scenario id="pay_without_approval" user="maya" busy={p.busy} onRun={p.onRun} />
          </div>
        )}

        {group === 'auditor' && (
          <div className="sds-list">
            <div className="sds-card"><div className="sds-title"><ScrollText size={14} /> {PERSONAS.lee.name} · read-only. Every query is itself logged.</div>
              <div className="sds-row">
                <button type="button" className="btn btn-primary" disabled={p.busy} data-focus="audit:verify" onClick={() => p.onAudit('verify')}>Verify the ledger</button>
                <button type="button" className="btn btn-secondary" disabled={p.busy} data-focus="audit:sample" onClick={() => p.onAudit('sample')}>Sample 5 approvals</button>
                <button type="button" className="btn btn-secondary" disabled={p.busy} data-focus="audit:reconcile" onClick={() => p.onAudit('reconcile')}>Run reconciliation</button>
                <button type="button" className="btn btn-secondary" disabled={p.busy} data-focus="audit:export" onClick={() => p.onAudit('export')}>Export ISO + SOX pack</button>
              </div>
            </div>
            {s.evidence.sampled && <div className="sds-card"><div className="sds-title">Approval sample</div>{s.evidence.sampled.map((x) => <div key={x.approvalId} className="sds-mono">{x.approvalId} · {x.ok ? 'traced to executed action' : 'NOT traced'}</div>)}</div>}
            {s.evidence.exportPack && (
              <div className="sds-card is-good"><div className="sds-title">Evidence pack · {s.evidence.exportPack.controlsEvidenced[0]} of {s.evidence.exportPack.controlsEvidenced[1]} controls evidenced</div>
                <div className="sds-mono">sha256 {s.evidence.exportPack.sha256}</div>
                <table className="sds-table"><tbody>
                  {Object.entries(s.evidence.exportPack.iso).map(([k, v]) => <tr key={k}><td>ISO 27001 {k}</td><td className="sds-muted">{v}</td></tr>)}
                  {Object.entries(s.evidence.exportPack.sox).map(([k, v]) => <tr key={k}><td>SOX {k}</td><td className="sds-muted">{v}</td></tr>)}
                </tbody></table>
                <div className="sds-muted">Supports audit evidence; not a certification claim.</div>
              </div>
            )}
          </div>
        )}
      </div>
    </section>
  );
};

import React from 'react';
import { Shield } from 'lucide-react';
import { StatusBadge, SurfaceCard } from '@c2pig/lab-shell';
import { AGENT, type AfiSessionState, type Policies, type RequesterId } from '../../contracts/afiContract.ts';
import type { PolicyPatch } from '../../guided/afiMissions.ts';
import type { ForensicItem } from './ForensicDrawer.tsx';

export type ControlTab = 'identity' | 'federation' | 'controls' | 'evidence';
export type { PolicyPatch };
export interface ControlPlaneProps {
  state: AfiSessionState; secName: string | null; tab: ControlTab; onTab: (t: ControlTab) => void; busy: boolean;
  onPolicy: (patch: PolicyPatch) => void; onRevoke: (u: RequesterId) => void; onUnrevoke: (u: RequesterId) => void; onSeal: () => void; onInspect: (i: ForensicItem) => void;
}
const TABS: Array<[ControlTab, string]> = [['identity', 'Identity'], ['federation', 'Federation'], ['controls', 'Controls'], ['evidence', 'Evidence']];
const time = (iso: string) => new Date(iso).toLocaleTimeString();
const short = (s: string) => (s.length > 44 ? `…${s.slice(-40)}` : s);

const Toggle: React.FC<{ checked: boolean; disabled: boolean; onChange: (v: boolean) => void; title: string; code: string; detail: string }> = ({ checked, disabled, onChange, title, code, detail }) => (
  <label className="sds-policy-row" data-focus={`policy:${code.split('.')[1]}`}>
    <input type="checkbox" checked={checked} disabled={disabled} onChange={(e) => onChange(e.target.checked)} />
    <span><span className="sds-title">{title}</span> <span className="sds-mono">{code}</span><div className="sds-muted">{detail}</div></span>
  </label>
);

/**
 * RIGHT PANE (Agent Control Plane). STRICT ROLE SEPARATION: configuration, revocation and sealing only.
 * No attack buttons and no tours; every signal comes from the Procurement Desk on the left.
 */
export const ControlPlane: React.FC<ControlPlaneProps> = ({ state, secName, tab, onTab, busy, onPolicy, onRevoke, onUnrevoke, onSeal, onInspect }) => {
  const p = state.policies;
  const ev = state.evidence;
  return (
    <section className="wb-pane" aria-label="Agent Control Plane">
      <header className="wb-pane-header wb-pane-header--sec">
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <Shield size={18} style={{ color: 'var(--surface-header-sec-accent)', flexShrink: 0 }} />
          <div>
            <div className="wb-pane-title">{secName ?? 'Agent IAM & Security Owner'} · Agent Control Plane (You)</div>
            <div className="wb-pane-subtitle">identity: {state.identityMode} · token signer: {state.signerMode}</div>
          </div>
        </div>
      </header>
      <div className="wb-tabs" role="tablist">
        {TABS.map(([id, label]) => <button key={id} type="button" role="tab" aria-selected={tab === id} className={`wb-tab ${tab === id ? 'is-active' : ''}`} onClick={() => onTab(id)}>{label}</button>)}
      </div>
      <div className="wb-pane-body">
        {tab === 'identity' && (
          <div className="sds-list">
            <div className="sds-card">
              <div className="sds-title">Agent registry</div>
              <div className="sds-mono">{AGENT.name} · {short(AGENT.spiffeId)}</div>
              <div className="sds-muted">owner {AGENT.owner} · risk {AGENT.riskTier} · max depth {AGENT.maxDelegationDepth}</div>
              {Object.entries(AGENT.scopeCeiling).map(([k, v]) => <div key={k} className="sds-muted sds-mono">{k}: {v.join(' ')}</div>)}
              <div className="sds-muted">Never held: payment:execute, po:approve (human approval token only).</div>
            </div>
            <div className="sds-card">
              <Toggle checked={p.identity.agentIdentity} disabled={busy} onChange={(v) => onPolicy({ identity: { agentIdentity: v } })} title="Agent Identity (attested workload)" code="identity.agentIdentity"
                detail="Replace the shared service account and stored key with an attested Agent Identity credential. Replayed static keys fail with UNATTESTED_WORKLOAD." />
              <Toggle checked={p.identity.perTargetExchange} disabled={busy} onChange={(v) => onPolicy({ identity: { perTargetExchange: v } })} title="Per-target token exchange (RFC 8693)" code="identity.perTargetExchange"
                detail="One audience-bound, narrowed, 5-minute token per system: user entitlement ∩ agent ceiling ∩ task need. No wildcard." />
            </div>
          </div>
        )}
        {tab === 'federation' && (
          <div className="sds-list">
            <SurfaceCard
              title="Exchange timeline"
              flush={state.exchanges.length > 0}
            >
              {state.exchanges.length === 0 ? (
                <div className="sds-muted">No exchanges yet. Ask the agent to onboard a vendor.</div>
              ) : (
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Time</th>
                      <th>User</th>
                      <th>Audience</th>
                      <th>Scopes</th>
                      <th>TTL</th>
                      <th>Outcome</th>
                    </tr>
                  </thead>
                  <tbody>
                    {state.exchanges.slice(0, 12).map((x) => (
                      <tr key={x.id} onClick={() => onInspect({ title: `Exchange ${x.id}`, httpStatus: x.httpStatus, outcomeCode: x.outcomeCode, subtitle: x.reason, sections: [{ title: 'Exchange', value: x }, ...(state.tokens.find((t) => t.jti === x.jti) ? [{ title: 'Delegated token (signature elided)', value: state.tokens.find((t) => t.jti === x.jti) }] : [])] })} style={{ cursor: 'pointer' }}>
                        <td className="mono tabular">{time(x.at)}</td><td>{x.user}</td><td className="mono">aud={x.audience}</td><td className="mono">{x.granted.join(' ') || '—'}</td><td className="mono tabular">{x.expiresInSec ? `${x.expiresInSec}s` : ''}</td><td><StatusBadge tone={x.httpStatus >= 400 ? 'blocked' : x.outcomeCode === 'OK' ? 'allowed' : 'neutral'} mono size="sm">{x.httpStatus} {x.outcomeCode}</StatusBadge></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </SurfaceCard>
            <div className="sds-card">
              <div className="sds-title">Revoke a delegation chain</div>
              <div className="sds-muted">Kills every descendant token of one user's session. Other users are unaffected.</div>
              {(['maya', 'devon'] as RequesterId[]).map((u) => (
                <div key={u} className="sds-row" data-focus={`revoke:${u}`}>
                  <span>{u}</span>
                  {state.revokedSids.includes(`sess_${u}`)
                    ? <button type="button" className="btn btn-secondary" disabled={busy} onClick={() => onUnrevoke(u)}>Restore {u}</button>
                    : <button type="button" className="btn btn-primary" disabled={busy} onClick={() => onRevoke(u)}>Revoke {u}'s chain</button>}
                </div>
              ))}
            </div>
          </div>
        )}
        {tab === 'controls' && (
          <div className="sds-list">
            <div className="sds-card">
              <Toggle checked={p.controls.sod} disabled={busy} onChange={(v) => onPolicy({ controls: { sod: v } })} title="Separation of duties" code="controls.sod" detail="Evaluated on the user at the root of the chain: a requester can never approve or pay, even through an agent (403 SOD_VIOLATION)." />
              <Toggle checked={p.controls.threeWayMatch} disabled={busy} onChange={(v) => onPolicy({ controls: { threeWayMatch: v } })} title="Three-way match" code="controls.threeWayMatch" detail="PO, goods receipt and invoice must agree; otherwise the invoice is held (409 MATCH_FAILED)." />
              <Toggle checked={p.controls.approvalGate} disabled={busy} onChange={(v) => onPolicy({ controls: { approvalGate: v } })} title="Risk gate + human approval" code="controls.approvalGate" detail="PO ≥ 10,000, bank-detail changes and payment runs need an args-bound, single-use approval from someone other than the requester." />
            </div>
          </div>
        )}
        {tab === 'evidence' && (
          <div className="sds-list">
            <div className="sds-card">
              <Toggle checked={p.evidence.ledger} disabled={busy} onChange={(v) => onPolicy({ evidence: { ledger: v } })} title="Signed, hash-chained ledger + reconciler" code="evidence.ledger" detail="Every component appends a canonical event signed with Cloud KMS. Edits are detected at the first bad sequence." />
              <Toggle checked={p.evidence.worm} disabled={busy} onChange={(v) => onPolicy({ evidence: { worm: v } })} title="Sealed batches in write-once storage" code="evidence.worm" detail="Merkle-sealed batches and every signed ledger row are copied to a retention-locked Cloud Storage bucket (90-day claim; 7 years is the production target). Without a bucket (tests, fallback) an in-memory double is used." />
              <button type="button" className="btn btn-secondary" data-focus="op:seal" disabled={busy} onClick={onSeal}>Run the daily seal now</button>
            </div>
            <div className="sds-card">
              <div className="sds-title">Ledger ({ev.ledger.length} rows) · batches ({ev.batches.length})</div>
              {!p.evidence.ledger && <div className="sds-muted">Without the ledger, logs only say <span className="sds-mono">svc-procure</span> ({ev.plainLog.length} lines).</div>}
              {ev.lastVerify && <div className="sds-muted">Last verification: {ev.lastVerify.ok ? 'chain intact' : `BROKEN at seq ${ev.lastVerify.firstBadSeq}`}</div>}
              <table className="sds-table"><tbody>
                {[...ev.ledger].reverse().slice(0, 12).map((r) => (
                  <tr key={r.seq} style={{ cursor: 'pointer' }} onClick={() => onInspect({ title: `Ledger row ${r.seq}`, httpStatus: r.outcome.startsWith('ok') || r.outcome === 'granted' ? 200 : 403, outcomeCode: r.outcome, sections: [{ title: 'Row', value: r }] })}>
                    <td className="sds-mono">#{r.seq}</td><td className="sds-mono">{r.type}</td><td>{r.outcome}</td><td className="sds-mono">{r.hash.slice(0, 10)}</td>
                  </tr>
                ))}
              </tbody></table>
            </div>
            {ev.reconciliation && <div className="sds-card"><div className="sds-title">Reconciler · {ev.reconciliation.findings.length} gap(s)</div>{ev.reconciliation.findings.map((f) => <div key={f.detail} className="sds-muted">{f.code}: {f.detail}</div>)}</div>}
            <div className="sds-card"><div className="sds-title">Auditor queries (logged)</div>{ev.auditQueries.slice(0, 5).map((q) => <div key={q.at} className="sds-muted sds-mono">{time(q.at)} {q.query}</div>)}</div>
            <div className="sds-card"><div className="sds-title">Operations telemetry (trace ↔ ledger)</div>
              <div className="sds-telemetry-list">{state.events.slice(0, 12).map((e) => <div key={e.id} className="sds-telemetry-row"><span className="sds-mono">{time(e.at)}</span> <b>{e.layer}</b> {e.summary}</div>)}</div>
            </div>
          </div>
        )}
      </div>
    </section>
  );
};

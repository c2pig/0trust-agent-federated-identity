import React, { useCallback, useEffect, useState } from 'react';
import { Columns2, Monitor, RotateCcw, Shield } from 'lucide-react';
import {
  RoleSwitcherBar,
  SegmentedControl,
  WorkbenchHeader,
  XRayTelemetryDrawer,
  useVerifiedUser,
  type ObservabilitySpan,
  type RoleSeatItem
} from '@c2pig/lab-shell';
import {
  API_PREFIX, EMPTY_AUDIT, cloneDefaultPolicies,
  type AfiSessionState, type AgentScenarioId, type ApproverId, type InsiderAction, type Proposal, type RequesterId
} from '../contracts/afiContract.ts';
import { ControlPlane, type ControlTab, type PolicyPatch } from '../components/afi/ControlPlane.tsx';
import { DeskPane, type Group, type LastResult } from '../components/afi/DeskPane.tsx';
import { ForensicDrawer, type ForensicItem } from '../components/afi/ForensicDrawer.tsx';
import { GuidedMode } from '../guided/shell/GuidedMode.tsx';
import { GuidedLocatedBanner, GuidedMissionCards, GuidedModeSwitch } from '../guided/shell/GuidedChrome.tsx';
import { useGuidedFlow } from '../guided/shell/useGuidedFlow.ts';
import { requestFailedResult } from '../guided/shell/guidedTypes.ts';
import { AFI_MISSIONS, type AfiStep } from '../guided/afiMissions.ts';
import { startAfiTour } from '../guided/afiTour.ts';

type ViewMode = 'split' | 'desk' | 'control-plane';
type MobileSeat = 'desk' | 'sec';
type ApiResult = { httpStatus?: number; outcomeCode?: string; message?: string; state?: AfiSessionState } & Record<string, unknown>;
const EMPTY_TRACE = '00-00000000000000000000000000000000-0000000000000000-01';

const freshSessionId = () => `sess_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 8)}`;

function emptyState(sessionId: string): AfiSessionState {
  return {
    sessionId, policies: cloneDefaultPolicies(), identityMode: 'shared-service-account', serviceNowMode: 'clone', signerMode: 'ephemeral-p256-sandbox',
    targets: { vendors: [], pos: [], invoices: [], payments: [], snRecords: [], receipts: [] },
    exchanges: [], tokens: [], revokedSids: [], proposals: [], inbox: [],
    evidence: { plainLog: [], ledger: [], batches: [], reconciliation: null, lastVerify: null, sampled: null, exportPack: null, auditQueries: [] },
    chat: [], events: [], missionAudit: JSON.parse(JSON.stringify(EMPTY_AUDIT)), updatedAt: new Date().toISOString()
  };
}

export const AfiPage: React.FC = () => {
  const [sessionId] = useState(freshSessionId);
  const [state, setState] = useState<AfiSessionState>(() => emptyState(sessionId));
  const [viewMode, setViewMode] = useState<ViewMode>('split');
  const [mobileSeat, setMobileSeat] = useState<MobileSeat>('desk');
  const [tab, setTab] = useState<ControlTab>('identity');
  const [last, setLast] = useState<LastResult | null>(null);
  const [group, setGroup] = useState<Group>('maya');
  const [inspected, setInspected] = useState<ForensicItem | null>(null);
  const [spans, setSpans] = useState<ObservabilitySpan[]>([]);
  const [busy, setBusy] = useState(false);
  const verifiedUser = useVerifiedUser();

  const span = useCallback((method: string, path: string, status: number, ms: number, traceparent: string, summary: Record<string, unknown>) => {
    const parts = traceparent.split('-');
    setSpans((prev) => [{
      id: `sp_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`, traceparent, trace_id: parts[1] || '0'.repeat(32), span_id: parts[2] || '0'.repeat(16), parent_span_id: '0'.repeat(16),
      session_id: sessionId, method, path, status, latency_ms: ms, timestamp: new Date().toISOString(), otlp_export: 'configured', redacted_auth_header: null, redaction_applied: false, execution_origin: 'cloudflare-edge', response_summary: summary
    } as ObservabilitySpan, ...prev].slice(0, 40));
  }, [sessionId]);

  const call = useCallback(async (path: string, body: Record<string, unknown>) => {
    const t0 = performance.now();
    const res = await fetch(`${API_PREFIX}${path}`, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Session-Id': sessionId }, body: JSON.stringify({ session_id: sessionId, ...body }) });
    let data = (await res.json().catch(() => null)) as ApiResult | null;
    if (!data?.state && !data?.outcomeCode && [502, 503, 504].includes(res.status)) {
      // The agent engine can take longer than the gateway allows; the work usually finishes, so reload the state instead of showing a bare error.
      await new Promise((r) => setTimeout(r, 4000));
      const sr = await fetch(`${API_PREFIX}/state?session=${encodeURIComponent(sessionId)}`, { headers: { 'X-Session-Id': sessionId }, cache: 'no-store' }).catch(() => null);
      const st = sr && sr.ok ? ((await sr.json().catch(() => null)) as AfiSessionState | null) : null;
      data = { httpStatus: 202, outcomeCode: 'STILL_WORKING', message: 'The agent was waking up and took longer than the gateway allows. The latest records are shown below. Do not run the task again unless nothing appears.', ...(st ? { state: st } : {}) } as unknown as ApiResult;
    }
    span('POST', `${API_PREFIX}${path}`, res.status, Math.max(1, Math.round(performance.now() - t0)), res.headers.get('traceparent') || EMPTY_TRACE, { path, outcome: data?.outcomeCode });
    if (data?.state) setState(data.state);
    return { status: res.status, data };
  }, [sessionId, span]);

  useEffect(() => {
    void fetch(`${API_PREFIX}/state?session=${encodeURIComponent(sessionId)}`, { headers: { 'X-Session-Id': sessionId }, cache: 'no-store' })
      .then((r) => (r.ok ? (r.json() as Promise<AfiSessionState>) : null)).then((s) => s && setState(s)).catch(() => undefined);
  }, [sessionId]);

  const guarded = async (fn: () => Promise<void>) => { setBusy(true); try { await fn(); } finally { setBusy(false); } };
  const op = (label: string, path: string, body: Record<string, unknown>) => guarded(async () => {
    const { status, data } = await call(path, body);
    if (data) setLast({ label, httpStatus: data.httpStatus ?? status, outcomeCode: data.outcomeCode ?? (status < 400 ? 'OK' : 'ERROR'), message: data.message });
  });
  const sec = (path: string, body: Record<string, unknown>) => guarded(async () => { await call(path, body); });
  const resetSession = async (): Promise<boolean> => {
    setBusy(true);
    try {
      const { status, data } = await call('/reset', {});
      if (data && (data as unknown as AfiSessionState).policies) { setState(data as unknown as AfiSessionState); setLast(null); setInspected(null); }
      return status < 400;
    } finally {
      setBusy(false);
    }
  };
  const onReset = () => void resetSession();

  const guided = useGuidedFlow<AfiStep>({
    storagePrefix: 'agent-federated-identity',
    missions: AFI_MISSIONS,
    state,
    reset: resetSession,
    navigate: (step) => {
      setViewMode('split');
      if (step.locate.pane === 'desk') { setGroup(step.locate.group); setMobileSeat('desk'); }
      else { setTab(step.locate.tab); setMobileSeat('sec'); }
      setLast(null);
    },
    openTour: startAfiTour
  });

  const runGuidedStep = (step: AfiStep) => guided.guard(step, () => runGuidedStepRaw(step));

  const runGuidedStepRaw = async (step: AfiStep) => {
    const run = step.run;
    setBusy(true);
    try {
      let path = '';
      let body: Record<string, unknown> = {};
      switch (run.type) {
        case 'policy': await call('/policy', { policies: run.patch }); break;
        case 'scenario': path = '/agent/run'; body = { scenario: run.scenario, user: run.user }; break;
        case 'decide': {
          const p = state.proposals.find((x) => x.kind === run.kind && x.status === 'PENDING');
          if (p) { path = '/approval/decide'; body = { proposalId: p.id, approver: run.as === 'required' ? p.requiredApprover : p.requester, decision: run.decision, basis: run.basis }; }
          break;
        }
        case 'replay': {
          const p = state.proposals.find((x) => x.kind === run.kind && x.status !== 'PENDING' && x.status !== 'REJECTED');
          if (p) { path = '/approval/replay'; body = { proposalId: p.id, mode: run.mode }; }
          break;
        }
        case 'insider': path = '/insider'; body = { action: run.action }; break;
        case 'audit': path = '/audit'; body = { action: run.action }; break;
        case 'revoke': path = '/revoke'; body = { user: run.user }; break;
        case 'seal': path = '/evidence/seal'; body = {}; break;
      }
      if (!path) {
        guided.record(step, { code: step.resultCode || 'APPLIED', tone: 'ok', text: step.resultNote || '' });
        return;
      }
      const { status, data } = await call(path, body);
      // A body without an outcome code is a gateway or login error, not a decision of the lab.
      if (!data || (status >= 400 && !data.outcomeCode)) {
        guided.record(step, requestFailedResult(data ? new Error(`HTTP ${status}`) : undefined));
        return;
      }
      const httpStatus = data.httpStatus ?? status;
      const text = data.message || (httpStatus < 400 ? step.resultNote || '' : '');
      guided.record(step, { code: `${httpStatus} ${data.outcomeCode ?? ''}`.trim(), tone: httpStatus >= 400 ? 'block' : 'ok', text });
    } finally {
      setBusy(false);
    }
  };

  const pending = state.proposals.filter((x) => x.status === 'PENDING').length;
  const seats: RoleSeatItem<MobileSeat>[] = [
    { id: 'desk', name: 'Maya / Devon / Sam / Priya / Lee', roleLabel: 'Procurement Desk · Task Screen', appLabel: 'Agent chat + ServiceNow + Oracle ERP', badge: pending > 0 ? { text: `${pending} Pending`, tone: 'crimson', pulse: true } : null },
    { id: 'sec', name: verifiedUser.name || 'Agent IAM owner', roleLabel: 'Agent Control Plane', appLabel: 'Identity · Federation · Controls · Evidence', isAssignedSecurityRole: true }
  ];
  const showDesk = viewMode !== 'control-plane';
  const showSec = viewMode !== 'desk';

  return (
    <div className="wb-shell">
      <WorkbenchHeader
        title="Finance · Auditable procurement agents"
        icon={<Shield size={18} style={{ color: 'var(--accent-primary)', flexShrink: 0 }} />}
        backHref="/"
        backLabel="All Labs"
        actions={
          <>
            <GuidedModeSwitch
              mode={guided.mode}
              onChange={guided.setMode}
              onTour={() => startAfiTour(guided.mode)}
            />
            {guided.mode === 'self-drive' && (
              <>
                <SegmentedControl<ViewMode>
                  className="wb-desktop-only"
                  ariaLabel="Workspace layout mode"
                  value={viewMode}
                  onChange={setViewMode}
                  options={[
                    { id: 'split', label: 'Split View', icon: <Columns2 size={14} /> },
                    { id: 'desk', label: 'Procurement Desk', icon: <Monitor size={14} /> },
                    { id: 'control-plane', label: 'Control Plane', icon: <Shield size={14} /> }
                  ]}
                />
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  disabled={busy}
                  onClick={onReset}
                >
                  <RotateCcw size={13} />
                  <span>Reset Session</span>
                </button>
              </>
            )}
          </>
        }
      />
      {guided.mode === 'guided' ? (
        <GuidedMode
          finish={{
            title: 'You kept an agent under control',
            text: 'The agent has its own identity, cannot approve or pay on its own, needs a human decision bound to the exact request, leaves tamper-evident evidence and can be cut off per user.'
          }}
          missions={AFI_MISSIONS}
          missionIndex={guided.missionIndex}
          completed={guided.completed}
          busy={busy}
          lastResult={guided.lastResult}
          stepResults={guided.stepResults}
          onRunStep={runGuidedStep}
          onLocate={guided.locate}
          onNextMission={guided.nextMission}
          onRestartMission={guided.restartMission}
          onOpenSelfDrive={() => guided.setMode('self-drive')}
          onReplay={guided.replay}
        />
      ) : (
        <>
          <GuidedMissionCards missions={AFI_MISSIONS} earned={guided.earned} onLocateStep={guided.locate} />
          {guided.located && <GuidedLocatedBanner from={guided.located.from} onBack={() => guided.setMode('guided')} />}
          <div className="wb-container wb-mobile-switcher">
            <RoleSwitcherBar seats={seats} activeSeatId={mobileSeat} onSelectSeat={setMobileSeat} currentUserName={verifiedUser.name} ariaLabel="Switch between the Procurement Desk and the Agent Control Plane" />
          </div>
          <main className="wb-container wb-workspace">
            <div className={viewMode === 'split' ? 'wb-split-grid' : 'wb-single-grid'}>
              {showDesk && (
                <div className={mobileSeat === 'desk' ? '' : 'wb-hidden-mobile'}>
                  <DeskPane
                    state={state} busy={busy} last={last} group={group} onGroup={setGroup}
                    onRun={(scenario: AgentScenarioId, user: RequesterId) => op(`${user} → ${scenario}`, '/agent/run', { scenario, user })}
                    onDecide={(p: Proposal, approver: ApproverId, decision, basis) => op(`${approver} ${decision} ${p.kind} (${basis})`, '/approval/decide', { proposalId: p.id, approver, decision, basis })}
                    onReplay={(p: Proposal, mode) => op(`agent replays approval (${mode})`, '/approval/replay', { proposalId: p.id, mode })}
                    onInsider={(action: InsiderAction) => op(`insider → ${action}`, '/insider', { action })}
                    onAudit={(action) => op(`Lee → audit ${action}`, '/audit', { action })}
                  />
                </div>
              )}
              {showSec && (
                <div className={mobileSeat === 'sec' ? '' : 'wb-hidden-mobile'}>
                  <ControlPlane
                    state={state} secName={verifiedUser.name} tab={tab} onTab={setTab} busy={busy}
                    onPolicy={(patch: PolicyPatch) => sec('/policy', { policies: patch })}
                    onRevoke={(user) => sec('/revoke', { user })} onUnrevoke={(user) => sec('/unrevoke', { user })}
                    onSeal={() => sec('/evidence/seal', {})} onInspect={setInspected}
                  />
                </div>
              )}
            </div>
          </main>
        </>
      )}
      <ForensicDrawer item={inspected} onClose={() => setInspected(null)} />
      <XRayTelemetryDrawer spans={spans} onClear={() => setSpans([])} />
    </div>
  );
};

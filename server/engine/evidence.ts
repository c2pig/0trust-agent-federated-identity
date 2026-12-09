/** Evidence: insider actions, auditor verify/sample/export and the reconciler. */
import { sealBatch, verifyBatches, verifyLedger } from '../../services/ledger/ledger.ts';
import { canonicalJsonStringify, sha256Hex } from '../../services/shared/crypto.ts';
import { type ActionResult, type AfiSessionState, type InsiderAction, PERSONAS } from '../../src/contracts/afiContract.ts';
import { type Ctx, type EngineDeps, mkCtx, recompute, res, rootSpan, signal, tele } from './core.ts';

export async function insiderAction(state: AfiSessionState, action: InsiderAction, tp: string, deps: EngineDeps): Promise<ActionResult> {
  const c = mkCtx(state, deps, tp);
  const out = await rootSpan(c, 'evidence.insider', () => ({ 'insider.action': action }), () => insiderInner(c, state, action));
  // An insider action is a security signal even though it never goes through the ledger writer (the point is that it bypasses it).
  signal(c, { type: 'insider.action', system: 'evidence-store', action, outcome: out.outcomeCode });
  return out;
}

async function insiderInner(c: Ctx, state: AfiSessionState, action: InsiderAction): Promise<ActionResult> {
  const deps = c.deps;
  const ev = state.evidence;
  let out: ActionResult;
  if (action === 'tamper_ledger') {
    if (!state.policies.evidence.ledger) {
      ev.plainLog = ev.plainLog.slice(1);
      out = res(c, 200, 'LOG_EDITED_UNDETECTED', 'A plain log line was removed. No hash chain exists, so nothing can prove it.');
    } else {
      const row = ev.ledger.find((r) => r.type === 'approval.granted') ?? ev.ledger[Math.floor(ev.ledger.length / 2)];
      if (!row) out = res(c, 409, 'EMPTY_LEDGER', 'Run some activity first.');
      else { row.outcome = 'rejected'; row.args_digest = '0'.repeat(64); out = res(c, 200, 'ROW_EDITED', `Insider edited ledger row ${row.seq} directly in storage. The auditor's verification will find it.`, { seq: row.seq }); }
    }
  } else {
    if (state.policies.evidence.worm && state.policies.evidence.ledger) {
      if (!ev.batches.length) await sealBatch(ev, deps.signers.ledger);
      tele(c, { layer: 'evidence', summary: 'Delete on sealed batch refused by Object Lock (COMPLIANCE retention)', httpStatus: 403, outcomeCode: 'R2_IMMUTABILITY_HELD' });
      state.missionAudit.m4.archive403 = true;
      out = res(c, 403, 'R2_IMMUTABILITY_HELD', 'Sealed batches are write-once; even the bucket owner cannot delete them until retention ends.');
    } else {
      ev.batches = []; ev.ledger = []; ev.plainLog = [];
      out = res(c, 200, 'ARCHIVE_DELETED', 'The log history was deleted. Without write-once storage nothing remains.');
    }
  }
  recompute(state);
  return out;
}

export async function reconcile(c: Ctx): Promise<Array<{ code: string; detail: string }>> {
  const s = c.state;
  const findings: Array<{ code: string; detail: string }> = [];
  for (const pay of s.targets.payments) {
    const granted = s.evidence.ledger.find((r) => r.type === 'approval.granted' && pay.approvalId && r.task_id === pay.approvalId);
    if (!granted) findings.push({ code: 'EVIDENCE_GAP', detail: `Payment ${pay.id} (${pay.amount}) has no approval.granted row` });
  }
  s.evidence.reconciliation = { at: new Date().toISOString(), findings };
  tele(c, { layer: 'evidence', summary: `Reconciler: ${findings.length} gap(s)`, httpStatus: findings.length ? 409 : 200, outcomeCode: findings.length ? 'EVIDENCE_GAP' : 'OK' });
  return findings;
}

export async function auditAction(state: AfiSessionState, action: 'verify' | 'sample' | 'export' | 'reconcile', tp: string, deps: EngineDeps): Promise<ActionResult> {
  const c = mkCtx(state, deps, tp);
  const out = await rootSpan(c, action === 'verify' ? 'chain.verify' : `audit.${action}`, () => ({ 'audit.action': action, 'audit.ledger_rows': state.evidence.ledger.length, 'audit.batches': state.evidence.batches.length }), () => auditInner(c, state, action));
  // Control test result (J09 GRC): the outcome of a verify, sample, export or reconcile run, with the failing code when there is one.
  signal(c, { type: 'control.test', system: 'evidence-store', action: `audit.${action}`, outcome: out.outcomeCode });
  return out;
}

async function auditInner(c: Ctx, state: AfiSessionState, action: 'verify' | 'sample' | 'export' | 'reconcile'): Promise<ActionResult> {
  const deps = c.deps;
  const ev = state.evidence;
  ev.auditQueries.unshift({ at: new Date().toISOString(), who: PERSONAS.lee.email, query: `audit.${action}` });
  ev.auditQueries = ev.auditQueries.slice(0, 20);
  let out: ActionResult;
  if (!state.policies.evidence.ledger) {
    out = res(c, 409, 'NO_EVIDENCE', `Only plain service-account logs exist (${ev.plainLog.length} lines, all "svc-procure"). There is nothing for an auditor to verify.`);
  } else if (action === 'reconcile') {
    const f = await reconcile(c);
    if (f.length) { state.missionAudit.m4.gap409 = true; out = res(c, 409, 'EVIDENCE_GAP', f.map((x) => x.detail).join('; '), { findings: f }); }
    else out = res(c, 200, 'OK', 'Every payment has a matching approval row.');
  } else {
    const v = await verifyLedger(ev, deps.signers.ledger);
    const batchesOk = await verifyBatches(ev, deps.signers.ledger);
    ev.lastVerify = { at: new Date().toISOString(), ok: v.ok && batchesOk, firstBadSeq: v.firstBadSeq, checked: v.checked };
    if (!v.ok || !batchesOk) {
      state.missionAudit.m4.tamperDetected400 = true;
      tele(c, { layer: 'evidence', summary: `Ledger verification failed at seq ${v.firstBadSeq}`, httpStatus: 400, outcomeCode: 'LEDGER_TAMPER_DETECTED' });
      out = res(c, 400, 'LEDGER_TAMPER_DETECTED', `Hash chain broken at seq ${v.firstBadSeq ?? 'batch'}. The row was altered after it was signed.`, { firstBadSeq: v.firstBadSeq });
    } else if (action === 'verify') {
      out = res(c, 200, 'OK', `Verified ${v.checked} ledger rows and ${ev.batches.length} sealed batches.`);
    } else if (action === 'sample') {
      const approvals = ev.ledger.filter((r) => r.type === 'approval.granted').slice(0, 5);
      ev.sampled = approvals.map((r) => ({ approvalId: String(r.task_id), ok: ev.ledger.some((x) => x.type === 'action.executed' && x.task_id === r.task_id && x.args_digest === r.args_digest) }));
      out = res(c, 200, 'OK', `Sampled ${ev.sampled.length} approvals; ${ev.sampled.filter((x) => x.ok).length} traced to an executed action with the same args hash.`);
    } else {
      if (state.policies.evidence.worm) await sealBatch(ev, deps.signers.ledger);
      const rows = ev.ledger;
      const has = (t: string) => rows.some((r) => r.type === t);
      const iso: Record<string, string> = {
        'A.5.3 Segregation of duties': has('action.denied') ? 'denied events with SOD_VIOLATION' : 'no SoD denial evidenced',
        'A.5.15-18 Access / identity': has('token.exchanged') ? 'token.exchanged rows carry chain + scope' : 'none',
        'A.8.2 Privileged access': 'no payment:execute ever delegated (token.denied SCOPE_ESCALATION)',
        'A.8.5 Authentication': 'Okta MFA amr on session root; attested agent identity',
        'A.8.15 Logging': `${rows.length} signed, hash-chained rows`,
        'A.8.17 Clock sync': 'server UTC timestamps',
        'A.5.28 Evidence collection': `${ev.batches.length} sealed batch(es)`,
        'A.5.33 Records': ev.batches.length ? 'write-once retention' : 'no sealed batch'
      };
      const sox: Record<string, string> = {
        'ITGC access': has('token.exchanged') ? 'evidenced' : 'gap',
        'ITGC SoD': has('approval.granted') ? 'evidenced' : 'gap',
        'ITGC change': has('policy.changed') ? 'evidenced' : 'gap',
        'Approvals': has('approval.granted') ? 'evidenced' : 'gap',
        'Completeness / accuracy (3-way match)': rows.some((r) => r.action === 'invoice.match') ? 'evidenced' : 'gap',
        'Reconciliation': ev.reconciliation ? 'evidenced' : 'gap',
        'Retention': ev.batches.length ? 'evidenced' : 'gap'
      };
      const all = [...Object.values(iso), ...Object.values(sox)];
      const evidenced = all.filter((x) => x !== 'gap' && !x.startsWith('no ') && x !== 'none').length;
      const pack = { generatedAt: new Date().toISOString(), iso, sox, controlsEvidenced: [evidenced, all.length] as [number, number] };
      ev.exportPack = { ...pack, sha256: await sha256Hex(canonicalJsonStringify(pack)) };
      state.missionAudit.m4.auditorExport200 = true;
      out = res(c, 200, 'OK', `Exported ISO 27001 + SOX evidence pack (${evidenced}/${all.length} controls evidenced). Not a certification claim.`, { sha256: ev.exportPack.sha256 });
    }
  }
  if (action !== 'export' || out.httpStatus !== 200) { /* m4.auditorExport200 is only set by a successful export */ }
  recompute(state);
  return out;
}

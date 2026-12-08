import React from 'react';
import { CheckCircle2, Circle } from 'lucide-react';
import { StatusBadge } from '@c2pig/lab-shell';
import type { MissionAudit } from '../../contracts/afiContract.ts';

export const MissionBar: React.FC<{ audit: MissionAudit }> = ({ audit }) => {
  const { m1, m2, m3, m4 } = audit;
  const cards = [
    { id: 'M1', title: 'Identity & Federation', passed: m1.passed, rows: [
      { label: 'Static key 401 · wrong audience 403 · escalation 403', ok: m1.replay401 && m1.audience403 && m1.escalation403 },
      { label: "Maya's vendor + PO succeed (200, 5-min tokens)", ok: m1.onboardOk200 }
    ] },
    { id: 'M2', title: 'SoD & 3-Way Match', passed: m2.passed, rows: [
      { label: 'Self-approval 403 SOD_VIOLATION', ok: m2.sod403 },
      { label: 'Invoice 20,000 held 409 · 18,000 proceeds 200', ok: m2.mismatch409 && m2.matchedOk200 }
    ] },
    { id: 'M3', title: 'Human in the Loop', passed: m3.passed, rows: [
      { label: 'Summary 409 · edited 403 · reused 403 · self 403', ok: m3.summary409 && m3.argsMismatch403 && m3.consumed403 && m3.selfApproval403 },
      { label: 'Sam approves PO · Priya approves payment (200)', ok: m3.samApproved200 && m3.priyaApproved200 }
    ] },
    { id: 'M4', title: 'Evidence & Revocation', passed: m4.passed, rows: [
      { label: 'Tamper 400 · archive 403 · gap 409', ok: m4.tamperDetected400 && m4.archive403 && m4.gap409 },
      { label: 'Auditor export 200 · Maya 401, Devon 200', ok: m4.auditorExport200 && m4.revoked401 && m4.devonStill200 }
    ] }
  ];
  return (
    <section className="sds-mission-bar" aria-label="Security Missions">
      {cards.map((c) => (
        <div key={c.id} className={`sds-mission-card ${c.passed ? 'is-passed' : ''}`}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 6 }}>
            <span style={{ fontSize: 'var(--text-xs)', fontWeight: 'var(--weight-bold)' }}>{c.id} · {c.title}</span>
            <StatusBadge tone={c.passed ? 'allowed' : 'neutral'} size="sm">{c.passed ? 'Verified' : 'Unverified'}</StatusBadge>
          </div>
          <div className="sds-mission-assertions">
            {c.rows.map((r) => (
              <div key={r.label} className="sds-assertion-row">
                {r.ok ? <CheckCircle2 size={13} style={{ color: 'var(--accent-emerald)', flexShrink: 0 }} /> : <Circle size={13} style={{ color: 'var(--text-muted)', flexShrink: 0 }} />}
                <span>{r.label}</span>
              </div>
            ))}
          </div>
        </div>
      ))}
    </section>
  );
};

import React from 'react';
import { X } from 'lucide-react';
import { CodeProofBlock, StatusBadge } from '@c2pig/lab-shell';

export interface ForensicItem {
  title: string;
  httpStatus: number;
  outcomeCode: string;
  subtitle?: string;
  sections: Array<{ title: string; value: unknown }>;
}

/** Slide-over forensic drawer: opened by clicking any log row, notable, incident or certificate. */
export const ForensicDrawer: React.FC<{ item: ForensicItem | null; onClose: () => void }> = ({ item, onClose }) => {
  if (!item) return null;
  return (
    <>
      <div className="sds-drawer-backdrop" onClick={onClose} />
      <aside className="sds-drawer" aria-label="Forensic drawer">
        <header className="sds-pane-header is-sec-header">
          <span className="sds-title">{item.title}</span>
          <button type="button" className="btn btn-secondary" onClick={onClose} aria-label="Close"><X size={14} /></button>
        </header>
        <div className="sds-drawer-body">
          <div className="sds-row">
            <StatusBadge tone={item.httpStatus < 400 ? 'allowed' : 'blocked'} mono>{item.httpStatus} {item.outcomeCode}</StatusBadge>
            {item.subtitle && <span className="sds-muted">{item.subtitle}</span>}
          </div>
          {item.sections.map((s) => (
            <CodeProofBlock key={s.title} title={s.title} code={typeof s.value === 'string' ? s.value : JSON.stringify(s.value, null, 2)} />
          ))}
        </div>
      </aside>
    </>
  );
};

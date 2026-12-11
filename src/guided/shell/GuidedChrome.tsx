import React from 'react';
import { Check, Compass, Columns2, ListChecks } from 'lucide-react';
import type { GuidedMissionBase, GuidedStepBase, LabMode } from './guidedTypes.ts';

/** Guided | Free-style switch plus the Lab Tour button. Put it in the page header. */
export const GuidedModeSwitch: React.FC<{
  mode: LabMode;
  onChange: (mode: LabMode) => void;
  onTour: () => void;
  children?: React.ReactNode;
}> = ({ mode, onChange, onTour, children }) => (
  <div className="guided-toolbar-inline">
    <div className="guided-mode-switch" id="tour-mode-switch" role="group" aria-label="Lab mode">
      <button type="button" className={mode === 'guided' ? 'is-active' : ''} onClick={() => onChange('guided')}>
        <ListChecks size={14} />
        <span>Guided</span>
      </button>
      <button type="button" className={mode === 'free' ? 'is-active' : ''} onClick={() => onChange('free')}>
        <Columns2 size={14} />
        <span>Free-style</span>
      </button>
    </div>
    <span id="tour-lab-controls" className="guided-tour-controls">
      <button type="button" className="btn btn-secondary" onClick={onTour}>
        <Compass size={14} />
        <span>Lab Tour</span>
      </button>
      {children}
    </span>
  </div>
);

/** Banner shown in Free-style after "Show in Free-style" with a way back. */
export const GuidedLocatedBanner: React.FC<{ from: string; onBack: () => void }> = ({ from, onBack }) => (
  <div className="guided-located-banner" role="status">
    <span>
      Showing where to do: <b>{from}</b>
    </span>
    <button type="button" className="btn btn-dark" onClick={onBack}>
      Back to Guided
    </button>
  </div>
);

/** Compact mission cards for Free-style. Progress latches: earned steps stay ticked. */
export function GuidedMissionCards<S extends GuidedStepBase>({
  missions,
  earned
}: {
  missions: GuidedMissionBase<S>[];
  earned: ReadonlySet<string>;
}): React.ReactElement {
  const [openId, setOpenId] = React.useState<string | null>(null);
  const open = missions.find((m) => m.id === openId) ?? null;
  return (
    <div className="guided-cards" id="tour-missions">
      {missions.map((m) => {
        const n = m.steps.filter((s) => earned.has(s.id)).length;
        const done = n === m.steps.length;
        return (
          <button
            key={m.id}
            type="button"
            className={`guided-card ${done ? 'is-done' : ''} ${openId === m.id ? 'is-open' : ''}`}
            aria-expanded={openId === m.id}
            onClick={() => setOpenId(openId === m.id ? null : m.id)}
          >
            <span className="guided-card-head">
              <span>{m.name}</span>
              <span className="guided-muted">{done ? 'Verified' : `${n}/${m.steps.length}`}</span>
            </span>
            <span className="guided-card-bars" aria-hidden="true">
              {m.steps.map((s) => (
                <span key={s.id} className={earned.has(s.id) ? 'is-on' : ''} />
              ))}
            </span>
          </button>
        );
      })}
      {open && (
        <div className="guided-card-detail">
          <b>{open.title}</b>
          <ul>
            {open.steps.map((s) => (
              <li key={s.id}>
                {earned.has(s.id) ? <Check size={12} /> : <span aria-hidden="true">·</span>} {s.label}{' '}
                <span className="guided-muted">({s.who}, {s.where})</span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}

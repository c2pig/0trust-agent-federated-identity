import React from 'react';
import { Compass, Columns2, ListChecks } from 'lucide-react';
import { LocatedStepBanner, SegmentedControl, SelfDriveMissionStrip } from '@c2pig/lab-shell';
import type { GuidedMissionBase, GuidedStepBase, LabMode } from './guidedTypes.ts';

/** Guided | Self-drive switch plus the Lab Tour button. Put it in the page header. */
export const GuidedModeSwitch: React.FC<{
  mode: LabMode;
  onChange: (mode: LabMode) => void;
  onTour: () => void;
  children?: React.ReactNode;
}> = ({ mode, onChange, onTour, children }) => (
  <div className="guided-toolbar-inline">
    <SegmentedControl<LabMode>
      id="tour-mode-switch"
      ariaLabel="Lab mode"
      value={mode}
      onChange={onChange}
      options={[
        { id: 'guided', label: 'Guided', icon: <ListChecks size={14} /> },
        { id: 'self-drive', label: 'Self-drive', icon: <Columns2 size={14} /> }
      ]}
    />
    <span id="tour-lab-controls" className="guided-tour-controls">
      <button type="button" className="btn btn-secondary btn-sm" onClick={onTour}>
        <Compass size={14} />
        <span>Lab Tour</span>
      </button>
      {children}
    </span>
  </div>
);

/** Banner shown in Self-drive after "Show in Self-drive" with a way back. */
export const GuidedLocatedBanner: React.FC<{ from: string; onBack: () => void }> = ({ from, onBack }) => (
  <LocatedStepBanner from={from} onBack={onBack} />
);

/** Compact mission cards for Self-drive. Progress latches: earned steps stay ticked. */
export function GuidedMissionCards<S extends GuidedStepBase>({
  missions,
  earned,
  onLocateStep
}: {
  missions: GuidedMissionBase<S>[];
  earned: ReadonlySet<string>;
  onLocateStep?: (step: S) => void;
}): React.ReactElement {
  return <SelfDriveMissionStrip missions={missions} earned={earned} onLocateStep={onLocateStep} />;
}

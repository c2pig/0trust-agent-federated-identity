import type { DriveStep } from 'driver.js';
import { guidedPathSteps, modeSwitchStep, startLabTour, tourButtonStep } from './shell/labTour.ts';
import type { LabMode } from './shell/guidedTypes.ts';
import { AFI_MISSIONS } from './afiMissions.ts';

export const TOUR_STORAGE_KEY = 'agent-federated-identity.tour.seen';

const intro: DriveStep = {
  popover: {
    title: 'Lab orientation: auditable procurement agents',
    description:
      'You are the agent IAM owner at FinCore. You will give a procurement agent its own identity, keep humans in charge of money and prove what happened with tamper-evident evidence.'
  }
};

function stepsFor(mode: LabMode): DriveStep[] {
  const n = AFI_MISSIONS.length;
  if (mode === 'guided') return [intro, modeSwitchStep(n), ...guidedPathSteps(n), tourButtonStep];
  return [
    intro,
    modeSwitchStep(n),
    { element: '#tour-missions', popover: { title: 'Missions', description: 'Compact cards. Click one to see its steps. Progress stays ticked once earned.' } },
    { element: '.xray-drawer', popover: { title: 'X-Ray telemetry', description: 'Open this drawer to inspect the live HTTP spans behind every action.' } },
    tourButtonStep
  ];
}

export function startAfiTour(mode: LabMode): void {
  startLabTour(TOUR_STORAGE_KEY, stepsFor(mode));
}

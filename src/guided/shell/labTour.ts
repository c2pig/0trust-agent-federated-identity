import { driver, type DriveStep } from 'driver.js';
import 'driver.js/dist/driver.css';

export function hasSeenTour(storageKey: string): boolean {
  try {
    return window.localStorage.getItem(storageKey) === '1';
  } catch {
    return false;
  }
}

function markTourSeen(storageKey: string): void {
  try {
    window.localStorage.setItem(storageKey, '1');
  } catch {
    // Private mode: the tour simply shows again next visit.
  }
}

export function modeSwitchStep(missionCount: number): DriveStep {
  return {
    element: '#tour-mode-switch',
    popover: {
      title: 'Guided or Free-style',
      description: `Guided walks you through ${missionCount} missions, one step at a time. Free-style opens the full console with every control. You can switch at any time and your progress is kept.`
    }
  };
}

export const tourButtonStep: DriveStep = {
  element: '#tour-lab-controls',
  popover: { title: 'Lab Tour', description: 'Use Lab Tour to replay this orientation at any time.' }
};

export const guidedPathSteps = (missionCount: number): DriveStep[] => [
  {
    element: '#tour-path',
    popover: {
      title: 'Your path',
      description: `${missionCount} missions, then a recap. Each shows Done, Now or Next, and earlier missions stay done.`
    }
  },
  {
    element: '#tour-step',
    popover: {
      title: 'Do this next',
      description:
        'One step at a time. It says who you are, your role and where the control lives. Press the button and the lab does it for you.'
    }
  },
  {
    element: '#tour-result',
    popover: { title: 'The result', description: 'What the system decided appears right under the button.' }
  }
];

/** Starts the tour. Steps whose target is not on screen are skipped. */
export function startLabTour(storageKey: string, steps: DriveStep[]): void {
  const visible = steps.filter((s) => !s.element || document.querySelector(String(s.element)));
  driver({
    showProgress: true,
    animate: true,
    allowClose: true,
    overlayOpacity: 0.5,
    steps: visible,
    onDestroyed: () => markTourSeen(storageKey)
  }).drive();
}

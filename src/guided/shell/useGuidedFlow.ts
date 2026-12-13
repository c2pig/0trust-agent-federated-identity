import { useCallback, useEffect, useRef, useState } from 'react';
import {
  earnedSteps,
  newlyDone,
  requestFailedResult,
  type GuidedMissionBase,
  type GuidedResult,
  type GuidedStepBase,
  type LabMode
} from './guidedTypes.ts';
import { hasSeenTour } from './labTour.ts';

type StepWithDone = GuidedStepBase & { isDone: (state: any) => boolean };

export interface UseGuidedFlowOptions<S extends StepWithDone> {
  /** localStorage prefix, for example "workforce-identity". */
  storagePrefix: string;
  missions: GuidedMissionBase<S>[];
  /** The lab's live state; steps latch once `isDone(state)` is true. */
  state: unknown;
  /** Puts the lab back to its starting state. Called before every mission and on replay. */
  reset: () => Promise<boolean | void>;
  /** Opens the tab or persona that holds the control (Self-drive is already switched on). */
  navigate: (step: S) => void;
  /** Opens the tour for the current mode. */
  openTour: (mode: LabMode) => void;
}

/**
 * Everything the Guided shell needs that is not lab specific: mode (remembered per browser), mission progress that
 * latches, per-step results, the "Where" highlight and the first-visit tour.
 */
export function useGuidedFlow<S extends StepWithDone>(opts: UseGuidedFlowOptions<S>) {
  const { storagePrefix, missions, state, reset, navigate, openTour } = opts;
  const modeKey = `${storagePrefix}.labMode`;
  const [mode, setModeState] = useState<LabMode>(() => {
    try {
      const stored = window.localStorage.getItem(modeKey);
      return stored === 'self-drive' || stored === 'free' ? 'self-drive' : 'guided';
    } catch {
      return 'guided';
    }
  });
  const [missionIndex, setMissionIndex] = useState(0);
  const [completed, setCompleted] = useState<ReadonlySet<string>>(() => new Set());
  const [earned, setEarned] = useState<ReadonlySet<string>>(() => new Set());
  const [lastResult, setLastResult] = useState<GuidedResult | null>(null);
  const [stepResults, setStepResults] = useState<Record<string, GuidedResult>>({});
  const [located, setLocated] = useState<{ ids: string[]; from: string; nonce: number } | null>(null);

  const setMode = useCallback(
    (next: LabMode) => {
      if (next === 'guided') setLocated(null);
      setModeState(next);
      try {
        window.localStorage.setItem(modeKey, next);
      } catch {
        // The choice just is not remembered.
      }
    },
    [modeKey]
  );

  // Guided progress latches: a step stays done once the lab has confirmed it.
  useEffect(() => {
    const mission = missions[missionIndex];
    if (!mission) return;
    const add = newlyDone(mission, state, completed);
    if (add.length > 0) setCompleted((prev) => new Set([...prev, ...add]));
  }, [state, missionIndex, completed, missions]);

  // Self-drive cards latch too, so a later step cannot turn an earned mission red.
  useEffect(() => {
    const now = earnedSteps(missions, state);
    if (now.some((id) => !earned.has(id))) setEarned((prev) => new Set([...prev, ...now]));
  }, [state, earned, missions]);

  const record = useCallback(
    (step: S, result: Omit<GuidedResult, 'stepId' | 'missionId'>) => {
      const mission = missions[missionIndex];
      if (!mission) return;
      const full = { ...result, stepId: step.id, missionId: mission.id };
      setLastResult(full);
      setStepResults((prev) => ({ ...prev, [step.id]: full }));
    },
    [missions, missionIndex]
  );

  /** Runs a step's request; a thrown error shows a "request failed" card instead of leaving a dead button. */
  const guard = useCallback(
    async (step: S, fn: () => Promise<void>) => {
      try {
        await fn();
      } catch (err) {
        record(step, requestFailedResult(err));
      }
    },
    [record]
  );

  const nextMission = useCallback(async () => {
    await reset();
    setLastResult(null);
    setMissionIndex((i) => i + 1);
  }, [reset]);

  const restartMission = useCallback(async () => {
    const mission = missions[missionIndex];
    await reset();
    setLastResult(null);
    if (!mission) return;
    setCompleted((prev) => {
      const next = new Set(prev);
      mission.steps.forEach((st) => next.delete(st.id));
      return next;
    });
    setStepResults((prev) => {
      const next = { ...prev };
      mission.steps.forEach((st) => delete next[st.id]);
      return next;
    });
  }, [reset, missions, missionIndex]);

  const replay = useCallback(async () => {
    await reset();
    setLastResult(null);
    setCompleted(new Set());
    setEarned(new Set());
    setStepResults({});
    setMissionIndex(0);
  }, [reset]);

  const locate = useCallback(
    (step: S) => {
      setMode('self-drive');
      navigate(step);
      setLocated({ ids: step.focusIds, from: step.label, nonce: Date.now() });
    },
    [navigate, setMode]
  );

  // Highlight the located control once Self-drive has rendered it.
  useEffect(() => {
    if (!located || mode !== 'self-drive') return;
    let cleanup: (() => void) | null = null;
    const timer = window.setTimeout(() => {
      const els = located.ids
        .map((id) => document.querySelector<HTMLElement>(`[data-focus="${id}"]`))
        .filter((el): el is HTMLElement => el !== null);
      els.forEach((el) => el.classList.add('is-located'));
      els[0]?.scrollIntoView({ block: 'center', behavior: 'smooth' });
      const clear = window.setTimeout(() => els.forEach((el) => el.classList.remove('is-located')), 6000);
      cleanup = () => {
        window.clearTimeout(clear);
        els.forEach((el) => el.classList.remove('is-located'));
      };
    }, 350);
    return () => {
      window.clearTimeout(timer);
      cleanup?.();
    };
  }, [located, mode]);

  // First visit: open the orientation tour once.
  const tourLaunched = useRef(false);
  useEffect(() => {
    if (hasSeenTour(`${storagePrefix}.tour.seen`)) return;
    const timer = window.setTimeout(() => {
      if (tourLaunched.current) return;
      tourLaunched.current = true;
      openTour(mode);
    }, 800);
    return () => window.clearTimeout(timer);
  }, [mode, storagePrefix, openTour]);

  return {
    mode,
    setMode,
    missionIndex,
    completed,
    earned,
    lastResult,
    stepResults,
    located,
    record,
    guard,
    nextMission,
    restartMission,
    replay,
    locate
  };
}

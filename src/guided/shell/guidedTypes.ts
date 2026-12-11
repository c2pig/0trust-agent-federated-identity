/** Shared shapes for the Guided mode kit. Each lab supplies its own step type with run/isDone added. */
export interface GuidedStepBase {
  id: string;
  label: string;
  who: string;
  /** Job role of the person acting, so a visitor knows which seat they are in. */
  role: string;
  /** Plain-words place of the control in Free-style. */
  where: string;
  actionLabel: string;
  /** data-focus ids to highlight in Free-style. */
  focusIds: string[];
}

export interface GuidedMissionBase<S extends GuidedStepBase = GuidedStepBase> {
  id: string;
  /** Short name used on the compact cards and the rail. */
  name: string;
  title: string;
  goal: string;
  terms: { term: string; meaning: string }[];
  lesson: string;
  /** What is out of the way for this mission. */
  quiet: string;
  steps: S[];
}

export interface GuidedResult {
  stepId: string;
  missionId: string;
  code: string;
  tone: 'ok' | 'block';
  text: string;
}

export type LabMode = 'guided' | 'free';

export function currentStep<S extends GuidedStepBase>(m: GuidedMissionBase<S>, completed: ReadonlySet<string>): S | null {
  return m.steps.find((s) => !completed.has(s.id)) ?? null;
}

export function missionVerified(m: GuidedMissionBase, completed: ReadonlySet<string>): boolean {
  return m.steps.every((s) => completed.has(s.id));
}

type WithDone = GuidedStepBase & { isDone: (state: any) => boolean };

/** Step ids the current state satisfies. Steps finish in order and latch: callers add these and never remove them. */
export function newlyDone<S extends WithDone>(m: GuidedMissionBase<S>, state: unknown, completed: ReadonlySet<string>): string[] {
  const out: string[] = [];
  for (const s of m.steps) {
    if (completed.has(s.id)) continue;
    if (s.isDone(state)) out.push(s.id);
    else break;
  }
  return out;
}

/** Every step across all missions the state satisfies, in any order (used for the Free-style cards). */
export function earnedSteps<S extends WithDone>(missions: GuidedMissionBase<S>[], state: unknown): string[] {
  return missions.flatMap((m) => m.steps.filter((s) => s.isDone(state)).map((s) => s.id));
}

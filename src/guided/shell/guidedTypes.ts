/** Shared shapes for the Guided mode kit. Each lab supplies its own step type with run/isDone added. */
export interface GuidedStepBase {
  id: string;
  label: string;
  who: string;
  /** Job role of the person acting, so a visitor knows which seat they are in. */
  role: string;
  /** Plain-words place of the control in Self-drive. */
  where: string;
  actionLabel: string;
  /** data-focus ids to highlight in Self-drive. */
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

export type GuidedTone = 'ok' | 'block' | 'error';

export interface GuidedResult {
  stepId: string;
  missionId: string;
  code: string;
  /** `error` means the request itself failed (network, login redirect, bad body): nothing was decided and nothing latches. */
  tone: GuidedTone;
  text: string;
}

export type LabMode = 'guided' | 'self-drive';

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

/** Every step across all missions the state satisfies, in any order (used for the Self-drive cards). */
export function earnedSteps<S extends WithDone>(missions: GuidedMissionBase<S>[], state: unknown): string[] {
  return missions.flatMap((m) => m.steps.filter((s) => s.isDone(state)).map((s) => s.id));
}

/**
 * Heading shown next to the result code. The lab's own message follows it as the reason, so a refusal reads
 * "Refused, as expected, because ..." instead of a bare "Blocked". An error never claims to be expected.
 */
export function toneLabel(tone: GuidedTone, hasReason = true): string {
  const because = hasReason ? ', because' : '';
  if (tone === 'block') return `Refused, as expected${because}`;
  if (tone === 'error') return 'Request failed, nothing was decided';
  return `Allowed${because}`;
}

/** Result for a click whose request never produced a usable answer, so the visitor sees it instead of a dead button. */
export function requestFailedResult(error?: unknown): Pick<GuidedResult, 'code' | 'tone' | 'text'> {
  const detail = error instanceof Error && error.message ? ` (${error.message})` : '';
  return {
    code: 'REQUEST_FAILED',
    tone: 'error',
    text: `The lab did not answer this request${detail}. Your progress is kept. Try the step again, and if it repeats, reload the page or restart the mission.`
  };
}

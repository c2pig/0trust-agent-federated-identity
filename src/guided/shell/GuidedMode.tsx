import React from 'react';
import { ArrowRight, Check, ChevronDown, Compass, ExternalLink } from 'lucide-react';
import {
  currentStep,
  missionVerified,
  toneLabel,
  type GuidedMissionBase,
  type GuidedResult,
  type GuidedStepBase
} from './guidedTypes.ts';

export interface GuidedModeProps<S extends GuidedStepBase> {
  /** Heading and recap text for the finish screen. */
  finish: { title: string; text: string };
  missions: GuidedMissionBase<S>[];
  missionIndex: number;
  completed: ReadonlySet<string>;
  busy: boolean;
  lastResult: GuidedResult | null;
  stepResults: Record<string, GuidedResult>;
  onRunStep: (step: S) => void;
  onLocate: (step: S) => void;
  onNextMission: () => void;
  onRestartMission: () => void;
  onOpenFreeStyle: () => void;
  onReplay: () => void;
}

/** How long (ms) a finished step stays on screen before its card collapses, so the result can be read. */
export const STEP_COLLAPSE_DELAY_MS = 2000;

/**
 * Display-only copy of `completed`: new steps appear after a short delay, removals (restart, replay) are immediate.
 * Completion itself is still recorded straight away by the flow hook.
 */
function useDelayedCompleted(completed: ReadonlySet<string>, delayMs: number): ReadonlySet<string> {
  const [shown, setShown] = React.useState<ReadonlySet<string>>(completed);
  React.useEffect(() => {
    const removed = [...shown].some((id) => !completed.has(id));
    const added = [...completed].some((id) => !shown.has(id));
    if (removed) {
      setShown(new Set([...shown].filter((id) => completed.has(id))));
      return;
    }
    if (!added) return;
    const timer = window.setTimeout(() => setShown(completed), delayMs);
    return () => window.clearTimeout(timer);
  }, [completed, shown, delayMs]);
  return shown;
}

export function GuidedMode<S extends GuidedStepBase>({
  finish,
  missions,
  missionIndex,
  completed: completedNow,
  busy,
  lastResult,
  stepResults,
  onRunStep,
  onLocate,
  onNextMission,
  onRestartMission,
  onOpenFreeStyle,
  onReplay
}: GuidedModeProps<S>): React.ReactElement {
  const [openStepId, setOpenStepId] = React.useState<string | null>(null);
  const completed = useDelayedCompleted(completedNow, STEP_COLLAPSE_DELAY_MS);
  const total = missions.length;
  const finished = missionIndex >= total;
  const mission = finished ? null : missions[missionIndex];
  const verified = mission ? missionVerified(mission, completed) : false;
  const step = mission ? currentStep(mission, completed) : null;
  const doneCount = mission ? mission.steps.filter((s) => completed.has(s.id)).length : 0;
  const result = mission && lastResult && lastResult.missionId === mission.id ? lastResult : null;

  return (
    <div className="guided-shell">
      <div className="guided-progress" aria-hidden="true">
        {missions.map((m, i) => {
          const isDone = i < missionIndex || missionVerified(m, completed);
          const isNow = i === missionIndex && !isDone;
          return <span key={m.id} className={`guided-progress-seg ${isDone ? 'is-done' : isNow ? 'is-now' : ''}`} />;
        })}
      </div>

      <div className="guided-layout">
        <aside className="guided-rail" id="tour-path" aria-label="Your path">
          <div className="guided-eyebrow">Your path</div>
          {missions.map((m, i) => {
            const isDone = i < missionIndex || missionVerified(m, completed);
            const isNow = !finished && i === missionIndex && !isDone;
            return (
              <div key={m.id} className={`guided-rail-item ${isDone ? 'is-done' : isNow ? 'is-now' : ''}`}>
                <div className="guided-rail-head">
                  <span className="guided-rail-num">Mission {i + 1}</span>
                  <span className="guided-chip">{isDone ? 'Done' : isNow ? 'Now' : 'Next'}</span>
                </div>
                <div className="guided-rail-title">{m.title}</div>
              </div>
            );
          })}
          <div className={`guided-rail-item ${finished ? 'is-now' : ''}`}>
            <div className="guided-rail-head">
              <span className="guided-rail-num">End</span>
              <span className="guided-chip">{finished ? 'Now' : 'Next'}</span>
            </div>
            <div className="guided-rail-title">What you proved</div>
          </div>
          <p className="guided-rail-note">
            Each mission starts from a clean state. Earlier missions stay done, and nothing you do later can undo them.
          </p>
        </aside>

        <section className="guided-main">
          {mission && (
            <>
              <div className="guided-head">
                <div className="guided-meta">
                  <span className="guided-pill">
                    Mission {missionIndex + 1} of {total}
                  </span>
                  <span className="guided-muted">
                    {verified ? 'All steps done' : `Step ${doneCount + 1} of ${mission.steps.length}`}
                  </span>
                </div>
                <h1 className="guided-title">{mission.title}</h1>
                <p className="guided-goal">{mission.goal}</p>
                <div className="guided-terms">
                  {mission.terms.map((t) => (
                    <span key={t.term} className="guided-term">
                      <b>{t.term}</b> {t.meaning}
                    </span>
                  ))}
                </div>
              </div>

              <ol className="guided-steps">
                {mission.steps.map((s, i) => {
                  const done = completed.has(s.id);
                  const now = !verified && step?.id === s.id;
                  const open = done && openStepId === s.id;
                  const past = stepResults[s.id];
                  return (
                    <li key={s.id} className={`guided-step ${done ? 'is-done' : now ? 'is-now' : ''} ${open ? 'is-open' : ''}`}>
                      {done ? (
                        <button
                          type="button"
                          className="guided-step-row guided-step-toggle"
                          aria-expanded={open}
                          aria-controls={`guided-step-detail-${s.id}`}
                          onClick={() => setOpenStepId(open ? null : s.id)}
                        >
                          <span className="guided-step-dot"><Check size={13} /></span>
                          <span className="guided-step-label">{s.label}</span>
                          <span className="guided-step-who">{s.who}</span>
                          <ChevronDown size={14} className="guided-step-chevron" aria-hidden="true" />
                        </button>
                      ) : (
                        <div className="guided-step-row">
                          <span className="guided-step-dot">{i + 1}</span>
                          <span className="guided-step-label">{s.label}</span>
                          <span className="guided-step-who">{s.who}</span>
                        </div>
                      )}
                      {open && (
                        <div className="guided-step-detail" id={`guided-step-detail-${s.id}`}>
                          <dl className="guided-facts">
                            <div className="guided-fact">
                              <dt>Who</dt>
                              <dd>{s.who}</dd>
                            </div>
                            <div className="guided-fact">
                              <dt>Role</dt>
                              <dd>{s.role}</dd>
                            </div>
                            <div className="guided-fact guided-fact-where">
                              <dt>Where</dt>
                              <dd>
                                <span>{s.where}</span>
                                <button type="button" className="guided-where" onClick={() => onLocate(s)}>
                                  Show in Free-style
                                  <ExternalLink size={11} />
                                </button>
                              </dd>
                            </div>
                          </dl>
                          {past ? (
                            <div className={`guided-result is-${past.tone}`}>
                              <div className="guided-result-head">
                                <span className="guided-result-code">{past.code}</span>
                                <span>{toneLabel(past.tone, Boolean(past.text))}</span>
                              </div>
                              <div>{past.text}</div>
                            </div>
                          ) : (
                            <div className="guided-muted">Confirmed from the gateway state.</div>
                          )}
                        </div>
                      )}
                    </li>
                  );
                })}
              </ol>

              {step && (
                <div className="guided-next" id="tour-step">
                  <div className="guided-next-main">
                    <div className="guided-eyebrow">
                      Step {doneCount + 1} of {mission.steps.length} · Next action
                    </div>
                    <div className="guided-next-title">{step.label}</div>
                    <dl className="guided-facts">
                      <div className="guided-fact">
                        <dt>Who</dt>
                        <dd>{step.who}</dd>
                      </div>
                      <div className="guided-fact">
                        <dt>Role</dt>
                        <dd>{step.role}</dd>
                      </div>
                      <div className="guided-fact guided-fact-where">
                        <dt>Where</dt>
                        <dd>
                          <span>{step.where}</span>
                          <button type="button" className="guided-where" onClick={() => onLocate(step)}>
                            Show in Free-style
                            <ExternalLink size={11} />
                          </button>
                        </dd>
                      </div>
                    </dl>
                  </div>
                  <button
                    type="button"
                    className="btn btn-dark guided-run"
                    disabled={busy}
                    onClick={() => onRunStep(step)}
                  >
                    <span>{busy ? 'Working…' : step.actionLabel}</span>
                    {!busy && <ArrowRight size={14} />}
                  </button>
                </div>
              )}

              {result && (
                <div className={`guided-result is-${result.tone}`} id="tour-result" role={result.tone === 'error' ? 'alert' : undefined} aria-live={result.tone === 'error' ? 'assertive' : 'polite'}>
                  <div className="guided-result-head">
                    <span className="guided-result-code">{result.code}</span>
                    <span>{toneLabel(result.tone, Boolean(result.text))}</span>
                  </div>
                  <div>{result.text}</div>
                </div>
              )}

              {verified && (
                <div className="guided-verified">
                  <div>
                    <div className="guided-verified-title">Mission verified</div>
                    <div>{mission.lesson}</div>
                  </div>
                  <button type="button" className="btn btn-dark guided-run" disabled={busy} onClick={onNextMission}>
                    <span>
                      {missionIndex + 1 < total ? `Start mission ${missionIndex + 2} of ${total}` : 'See what you proved'}
                    </span>
                    <ArrowRight size={15} />
                  </button>
                </div>
              )}

              <div className="guided-quiet">
                <span>
                  <b>Not part of this mission:</b> {mission.quiet} They stay available: open Free-style to try them.
                </span>
                {!verified && (
                  <button type="button" className="guided-link" disabled={busy} onClick={onRestartMission}>
                    Restart this mission
                  </button>
                )}
              </div>
            </>
          )}

          {finished && (
            <div className="guided-head">
              <div className="guided-eyebrow">Lab complete</div>
              <h1 className="guided-title">{finish.title}</h1>
              <p className="guided-goal">{finish.text}</p>
              <ul className="guided-proofs">
                {missions.map((m) => (
                  <li key={m.id}>
                    <Check size={14} />
                    <span>
                      <b>{m.name}.</b> {m.lesson}
                    </span>
                  </li>
                ))}
              </ul>
              <div className="guided-actions">
                <button type="button" className="btn btn-dark guided-run" onClick={onOpenFreeStyle}>
                  <Compass size={15} />
                  <span>Keep exploring in Free-style</span>
                </button>
                <button type="button" className="btn btn-secondary guided-run" onClick={onReplay}>
                  Replay this lab
                </button>
              </div>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}

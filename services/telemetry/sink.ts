/**
 * Operational telemetry sink for the Workbench 5 engine (J09 phase 1). Best effort by design: it never fails a request, it counts
 * what it sent and what it dropped, and it is never evidence (the signed ledger is). One sink per request collects task and
 * engine spans, canonical decision events and counters, then flushes once, bounded by OTLP_FLUSH_TIMEOUT_MS, before the response
 * returns (Cloud Run throttles CPU after the response).
 */
import { buildOtlpHeaders, buildResourceAttributes, randomHex, redactSensitiveStrings, type OtlpAttribute, type OtlpEnv } from '@c2pig/lab-runtime';
import type { CanonicalEvent } from './canonical.ts';

export interface SinkEnv extends OtlpEnv { OTLP_FLUSH_TIMEOUT_MS?: string; AGENT_CONTENT_CAPTURE?: string }

/** Prompt and response text of one agent run (agent.content/v1). Shown only on the admin-only Grafana dashboard, never in decision events. */
export interface AgentContentRecord { schema: 'agent.content/v1'; at: string; lab: 'agent-federated-identity'; trace_id: string; session_id: string; actor_user: string; action: string; decision: string; reason_code: string; prompt: string; response: string }

/** Bearer tokens and JWTs are the only thing removed: they could grant access to whoever reads the log. Prompts and lab data are kept as sent. */
export function stripCredentials(text: string): string {
  return text
    .replace(/Bearer\s+[A-Za-z0-9._~+\/=-]{16,}/gi, 'Bearer [token]')
    .replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*/g, '[jwt]');
}
type AttrValue = string | number | boolean | undefined;
export type Attrs = Record<string, AttrValue>;

export interface SpanRecord {
  traceId: string; spanId: string; parentSpanId?: string; name: string;
  startMs: number; endMs: number; attrs: Attrs; error?: string;
}

const SCOPE = { name: '0trust.afi.engine', version: '1.0.0' };
const INSTANCE = randomHex(4);
const PROCESS_START_NS = `${Date.now()}000000`;
const nano = (ms: number) => `${Math.round(ms)}000000`;

// ── process-level counters (cumulative, exported as OTLP sums) ──
interface Counter { name: string; labels: Record<string, string>; value: number }
const counters = new Map<string, Counter>();
export function count(name: string, labels: Record<string, string | number | boolean>, n = 1): void {
  const l = Object.fromEntries(Object.entries(labels).map(([k, v]) => [k, String(v)]));
  const key = `${name}|${Object.keys(l).sort().map((k) => `${k}=${l[k]}`).join(',')}`;
  const cur = counters.get(key);
  if (cur) cur.value += n; else counters.set(key, { name, labels: l, value: n });
}
export const counterValue = (name: string, labels: Record<string, string> = {}): number =>
  [...counters.values()].filter((c) => c.name === name && Object.entries(labels).every(([k, v]) => c.labels[k] === v)).reduce((a, c) => a + c.value, 0);

// ── exporter health, shown on /status ──
export interface ExporterHealth {
  configured: boolean;
  sent: number; dropped: number; errors: number;
  lastStatus?: number; lastError?: string; lastSuccessAt?: string;
}
const health: ExporterHealth = { configured: false, sent: 0, dropped: 0, errors: 0 };
export const exporterHealth = (env?: SinkEnv): ExporterHealth => ({ ...health, configured: env ? Boolean(env.OTLP_ENDPOINT?.trim()) : health.configured });
export function resetTelemetryForTests(): void { counters.clear(); Object.assign(health, { configured: false, sent: 0, dropped: 0, errors: 0, lastStatus: undefined, lastError: undefined, lastSuccessAt: undefined }); }

/**
 * One Cloud Logging line per decision event on Cloud Run stdout. Cloud Logging parses it as jsonPayload, and a log sink mirrors it to
 * BigQuery for cost per task and long retention (J09 phase 4). Same content as the OTLP log: ids and hashes only.
 */
export function structuredLogLine(e: CanonicalEvent): string {
  const severity = e.severity === 'critical' ? 'CRITICAL' : e.severity === 'warn' ? 'WARNING' : 'INFO';
  return JSON.stringify({ severity, message: `afi.event ${e.type} ${e.reason_code}`, afi_event: e });
}
const onCloudRun = () => Boolean((globalThis as { process?: { env?: Record<string, string | undefined> } }).process?.env?.K_SERVICE);
export let stdoutLogger: (line: string) => void = (line) => { if (onCloudRun()) console.log(line); };
export function setStdoutLoggerForTests(fn: (line: string) => void): void { stdoutLogger = fn; }

const safe = (v: string): string => redactSensitiveStrings(v).redacted;
function toAttrs(a: Attrs): OtlpAttribute[] {
  const out: OtlpAttribute[] = [];
  for (const [key, v] of Object.entries(a)) {
    if (v === undefined) continue;
    if (typeof v === 'string') out.push({ key, value: { stringValue: safe(v) } });
    else if (typeof v === 'boolean') out.push({ key, value: { boolValue: v } });
    else if (Number.isInteger(v)) out.push({ key, value: { intValue: v } });
    else out.push({ key, value: { stringValue: String(v) } });
  }
  return out;
}

export class TelemetrySink {
  private spans: SpanRecord[] = [];
  private events: CanonicalEvent[] = [];
  private contents: AgentContentRecord[] = [];
  private env: SinkEnv;
  private fetchImpl: typeof fetch;
  constructor(env: SinkEnv, fetchImpl: typeof fetch = fetch) { this.env = env; this.fetchImpl = fetchImpl; }

  get enabled(): boolean { return Boolean(this.env.OTLP_ENDPOINT?.trim()); }
  newSpanId(): string { return randomHex(8); }
  addSpan(s: SpanRecord): void { this.spans.push(s); }
  addEvent(e: CanonicalEvent): void { this.events.push(e); stdoutLogger(structuredLogLine(e)); }
  /** Queue one prompt/response record. Capture is on unless AGENT_CONTENT_CAPTURE=off. */
  addContent(c: AgentContentRecord): void {
    if (this.env.AGENT_CONTENT_CAPTURE === 'off') return;
    this.contents.push({ ...c, prompt: stripCredentials(c.prompt).slice(0, 1000), response: stripCredentials(c.response).slice(0, 2000) });
  }
  /** Test and flush helper: what is queued. */
  pending(): { spans: SpanRecord[]; events: CanonicalEvent[]; contents: AgentContentRecord[] } { return { spans: this.spans, events: this.events, contents: this.contents }; }

  private resource(): OtlpAttribute[] {
    const name = this.env.OTEL_SERVICE_NAME || this.env.LAB_SLUG || 'agent-federated-identity';
    return [
      ...buildResourceAttributes(name, this.env.ENVIRONMENT),
      { key: 'service.instance.id', value: { stringValue: INSTANCE } },
      { key: '0trust.lab', value: { stringValue: 'agent-federated-identity' } },
      { key: '0trust.layer', value: { stringValue: 'engine' } }
    ];
  }

  tracesPayload() {
    if (!this.spans.length) return null;
    return {
      resourceSpans: [{
        resource: { attributes: this.resource() },
        scopeSpans: [{
          scope: SCOPE,
          spans: this.spans.map((s) => ({
            traceId: s.traceId, spanId: s.spanId, ...(s.parentSpanId ? { parentSpanId: s.parentSpanId } : {}),
            name: s.name, kind: 1, startTimeUnixNano: nano(s.startMs), endTimeUnixNano: nano(s.endMs),
            attributes: toAttrs(s.attrs), status: s.error ? { code: 2, message: safe(s.error) } : { code: 1 }
          }))
        }]
      }]
    };
  }

  logsPayload() {
    if (!this.events.length && !this.contents.length) return null;
    const sev = { info: [9, 'INFO'], warn: [13, 'WARN'], critical: [21, 'FATAL'] } as const;
    return {
      resourceLogs: [{
        resource: { attributes: this.resource() },
        scopeLogs: [{
          scope: SCOPE,
          logRecords: [...this.contents.map((c) => {
            const t = nano(Date.parse(c.at));
            return { timeUnixNano: t, observedTimeUnixNano: t, severityNumber: 9, severityText: 'INFO', traceId: c.trace_id, body: { stringValue: JSON.stringify(c) }, attributes: toAttrs({ 'event.name': 'agent.content', '0trust.session_id': c.session_id }) };
          }), ...this.events.map((e) => {
            const [severityNumber, severityText] = sev[e.severity];
            const t = nano(Date.parse(e.at));
            return {
              timeUnixNano: t, observedTimeUnixNano: t, severityNumber, severityText,
              traceId: e.trace_id, ...(e.span_id ? { spanId: e.span_id } : {}),
              body: { stringValue: JSON.stringify(e) },
              attributes: toAttrs({
                'event.name': 'afi.decision', '0trust.decision': e.decision, '0trust.reason_code': e.reason_code, '0trust.system': e.system,
                '0trust.action': e.action, '0trust.severity': e.severity, '0trust.task_id': e.task_id, '0trust.session_id': e.session_id,
                '0trust.ledger_written': e.ledger.written, '0trust.ledger_seq': e.ledger.seq
              })
            };
          })]
        }]
      }]
    };
  }

  metricsPayload() {
    if (!counters.size) return null;
    const byName = new Map<string, Counter[]>();
    for (const c of counters.values()) byName.set(c.name, [...(byName.get(c.name) ?? []), c]);
    const now = nano(Date.now());
    return {
      resourceMetrics: [{
        resource: { attributes: this.resource() },
        scopeMetrics: [{
          scope: SCOPE,
          metrics: [...byName.entries()].map(([name, cs]) => ({
            name, unit: '1',
            sum: {
              aggregationTemporality: 2, isMonotonic: true,
              dataPoints: cs.map((c) => ({ attributes: toAttrs(c.labels), startTimeUnixNano: PROCESS_START_NS, timeUnixNano: now, asInt: String(c.value) }))
            }
          }))
        }]
      }]
    };
  }

  private async post(path: '/v1/traces' | '/v1/logs' | '/v1/metrics', payload: unknown, signal: string, timeoutMs: number): Promise<void> {
    const url = `${this.env.OTLP_ENDPOINT!.trim().replace(/\/$/, '')}${path}`;
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), timeoutMs);
    try {
      const r = await this.fetchImpl(url, { method: 'POST', headers: buildOtlpHeaders(this.env), body: JSON.stringify(payload), signal: ctl.signal });
      health.lastStatus = r.status;
      if (r.ok) { health.sent++; health.lastSuccessAt = new Date().toISOString(); count('afi.otlp.export', { signal, result: 'sent' }); }
      else { health.errors++; health.lastError = `HTTP ${r.status}`; count('afi.otlp.export', { signal, result: 'error' }); }
    } catch (err) {
      health.dropped++;
      health.lastError = safe(err instanceof Error ? err.name : 'error');
      count('afi.otlp.export', { signal, result: 'dropped' });
    } finally { clearTimeout(timer); }
  }

  /** Send everything queued. Never throws. Drops (and counts) on timeout or error. */
  async flush(): Promise<void> {
    const traces = this.tracesPayload(); const logs = this.logsPayload(); const metrics = this.metricsPayload();
    this.spans = []; this.events = [];
    health.configured = this.enabled;
    if (!this.enabled) return;
    const ms = Number(this.env.OTLP_FLUSH_TIMEOUT_MS ?? (globalThis as { process?: { env?: Record<string, string | undefined> } }).process?.env?.OTLP_FLUSH_TIMEOUT_MS ?? 2500);
    const timeoutMs = Number.isFinite(ms) && ms > 0 ? ms : 2500;
    const jobs: Promise<void>[] = [];
    if (traces) jobs.push(this.post('/v1/traces', traces, 'traces', timeoutMs));
    if (logs) jobs.push(this.post('/v1/logs', logs, 'logs', timeoutMs));
    if (metrics) jobs.push(this.post('/v1/metrics', metrics, 'metrics', timeoutMs));
    await Promise.allSettled(jobs); // this flush's own export results show in the next flush's metrics
  }
}

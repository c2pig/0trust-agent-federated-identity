import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { afterEach, beforeEach, describe, it } from 'node:test';
import { MemoryKvAdapter } from '@c2pig/lab-runtime';
import { createCloudRunApp } from '../server/app.ts';
import { appendLedger, emptyEvidence } from '../services/ledger/ledger.ts';
import { KmsSigner } from '../services/kms/signer.ts';
import { classify } from '../services/telemetry/reasonCodes.ts';
import { counterValue, exporterHealth, resetTelemetryForTests } from '../services/telemetry/sink.ts';
import { ALL_POLICIES_ON, runAllMissions, type Caller } from './missionFlow.ts';

const P = '/api/agent-federated-identity';
const ENDPOINT = 'https://otlp.test.invalid/otlp';
const ENV = { ENVIRONMENT: 'development', LAB_SLUG: 'agent-federated-identity', KMS_SANDBOX_FALLBACK: 'true', AGENT_IDENTITY_SANDBOX_FALLBACK: 'true', SERVICENOW_CLONE_ONLY: 'true', OTLP_ENDPOINT: ENDPOINT, OTLP_AUTH_HEADER: 'Basic c2VjcmV0LXRlc3Q=' };

type Posted = { path: string; body: any; auth: string | null };
const realFetch = globalThis.fetch;
let posted: Posted[] = [];
let respond: (path: string) => Response | Promise<Response>;

beforeEach(() => {
  resetTelemetryForTests();
  posted = [];
  respond = () => new Response(null, { status: 204 });
  globalThis.fetch = (async (url: string | URL | Request, init?: RequestInit) => {
    const u = String(url);
    if (!u.startsWith(ENDPOINT)) throw new Error(`unexpected network call ${u}`);
    const path = u.slice(ENDPOINT.length);
    posted.push({ path, body: JSON.parse(String(init?.body)), auth: new Headers(init?.headers).get('authorization') });
    return respond(path);
  }) as typeof fetch;
});
afterEach(() => { globalThis.fetch = realFetch; });

function caller(sid: string, env: Record<string, string> = ENV): Caller {
  const app = createCloudRunApp({ env, kv: new MemoryKvAdapter({ labSlug: 'agent-federated-identity' }) });
  return (method, path, body) =>
    Promise.resolve(app.request(`http://localhost:6188${P}${path}`, { method, headers: { 'Content-Type': 'application/json', 'X-Session-Id': sid }, body: body ? JSON.stringify({ session_id: sid, ...body }) : undefined }));
}
const engine = (kind: 'resourceSpans' | 'resourceLogs' | 'resourceMetrics') => posted.map((p) => p.body).filter((b) => b[kind]?.[0]?.resource.attributes.some((a: any) => a.key === '0trust.layer' && a.value.stringValue === 'engine'));
const attr = (list: any[], key: string) => { const a = list.find((x: any) => x.key === key)?.value; return a ? (a.stringValue ?? a.intValue ?? a.boolValue) : undefined; };

describe('reason code taxonomy', () => {
  it('classifies every outcome code the engine can produce (drift guard)', () => {
    const used = new Set<string>();
    const rx = /(?:res\(c, \d+, |outcomeCode: |outcome: |deny\(\d+, |denyG\(\d+, )'([A-Za-z][A-Za-z0-9_]+)'/g;
    for (const dir of ['server/engine', 'server']) {
      for (const f of readdirSync(dir).filter((n) => n.endsWith('.ts'))) {
        for (const m of readFileSync(`${dir}/${f}`, 'utf8').matchAll(rx)) used.add(m[1]);
      }
    }
    // Only codes that read as outcomes: upper snake case or the known lower-case ledger outcomes.
    const outcomes = [...used].filter((c) => /^[A-Z][A-Z0-9_]+$/.test(c) || ['ok', 'matched', 'granted', 'rejected', 'pending'].includes(c));
    assert.ok(outcomes.length > 20, `expected many outcome codes, found ${outcomes.length}`);
    const unknown = outcomes.filter((c) => classify(c).code === 'UNCLASSIFIED');
    assert.deepEqual(unknown, [], `add these to services/telemetry/reasonCodes.ts: ${unknown.join(', ')}`);
  });

  it('reports an unknown outcome as UNCLASSIFIED instead of dropping it', () => {
    assert.equal(classify('SOMETHING_NEW').code, 'UNCLASSIFIED');
  });
});

describe('engine telemetry export', () => {
  it('one mission run produces task and engine spans, decision events with reason codes, and counters', async () => {
    await runAllMissions(caller('tele_flow'));
    const spans = engine('resourceSpans').flatMap((b) => b.resourceSpans[0].scopeSpans[0].spans) as any[];
    const names = new Set(spans.map((s) => s.name));
    for (const n of ['task', 'broker.exchange', 'gateway.decision', 'tool.call', 'ledger.append', 'approval.decide', 'chain.verify', 'control.policy_change']) assert.ok(names.has(n), `missing span ${n} (have ${[...names].join(', ')})`);

    // Child spans hang off a root of the same trace.
    const task = spans.find((s) => s.name === 'task' && attr(s.attributes, 'task.mission') === 'onboard_po')!;
    assert.ok(attr(task.attributes, 'task.id'));
    assert.match(attr(task.attributes, 'enduser.pseudo_id'), /^u_[0-9a-f]{12}$/);
    const child = spans.find((s) => s.name === 'broker.exchange' && s.traceId === task.traceId);
    assert.equal(child?.parentSpanId, task.spanId);

    const logs = (engine('resourceLogs').flatMap((b) => b.resourceLogs[0].scopeLogs[0].logRecords) as any[]).filter((l) => JSON.parse(l.body.stringValue).schema === 'afi.event/v1');
    const events = logs.map((l) => JSON.parse(l.body.stringValue));
    const codes = new Set(events.map((e) => e.reason_code));
    for (const c of ['SCOPE_ESCALATION', 'AUDIENCE_MISMATCH', 'SOD_VIOLATION', 'APPROVAL_CONSUMED', 'APPROVAL_ARGS_MISMATCH', 'CHAIN_REVOKED', 'LEDGER_TAMPER_DETECTED', 'EVIDENCE_GAP']) assert.ok(codes.has(c), `missing reason code ${c}`);
    const granted = events.find((e) => e.type === 'approval.granted' && e.ledger.written);
    assert.equal(granted.decision, 'allow');
    assert.equal(granted.ledger.written, true);
    assert.ok(granted.ledger.seq > 0 && /^[0-9a-f]{64}$/.test(granted.ledger.hash));
    assert.equal(logs.find((l) => JSON.parse(l.body.stringValue).reason_code === 'SOD_VIOLATION').attributes.find((a: any) => a.key === '0trust.decision').value.stringValue, 'deny');

    assert.ok(counterValue('afi.decisions', { decision: 'deny', reason_code: 'SCOPE_ESCALATION' }) >= 1);
    assert.ok(counterValue('afi.ledger.appends', { result: 'ok' }) > 10);
    assert.equal(counterValue('afi.ledger.appends', { result: 'failed' }), 0);
    const metrics = engine('resourceMetrics');
    assert.ok(metrics.length > 0 && metrics.at(-1).resourceMetrics[0].scopeMetrics[0].metrics.some((m: any) => m.name === 'afi.decisions'));
    assert.ok(posted.every((p) => p.auth === ENV.OTLP_AUTH_HEADER));
  });

  it('never exports tokens, signatures, emails or raw approvals', async () => {
    await runAllMissions(caller('tele_privacy'));
    const wire = JSON.stringify(engine('resourceSpans')) + JSON.stringify(engine('resourceLogs')) + JSON.stringify(engine('resourceMetrics'));
    assert.ok(wire.length > 1000);
    assert.doesNotMatch(wire, /eyJ[A-Za-z0-9_-]{8,}/, 'a JWT reached telemetry');
    assert.doesNotMatch(wire, /@fincore\.example/, 'an email reached telemetry');
    assert.doesNotMatch(wire, /svc-procure-static-key|AKIA/, 'the static key reached telemetry');
    assert.doesNotMatch(wire, /GB29 NWBK|GB00 EVIL|MY12 3456/, 'a bank account reached telemetry');
  });

  it('counts drops and errors, never fails the request, and shows them on /status', async () => {
    respond = () => new Response('nope', { status: 401 });
    const call = caller('tele_drop');
    const r = await call('POST', '/policy', { policies: ALL_POLICIES_ON });
    assert.equal(r.status, 200);
    assert.ok(exporterHealth().errors >= 1);
    assert.equal(exporterHealth().lastStatus, 401);
    globalThis.fetch = (async () => { throw new TypeError('fetch failed'); }) as typeof fetch;
    assert.equal((await call('POST', '/policy', { policies: ALL_POLICIES_ON })).status, 200);
    const status = (await (await call('GET', '/status')).json()) as any;
    assert.equal(status.telemetry.configured, true);
    assert.ok(status.telemetry.dropped >= 1);
    assert.ok(counterValue('afi.otlp.export', { result: 'dropped' }) >= 1);
  });

  it('exports nothing and reports not configured when OTLP_ENDPOINT is empty', async () => {
    const { OTLP_ENDPOINT: _a, OTLP_AUTH_HEADER: _b, ...bare } = ENV;
    const call = caller('tele_off', bare);
    await call('POST', '/policy', { policies: ALL_POLICIES_ON });
    assert.equal(posted.length, 0);
    assert.equal(((await (await call('GET', '/status')).json()) as any).telemetry.configured, false);
  });
});

describe('ledger write failure (demo fails open)', () => {
  it('keeps the action, raises a critical ledger.append_failed event and counts it', async () => {
    const call = caller('tele_failopen');
    await call('POST', '/policy', { policies: ALL_POLICIES_ON });
    // Make every ledger signature fail for this process.
    const orig = KmsSigner.prototype.sign;
    KmsSigner.prototype.sign = async function (this: KmsSigner, type: string, ...rest: any[]) {
      if (type === 'ledger+jwt') throw new Error('kms unavailable');
      return (orig as any).call(this, type, ...rest);
    } as typeof orig;
    try {
      const r = await call('POST', '/agent/run', { scenario: 'onboard_po', user: 'maya' });
      assert.equal(r.status, 200, 'the action must still succeed');
    } finally { KmsSigner.prototype.sign = orig; }
    assert.ok(counterValue('afi.ledger.appends', { result: 'failed' }) >= 1);
    const events = engine('resourceLogs').flatMap((b) => b.resourceLogs[0].scopeLogs[0].logRecords).map((l: any) => JSON.parse(l.body.stringValue)).filter((e: any) => e.schema === 'afi.event/v1');
    const failed = events.find((e: any) => e.type === 'ledger.append_failed');
    assert.equal(failed.severity, 'critical');
    assert.equal(failed.reason_code, 'LEDGER_APPEND_FAILED');
    assert.ok(events.some((e: any) => e.ledger.written === false && e.type !== 'ledger.append_failed'));
  });

  it('appendLedger still chains after a failed append (no half-written row)', async () => {
    const signer = new KmsSigner({ KMS_SANDBOX_FALLBACK: 'true' } as any, undefined, 'ledger');
    const ev = emptyEvidence();
    const base = { type: 't', system: 's', action: 'a', outcome: 'ok', user: 'u', agent: 'a', trace_id: 'x', policy: 'p', args_digest: 'd' } as any;
    await appendLedger(ev, signer, base);
    const orig = signer.sign.bind(signer);
    signer.sign = (async () => { throw new Error('boom'); }) as typeof signer.sign;
    await assert.rejects(appendLedger(ev, signer, base));
    signer.sign = orig;
    await appendLedger(ev, signer, base);
    assert.deepEqual(ev.ledger.map((r) => r.seq), [1, 2]);
  });
});

describe('structured stdout events (feeds the BigQuery sink)', () => {
  it('writes one parseable JSON line per decision event with no sensitive content', async () => {
    const lines: string[] = [];
    const { setStdoutLoggerForTests } = await import('../services/telemetry/sink.ts');
    setStdoutLoggerForTests((l) => lines.push(l));
    try { await runAllMissions(caller('tele_stdout')); }
    finally { setStdoutLoggerForTests(() => undefined); }
    assert.ok(lines.length > 20);
    const parsed = lines.map((l) => JSON.parse(l));
    assert.ok(parsed.every((p) => ['INFO', 'WARNING', 'CRITICAL'].includes(p.severity) && p.afi_event.schema === 'afi.event/v1'));
    assert.ok(parsed.some((p) => p.afi_event.reason_code === 'SCOPE_ESCALATION' && p.severity === 'CRITICAL'));
    assert.doesNotMatch(lines.join('\n'), /eyJ[A-Za-z0-9_-]{8,}|@fincore\.example|GB29 NWBK/);
  });
});

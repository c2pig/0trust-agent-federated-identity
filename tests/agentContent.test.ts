import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { TelemetrySink, stripCredentials } from '../services/telemetry/sink.ts';

const record = (over: Record<string, string> = {}) => ({
  schema: 'agent.content/v1' as const, at: '2026-12-12T00:00:00.000Z', lab: 'agent-federated-identity' as const, trace_id: 'a'.repeat(32), session_id: 'sess_1',
  actor_user: 'maya', action: 'onboard_po', decision: 'allow', reason_code: 'OK', prompt: 'onboard po', response: 'done', ...over
});

describe('agent content (agent.content/v1)', () => {
  it('strips bearer tokens and JWTs but keeps the rest as sent', () => {
    const out = stripCredentials('pay Acme Bearer abcdefghijklmnopqrstuvwx and eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ4In0.sig');
    assert.match(out, /pay Acme Bearer \[token\] and \[jwt\]/);
  });

  it('queues content as an OTLP log whose body carries the schema', () => {
    const sink = new TelemetrySink({ OTLP_ENDPOINT: 'https://otlp.example' });
    sink.addContent(record());
    const logs = sink.logsPayload() as { resourceLogs: Array<{ scopeLogs: Array<{ logRecords: Array<{ body: { stringValue: string } }> }> }> };
    const body = JSON.parse(logs.resourceLogs[0].scopeLogs[0].logRecords[0].body.stringValue);
    assert.equal(body.schema, 'agent.content/v1');
    assert.equal(body.prompt, 'onboard po');
  });

  it('records nothing when capture is off', () => {
    const sink = new TelemetrySink({ OTLP_ENDPOINT: 'https://otlp.example', AGENT_CONTENT_CAPTURE: 'off' });
    sink.addContent(record());
    assert.equal(sink.pending().contents.length, 0);
    assert.equal(sink.logsPayload(), null);
  });

  it('clips long prompts and responses', () => {
    const sink = new TelemetrySink({ OTLP_ENDPOINT: 'https://otlp.example' });
    sink.addContent(record({ prompt: 'p'.repeat(5000), response: 'r'.repeat(5000) }));
    const [c] = sink.pending().contents;
    assert.equal(c.prompt.length, 1000);
    assert.equal(c.response.length, 2000);
  });
});

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { cleanup } from '../scripts/cleanup-session-buckets.mjs';

const NOW = Date.parse('2026-12-12T00:00:00Z');
const hoursAgo = (h: number) => new Date(NOW - h * 3_600_000).toISOString();

function fake(buckets: Array<{ name: string; timeCreated: string }>, objects: Record<string, string[]> = {}) {
  const calls: string[] = [];
  const fetchImpl = (async (input: string, init: RequestInit) => {
    const url = String(input), m = init.method ?? 'GET';
    calls.push(`${m} ${url.replace('https://storage.googleapis.com/storage/v1', '')}`);
    if (m === 'GET' && url.includes('/b?project=')) return Response.json({ items: buckets });
    if (m === 'GET' && url.includes('/o?')) { const name = url.split('/b/')[1].split('/')[0]; return Response.json({ items: (objects[name] ?? []).map((n) => ({ name: n })) }); }
    if (m === 'DELETE') return new Response(null, { status: 204 });
    throw new Error(`unexpected ${m} ${url}`);
  }) as unknown as typeof fetch;
  return { calls, fetchImpl };
}

describe('session evidence cleanup', () => {
  it('deletes only old, empty afi-ev-<16 hex> buckets and never the shared bucket', async () => {
    const f = fake([
      { name: 'afi-ev-0123456789abcdef', timeCreated: hoursAgo(60) },
      { name: 'afi-ev-fedcba9876543210', timeCreated: hoursAgo(10) },
      { name: 'afi-ev-aaaaaaaaaaaaaaaa', timeCreated: hoursAgo(60) },
      { name: 'proj-afi-evidence', timeCreated: hoursAgo(5000) },
      { name: 'afi-ev-not-a-lease', timeCreated: hoursAgo(5000) }
    ], { 'afi-ev-aaaaaaaaaaaaaaaa': ['ledger/x.json'] });
    const s = await cleanup({ project: 'p', token: 't', now: NOW, fetchImpl: f.fetchImpl, log: () => {} });
    assert.deepEqual(s, { seen: 3, deleted: 1, skippedYoung: 1, skippedNotEmpty: 1, failed: 0 });
    assert.deepEqual(f.calls.filter((c) => c.startsWith('DELETE')), ['DELETE /b/afi-ev-0123456789abcdef']);
  });

  it('dry run deletes nothing', async () => {
    const f = fake([{ name: 'afi-ev-0123456789abcdef', timeCreated: hoursAgo(60) }]);
    await cleanup({ project: 'p', token: 't', now: NOW, dryRun: true, fetchImpl: f.fetchImpl, log: () => {} });
    assert.equal(f.calls.filter((c) => c.startsWith('DELETE')).length, 0);
  });
});

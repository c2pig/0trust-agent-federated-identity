import { expect, test, type APIRequestContext } from '@playwright/test';
import { API_PREFIX } from '../src/contracts/afiContract.ts';
import { checkJwks, checkOnboardRetry, runAllMissions, runExportFlow, type Caller } from '../tests/missionFlow.ts';

// Full mission journey over the API, through Cloudflare Access and the router, with the same E2E service token as journey.spec.ts.
// Against the live lab it also fails if Cloud KMS signing quietly fell back to a double.
//   E2E_BASE_URL=http://localhost:5188 npx playwright test missions   # local API, doubles allowed
const live = !/localhost|127\.0\.0\.1/.test(process.env.E2E_BASE_URL ?? 'https://lab.0trust.dev');

function makeCaller(request: APIRequestContext, sid: string): Caller {
  return async (method, path, body) => {
    const resolvedPath = path.replace('session=e2e', `session=${encodeURIComponent(sid)}`);
    const url = `${API_PREFIX}${resolvedPath}`;
    const headers = { 'X-Session-Id': sid };
    const res =
      method === 'GET'
        ? await request.get(url, { headers, timeout: 30_000 })
        : await request.post(url, { headers, data: { session_id: sid, ...body }, timeout: 30_000 });
    const text = await res.text();
    return new Response(text, { status: res.status(), headers: res.headers() });
  };
}

test('missions M1-M4, JWKS, retry guard, and auditor export pass', async ({ request }) => {
  test.setTimeout(240_000);

  // A cold Cloud Run instance can exceed the router's limit on the first call, so wait until it is warm.
  let statusJson: { signers?: Record<string, string> } = {};
  await expect
    .poll(
      async () => {
        const res = await request.get(`${API_PREFIX}/status`);
        const isJson = (res.headers()['content-type'] ?? '').includes('json');
        if (res.status() === 200 && isJson) {
          statusJson = (await res.json()) as { signers?: Record<string, string> };
          return 200;
        }
        return -res.status();
      },
      { timeout: 90_000, intervals: [1_000, 5_000, 10_000] }
    )
    .toBe(200);

  if (live) {
    const modes = Object.values(statusJson.signers ?? {});
    expect(modes.length, 'signers present').toBeGreaterThan(0);
    for (const m of modes) expect(m, 'KMS signer mode').toBe('gcp-cloud-kms');
  }

  const runId = `e2e_${Date.now().toString(36)}`;
  await checkJwks(makeCaller(request, `${runId}_jwks`));

  const end = await runAllMissions(makeCaller(request, `${runId}_m`));
  for (const m of ['m1', 'm2', 'm3'] as const) {
    expect(end.missionAudit[m].passed, `mission ${m}`).toBe(true);
  }

  await checkOnboardRetry(makeCaller(request, `${runId}_retry`));

  const exported = await runExportFlow(makeCaller(request, `${runId}_x`));
  expect(exported.state.evidence.exportPack?.controlsEvidenced.length ?? 0).toBeGreaterThan(0);
});

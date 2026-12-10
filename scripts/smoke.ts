/**
 * Live smoke test: runs the same M1-M4 mission flow as the unit tests, over HTTP, against a deployed origin.
 *
 *   npm run smoke -- https://zerotrust-lab-agent-p2p-<hash>-uc.a.run.app      # direct Cloud Run (needs LAB_ROUTER_SECRET)
 *   npm run smoke -- https://lab.0trust.dev                               # through Access + router (needs CF_ACCESS_CLIENT_ID/SECRET)
 *   npm run smoke -- http://localhost:6188                                    # local `npm run dev:api`
 *
 * Optional: --expect-kms fails unless all three signers report gcp-cloud-kms.
 * Secrets are read from the environment only and never printed.
 */
import { API_PREFIX } from '../src/contracts/afiContract.ts';
import { checkJwks, checkOnboardRetry, runAllMissions, runExportFlow, type Caller } from '../tests/missionFlow.ts';

const args = process.argv.slice(2);
const base = args.find((a) => !a.startsWith('--'))?.replace(/\/+$/, '');
const expectKms = args.includes('--expect-kms');
if (!base) {
  console.error('usage: npm run smoke -- <base-url> [--expect-kms]');
  process.exit(2);
}

const authHeaders: Record<string, string> = {};
if (process.env.LAB_ROUTER_SECRET) authHeaders['x-lab-router-secret'] = process.env.LAB_ROUTER_SECRET;
if (process.env.CF_ACCESS_CLIENT_ID && process.env.CF_ACCESS_CLIENT_SECRET) {
  authHeaders['CF-Access-Client-Id'] = process.env.CF_ACCESS_CLIENT_ID;
  authHeaders['CF-Access-Client-Secret'] = process.env.CF_ACCESS_CLIENT_SECRET;
}
// The router treats a service-token call without a CI run id as an incident (J09 phase 1b). GitHub sets GITHUB_RUN_ID in Actions.
if (process.env.GITHUB_RUN_ID) authHeaders['X-CI-Run-Id'] = process.env.GITHUB_RUN_ID;

// The router treats a service-token call without a CI run id as an incident. GitHub sets GITHUB_RUN_ID in Actions.
if (process.env.GITHUB_RUN_ID) authHeaders['X-CI-Run-Id'] = process.env.GITHUB_RUN_ID;

const runId = `smoke_${Date.now().toString(36)}`;
const caller = (sid: string): Caller => async (method, path, body) => {
  const res = await fetch(`${base}${API_PREFIX}${path}`, {
    method,
    headers: { 'Content-Type': 'application/json', 'X-Session-Id': sid, ...authHeaders },
    body: body ? JSON.stringify({ session_id: sid, ...body }) : undefined,
    signal: AbortSignal.timeout(30_000)
  });
  // Read the body exactly once and hand back a fresh Response: cloning a streamed body proved flaky against the live origin.
  const text = await res.text();
  let code = '';
  try {
    code = (JSON.parse(text) as { outcomeCode?: string }).outcomeCode ?? '';
  } catch {
    code = text ? '(non-JSON body)' : '';
  }
  console.log(`  ${method.padEnd(4)} ${path.padEnd(22)} ${String(res.status).padEnd(4)} ${code}`);
  return new Response(text, { status: res.status, headers: res.headers });
};

const results: Array<[string, boolean, string]> = [];
async function step(name: string, fn: () => Promise<string>) {
  console.log(`\n▶ ${name}`);
  try {
    results.push([name, true, await fn()]);
  } catch (err) {
    results.push([name, false, err instanceof Error ? err.message.split('\n')[0] : String(err)]);
  }
}

await step('status', async () => {
  const res = await caller(`${runId}_status`)('GET', '/status');
  if (res.status !== 200) throw new Error(`HTTP ${res.status} (check LAB_ROUTER_SECRET or CF Access headers)`);
  const s = (await res.json()) as { revision: string; signers: Record<string, string>; agentIdentity: string; serviceNow: string; serviceNowLast?: { ok: boolean; reason?: string } | null };
  if (s.serviceNow === 'pdi-failing') throw new Error(`ServiceNow is configured but the last PDI call failed (${s.serviceNowLast?.reason ?? 'unknown'}): records are going to the clone`);
  if (expectKms && Object.values(s.signers).some((m) => m !== 'gcp-cloud-kms')) throw new Error(`signers not on Cloud KMS: ${JSON.stringify(s.signers)}`);
  return `rev ${s.revision} · signers ${[...new Set(Object.values(s.signers))].join('/')} · identity ${s.agentIdentity} · ServiceNow ${s.serviceNow}`;
});
await step('JWKS', async () => `kid ${(await checkJwks(caller(`${runId}_jwks`))).kid}`);
await step('missions M1-M4', async () => {
  const st = await runAllMissions(caller(`${runId}_m`));
  const passed = (['m1', 'm2', 'm3'] as const).filter((m) => st.missionAudit[m].passed);
  if (passed.length !== 3) throw new Error(`passed only ${passed.join(',')}`);
  return 'm1 m2 m3 passed; m4 tamper, archive, gap, revoke asserted';
});
await step('onboarding retry guard', async () => {
  await checkOnboardRetry(caller(`${runId}_retry`));
  return 'retry returned the first vendor and PO; policy change started a fresh run';
});
await step('auditor export', async () => `controls evidenced ${(await runExportFlow(caller(`${runId}_x`))).state.evidence.exportPack!.controlsEvidenced[0]}`);

console.log('\nResult');
for (const [name, ok, note] of results) console.log(`  ${ok ? 'PASS' : 'FAIL'}  ${name.padEnd(16)} ${note}`);
process.exit(results.every(([, ok]) => ok) ? 0 : 1);

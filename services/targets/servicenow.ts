/** ServiceNow workflow layer: the real PDI when an integration user is configured, otherwise the in-memory clone. */
export interface ServiceNowEnv {
  SERVICENOW_INSTANCE_URL?: string;
  /** JSON {"user": "...", "password": "..."} from Secret Manager (a dedicated integration user, never an admin). */
  SERVICENOW_CREDENTIALS?: string;
  /** "true" forces the clone (CI, tests, Pages fallback). */
  SERVICENOW_CLONE_ONLY?: string;
}
export interface SnCreateResult { number: string; system: 'servicenow-pdi' | 'servicenow-clone' }

let counter = 1000;
export async function createServiceNowRecord(
  env: ServiceNowEnv,
  table: 'sc_request' | 'task',
  fields: Record<string, string>,
  fetchImpl: typeof fetch = fetch
): Promise<SnCreateResult> {
  const clone = (): SnCreateResult => ({ number: `${table === 'sc_request' ? 'REQ' : 'TASK'}${String(++counter).padStart(7, '0')}`, system: 'servicenow-clone' });
  if (env.SERVICENOW_CLONE_ONLY === 'true' || !env.SERVICENOW_CREDENTIALS || !env.SERVICENOW_INSTANCE_URL) return clone();
  try {
    const creds = JSON.parse(env.SERVICENOW_CREDENTIALS) as { user: string; password: string };
    const res = await fetchImpl(`${env.SERVICENOW_INSTANCE_URL.replace(/\/$/, '')}/api/now/table/${table}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json', Authorization: `Basic ${btoa(`${creds.user}:${creds.password}`)}` },
      body: JSON.stringify(fields),
      signal: AbortSignal.timeout(6000)
    });
    if (!res.ok) throw new Error(`PDI_HTTP_${res.status}`);
    const body = (await res.json()) as { result?: { number?: string } };
    if (!body.result?.number) throw new Error('PDI_NO_NUMBER');
    return { number: body.result.number, system: 'servicenow-pdi' };
  } catch (err) {
    // PDI asleep or unreachable: fall back to the clone and log a warning (J04 §7).
    console.warn('[servicenow] PDI unavailable, using clone:', err instanceof Error ? err.message : 'unknown');
    return clone();
  }
}

import { getGcpAccessToken, type GcpAuthEnv, tracedFetch } from '@c2pig/lab-runtime';

/** ServiceNow workflow layer: the real PDI when an integration user is configured, otherwise the in-memory clone. */
export interface ServiceNowEnv extends GcpAuthEnv {
  SERVICENOW_INSTANCE_URL?: string;
  /** Local development only: JSON {"user": "...", "password": "..."}. In Cloud Run the app reads Secret Manager instead. */
  SERVICENOW_CREDENTIALS?: string;
  /** "true" forces the clone (CI, tests, Pages fallback). */
  SERVICENOW_CLONE_ONLY?: string;
  GCP_PROJECT_ID?: string;
}
export interface SnCreateResult {
  number: string;
  system: 'servicenow-pdi' | 'servicenow-clone';
  /** Set only when a real PDI call was attempted and failed, so the record is a clone stand-in (for example PDI_HTTP_403). */
  fallbackReason?: string;
}
/** Outcome of the most recent real PDI call on this instance, surfaced by /status so a silent clone fallback is visible. */
export interface SnLastCall { ok: boolean; at: string; reason?: string }
let lastCall: SnLastCall | null = null;
export const getServiceNowLastCall = (): SnLastCall | null => lastCall;
export const resetServiceNowLastCall = () => { lastCall = null; };
interface SnCredentials { user: string; password: string }

/**
 * Secret Manager secret that holds the dedicated integration user (created empty by infra/terraform; KB adds a version with
 * scripts/set-servicenow-secret.sh). Read at runtime, so a new or rotated credential needs no apply and no redeploy.
 */
export const SERVICENOW_SECRET_ID = 'afi-servicenow-integration';
const CACHE_MS = 5 * 60_000;
let cache: { at: number; creds: SnCredentials | null } | null = null;

export function resetServiceNowCache() {
  cache = null;
}

function parseCreds(raw: string | undefined): SnCredentials | null {
  if (!raw) return null;
  try {
    const c = JSON.parse(raw) as Partial<SnCredentials>;
    return typeof c.user === 'string' && c.user && typeof c.password === 'string' && c.password ? { user: c.user, password: c.password } : null;
  } catch {
    return null;
  }
}

/** Resolves the integration user: env (local dev) first, then Secret Manager `latest`. Cached for 5 minutes, misses included. */
export async function resolveServiceNowCredentials(env: ServiceNowEnv, fetchImpl: typeof fetch = fetch): Promise<SnCredentials | null> {
  if (env.SERVICENOW_CLONE_ONLY === 'true' || !env.SERVICENOW_INSTANCE_URL) return null;
  const fromEnv = parseCreds(env.SERVICENOW_CREDENTIALS);
  if (fromEnv) return fromEnv;
  if (!env.GCP_PROJECT_ID) return null;
  if (cache && Date.now() - cache.at < CACHE_MS) return cache.creds;
  let creds: SnCredentials | null = null;
  try {
    const token = await getGcpAccessToken(env);
    if (token) {
      const url = `https://secretmanager.googleapis.com/v1/projects/${env.GCP_PROJECT_ID}/secrets/${SERVICENOW_SECRET_ID}/versions/latest:access`;
      const res = await tracedFetch('secretmanager', url, { headers: { Authorization: `Bearer ${token}` }, signal: AbortSignal.timeout(4000) }, { fetchImpl });
      // 404 = no version added yet: stay on the clone quietly.
      if (res.ok) creds = parseCreds(atob(((await res.json()) as { payload?: { data?: string } }).payload?.data ?? ''));
      else if (res.status !== 404) console.warn(`[servicenow] Secret Manager read failed: HTTP ${res.status}; using clone`);
    }
  } catch (err) {
    console.warn('[servicenow] Secret Manager unreachable, using clone:', err instanceof Error ? err.message : 'unknown');
  }
  cache = { at: Date.now(), creds };
  return creds;
}

let counter = 1000;
export async function createServiceNowRecord(
  env: ServiceNowEnv,
  table: 'sc_request' | 'task',
  fields: Record<string, string>,
  fetchImpl: typeof fetch = fetch
): Promise<SnCreateResult> {
  const clone = (): SnCreateResult => ({ number: `${table === 'sc_request' ? 'REQ' : 'TASK'}${String(++counter).padStart(7, '0')}`, system: 'servicenow-clone' });
  const creds = await resolveServiceNowCredentials(env, fetchImpl);
  if (!creds || !env.SERVICENOW_INSTANCE_URL) return clone();
  try {
    const res = await tracedFetch('servicenow', `${env.SERVICENOW_INSTANCE_URL.replace(/\/$/, '')}/api/now/table/${table}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json', Authorization: `Basic ${btoa(`${creds.user}:${creds.password}`)}` },
      body: JSON.stringify(fields),
      signal: AbortSignal.timeout(6000)
    }, { fetchImpl });
    if (!res.ok) throw new Error(`PDI_HTTP_${res.status}`);
    const body = (await res.json()) as { result?: { number?: string } };
    if (!body.result?.number) throw new Error('PDI_NO_NUMBER');
    lastCall = { ok: true, at: new Date().toISOString() };
    return { number: body.result.number, system: 'servicenow-pdi' };
  } catch (err) {
    // PDI asleep or unreachable: fall back to the clone and log a warning (J04 §7).
    const reason = err instanceof Error ? err.message : 'unknown';
    console.warn('[servicenow] PDI unavailable, using clone:', reason);
    lastCall = { ok: false, at: new Date().toISOString(), reason };
    return { ...clone(), fallbackReason: reason };
  }
}

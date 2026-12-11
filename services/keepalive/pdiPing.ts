/**
 * Read-only ServiceNow PDI keep-alive probe. One GET of a single sc_request row (fields=number) with the dedicated read/write
 * integration user (never admin). The result is a structured record for Cloud Logging: status, latency and whether the instance
 * looks like it was asleep. Credentials and response bodies are never logged.
 */
export interface PdiPingResult {
  event: 'pdi_keepalive';
  ok: boolean;
  /** HTTP status, or 0 when the request never completed (timeout, DNS, TLS). */
  status: number;
  latencyMs: number;
  /** Heuristic: slow answer, a non-JSON wake-up page, or a timeout. Lets us measure how long the PDI really idles before it sleeps. */
  coldStart: boolean;
  reason?: string;
}

/** A warm PDI answers a one-row read in well under 2s; a hibernated one takes tens of seconds or serves an HTML wake-up page. */
export const COLD_START_MS = 5_000;
export const PING_TIMEOUT_MS = 90_000;

export async function pingPdi(opts: {
  instanceUrl: string;
  user: string;
  password: string;
  fetchImpl?: typeof fetch;
  now?: () => number;
  timeoutMs?: number;
}): Promise<PdiPingResult> {
  const { instanceUrl, user, password, fetchImpl = fetch, now = Date.now, timeoutMs = PING_TIMEOUT_MS } = opts;
  const started = now();
  const done = (r: Omit<PdiPingResult, 'event' | 'latencyMs'>): PdiPingResult => ({ event: 'pdi_keepalive', latencyMs: now() - started, ...r });
  try {
    const res = await fetchImpl(`${instanceUrl.replace(/\/$/, '')}/api/now/table/sc_request?sysparm_limit=1&sysparm_fields=number`, {
      method: 'GET',
      headers: { Accept: 'application/json', Authorization: `Basic ${btoa(`${user}:${password}`)}` },
      redirect: 'manual',
      signal: AbortSignal.timeout(timeoutMs)
    });
    const json = (res.headers.get('content-type') ?? '').includes('json');
    const latencyMs = now() - started;
    const coldStart = latencyMs >= COLD_START_MS || (res.ok && !json);
    const ok = res.ok && json;
    return done({ ok, status: res.status, coldStart, ...(ok ? {} : { reason: res.ok ? 'NOT_JSON_WAKEUP_PAGE' : `PDI_HTTP_${res.status}` }) });
  } catch (err) {
    return done({ ok: false, status: 0, coldStart: true, reason: err instanceof Error ? err.name : 'unknown' });
  }
}

/** Verifies a Google-signed OIDC ID token (what Cloud Scheduler sends) without extra dependencies. */
const CERTS_URL = 'https://www.googleapis.com/oauth2/v3/certs';
const b64u = (s: string) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
let certs: { at: number; keys: Array<JsonWebKey & { kid?: string }> } | null = null;

export async function verifyGoogleOidc(
  token: string,
  expect: { audience: string; email: string },
  fetchImpl: typeof fetch = fetch,
  nowMs: number = Date.now()
): Promise<boolean> {
  try {
    const [h, p, s] = token.split('.');
    if (!h || !p || !s) return false;
    const header = JSON.parse(new TextDecoder().decode(b64u(h))) as { alg?: string; kid?: string };
    if (header.alg !== 'RS256') return false;
    if (!certs || nowMs - certs.at > 3_600_000) {
      const res = await fetchImpl(CERTS_URL, { signal: AbortSignal.timeout(4000) });
      if (!res.ok) return false;
      certs = { at: nowMs, keys: ((await res.json()) as { keys: Array<JsonWebKey & { kid?: string }> }).keys };
    }
    const jwk = certs.keys.find((k) => k.kid === header.kid);
    if (!jwk) return false;
    const key = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
    if (!(await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, b64u(s), new TextEncoder().encode(`${h}.${p}`)))) return false;
    const c = JSON.parse(new TextDecoder().decode(b64u(p))) as { iss?: string; aud?: string; exp?: number; email?: string; email_verified?: boolean };
    return (
      (c.iss === 'https://accounts.google.com' || c.iss === 'accounts.google.com') &&
      c.aud === expect.audience &&
      typeof c.exp === 'number' && c.exp * 1000 > nowMs &&
      c.email_verified === true &&
      c.email === expect.email
    );
  } catch {
    return false;
  }
}
export const resetGoogleCertCache = () => { certs = null; };

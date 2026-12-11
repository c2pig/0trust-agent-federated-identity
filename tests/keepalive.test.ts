import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { pingPdi } from '../services/keepalive/pdiPing.ts';
import { resetGoogleCertCache, verifyGoogleOidc } from '../services/keepalive/googleOidc.ts';

const base = { instanceUrl: 'https://dev500636.service-now.com/', user: 'afi.integration', password: 'pw-secret' };
const json = (status = 200) => new Response('{"result":[]}', { status, headers: { 'content-type': 'application/json' } });

describe('pingPdi', () => {
  it('reports a warm read as ok, with a single read-only GET and no secret in the result', async () => {
    let seen: { url: string; method?: string } | undefined;
    const r = await pingPdi({ ...base, fetchImpl: async (u, init) => { seen = { url: String(u), method: init?.method }; return json(); } });
    assert.equal(seen?.method, 'GET');
    assert.match(seen!.url, /^https:\/\/dev500636\.service-now\.com\/api\/now\/table\/sc_request\?sysparm_limit=1/);
    assert.equal(r.ok, true);
    assert.equal(r.coldStart, false);
    assert.ok(!JSON.stringify(r).includes('pw-secret'));
  });
  it('flags a slow answer as a cold start', async () => {
    let t = 0;
    const r = await pingPdi({ ...base, now: () => (t += 8000), fetchImpl: async () => json() });
    assert.equal(r.ok, true);
    assert.equal(r.coldStart, true);
  });
  it('flags an HTML wake-up page as not ok and cold', async () => {
    const r = await pingPdi({ ...base, fetchImpl: async () => new Response('<html>waking</html>', { headers: { 'content-type': 'text/html' } }) });
    assert.equal(r.ok, false);
    assert.equal(r.coldStart, true);
    assert.equal(r.reason, 'NOT_JSON_WAKEUP_PAGE');
  });
  it('reports HTTP errors and timeouts without throwing', async () => {
    assert.equal((await pingPdi({ ...base, fetchImpl: async () => json(401) })).reason, 'PDI_HTTP_401');
    const t = await pingPdi({ ...base, fetchImpl: async () => { throw new DOMException('t', 'TimeoutError'); } });
    assert.deepEqual([t.ok, t.status, t.coldStart, t.reason], [false, 0, true, 'TimeoutError']);
  });
});

const b64u = (b: ArrayBuffer | string) => Buffer.from(typeof b === 'string' ? b : new Uint8Array(b)).toString('base64url');
async function mint(claims: Record<string, unknown>) {
  const kp = await crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify']);
  const jwk = { ...(await crypto.subtle.exportKey('jwk', kp.publicKey)), kid: 'k1' };
  const h = b64u(JSON.stringify({ alg: 'RS256', kid: 'k1' }));
  const p = b64u(JSON.stringify(claims));
  const sig = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', kp.privateKey, new TextEncoder().encode(`${h}.${p}`));
  return { token: `${h}.${p}.${b64u(sig)}`, certs: async () => Response.json({ keys: [jwk] }) };
}
describe('verifyGoogleOidc', () => {
  const good = { iss: 'https://accounts.google.com', aud: 'afi-pdi-keepalive', email: 'sa@p.iam.gserviceaccount.com', email_verified: true, exp: Math.floor(Date.now() / 1000) + 600 };
  const expect = { audience: 'afi-pdi-keepalive', email: 'sa@p.iam.gserviceaccount.com' };
  it('accepts a valid token and rejects wrong audience, email, expiry and tampering', async () => {
    for (const [claims, want] of [[good, true], [{ ...good, aud: 'x' }, false], [{ ...good, email: 'evil@x.com' }, false], [{ ...good, exp: 1 }, false]] as const) {
      resetGoogleCertCache();
      const m = await mint(claims);
      assert.equal(await verifyGoogleOidc(m.token, expect, m.certs), want);
    }
    resetGoogleCertCache();
    const m = await mint(good);
    const [h, p, s] = m.token.split('.');
    assert.equal(await verifyGoogleOidc(`${h}.${b64u(JSON.stringify({ ...good, email: 'evil@x.com' }))}.${s}`, { ...expect, email: 'evil@x.com' }, m.certs), false);
    assert.equal(await verifyGoogleOidc('garbage', expect, m.certs), false);
    void p;
  });
});

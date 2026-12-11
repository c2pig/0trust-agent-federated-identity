import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { describe, it } from 'node:test';
import { AGENT } from '../src/contracts/afiContract.ts';
import { agentSpiffeId } from '../server/engine/agentRuntime.ts';
import { GoogleAgentIdentityVerifier, SandboxAgentIdentity, registerAgentSpiffeIds } from '../services/identity/agentIdentity.ts';
import { KmsSigner } from '../services/kms/signer.ts';
import { appendLedger, emptyEvidence, sealBatch, verifyBatches, verifyLedger } from '../services/ledger/ledger.ts';
import { createServiceNowRecord, getServiceNowLastCall, resetServiceNowCache, resetServiceNowLastCall, resolveServiceNowCredentials } from '../services/targets/servicenow.ts';

const sandbox = () => new KmsSigner({ KMS_SANDBOX_FALLBACK: 'true' }, undefined, 'test');
const row = (action: string) => ({ type: 't', user: 'u_1', agent: 'a', system: 's', action, outcome: 'ok', args_digest: 'd', policy: 'p', trace_id: 't' });

describe('ledger', () => {
  it('chains, verifies, detects edits and re-chaining, seals batches', async () => {
    const signer = sandbox();
    const ev = emptyEvidence();
    for (const a of ['a', 'b', 'c']) await appendLedger(ev, signer, row(a));
    assert.equal((await verifyLedger(ev, signer)).ok, true);
    await sealBatch(ev, signer);
    assert.equal(await verifyBatches(ev, signer), true);
    ev.ledger[1].outcome = 'rejected';
    const bad = await verifyLedger(ev, signer);
    assert.equal(bad.ok, false);
    assert.equal(bad.firstBadSeq, 2);
  });
  it('rejects a deleted middle row', async () => {
    const signer = sandbox();
    const ev = emptyEvidence();
    for (const a of ['a', 'b', 'c']) await appendLedger(ev, signer, row(a));
    ev.ledger.splice(1, 1);
    assert.equal((await verifyLedger(ev, signer)).firstBadSeq, 3);
  });
});

describe('agent identity', () => {
  it('sandbox verifier accepts only registered SPIFFE ids and rejects forgeries', async () => {
    const signer = sandbox();
    const id = new SandboxAgentIdentity(signer);
    assert.equal((await id.verify(await id.issueCredential())).spiffeId, AGENT.spiffeId);
    assert.equal((await id.verify(await id.issueCredential('spiffe://evil.example/agent'))).reason, 'UNKNOWN_SPIFFE_ID');
    const other = new SandboxAgentIdentity(sandbox());
    assert.equal((await id.verify(await other.issueCredential())).reason, 'BAD_SIGNATURE');
    assert.equal((await id.verify('svc-static-key')).ok, false);
  });
  it('Google verifier fails closed on malformed or unknown credentials', async () => {
    const v = new GoogleAgentIdentityVerifier({ audience: 'https://broker.example', issuer: ISSUER, fetchImpl: (async () => Response.json({ keys: [] })) as typeof fetch });
    assert.equal((await v.verify(undefined)).ok, false);
    assert.equal((await v.verify('a.b')).ok, false);
    assert.equal((await v.verify('x.y.z')).ok, false);
  });
});

const ISSUER = 'https://sts.googleapis.com/v1/projects/1/locations/global/workloadIdentityPools/agents.global.proj-1.system.id.goog';
const SUB = 'spiffe://agents.global.proj-1.system.id.goog/resources/aiplatform/projects/1/locations/us-central1/reasoningEngines/9';
const AUD = 'https://broker.example';
const b64 = (o: unknown) => Buffer.from(typeof o === 'string' ? o : JSON.stringify(o)).toString('base64url');

describe('google agent identity verifier', () => {
  async function setup(opts: { fetches?: { n: number } } = {}) {
    const kp = await crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify']);
    const jwk = { ...(await crypto.subtle.exportKey('jwk', kp.publicKey)), kid: 'k1' };
    const fetchImpl = (async (url: string | URL | Request) => {
      if (opts.fetches) opts.fetches.n++;
      const u = String(url);
      if (u === `${ISSUER}/.well-known/openid-configuration`) return Response.json({ issuer: ISSUER, jwks_uri: `${ISSUER}/openid/jwks` });
      if (u === `${ISSUER}/openid/jwks`) return Response.json({ keys: [jwk] });
      return new Response('no', { status: 404 });
    }) as typeof fetch;
    const mint = async (over: Record<string, unknown> = {}, kid = 'k1') => {
      const now = Math.floor(Date.now() / 1000);
      const h = b64({ alg: 'RS256', typ: 'JWT', kid });
      const p = b64({ iss: ISSUER, sub: SUB, aud: [AUD], iat: now, exp: now + 43_200, ...over });
      const sig = Buffer.from(await crypto.subtle.sign('RSASSA-PKCS1-v1_5', kp.privateKey, new TextEncoder().encode(`${h}.${p}`))).toString('base64url');
      return `${h}.${p}.${sig}`;
    };
    registerAgentSpiffeIds(SUB);
    return { fetchImpl, mint, verifier: new GoogleAgentIdentityVerifier({ audience: AUD, issuer: ISSUER, fetchImpl }) };
  }
  it('accepts a fresh token and maps the SPIFFE sub directly', async () => {
    const { verifier, mint } = await setup();
    assert.deepEqual(await verifier.verify(await mint()), { ok: true, spiffeId: SUB });
  });
  it('rejects wrong issuer, audience, sub, stale iat, and bad signature', async () => {
    const { verifier, mint } = await setup();
    const now = Math.floor(Date.now() / 1000);
    assert.equal((await verifier.verify(await mint({ iss: 'https://accounts.google.com' }))).reason, 'BAD_ISSUER');
    assert.equal((await verifier.verify(await mint({ aud: ['https://other'] }))).reason, 'BAD_AUDIENCE');
    assert.equal((await verifier.verify(await mint({ sub: 'spiffe://evil/agent' }))).reason, 'UNKNOWN_SPIFFE_ID');
    assert.equal((await verifier.verify(await mint({ iat: now - 600 }))).reason, 'TOKEN_TOO_OLD');
    assert.equal((await verifier.verify(await mint({ exp: now - 120 }))).reason, 'EXPIRED');
    const good = await mint();
    assert.equal((await verifier.verify(`${good.slice(0, -4)}AAAA`)).reason, 'BAD_SIGNATURE');
  });
  it('caches the JWKS and refetches once for an unknown kid', async () => {
    const fetches = { n: 0 };
    const { verifier, mint } = await setup({ fetches });
    await verifier.verify(await mint());
    await verifier.verify(await mint());
    assert.equal(fetches.n, 2); // discovery + jwks, once
    assert.equal((await verifier.verify(await mint({}, 'unknown'))).reason, 'UNKNOWN_KID'); // within a minute: no refetch
    assert.equal(fetches.n, 2);
  });
  it('derives the SPIFFE id from the issuer trust domain and the engine resource', () => {
    assert.equal(agentSpiffeId(ISSUER, 'projects/1/locations/us-central1/reasoningEngines/9'), SUB);
  });
});

describe('servicenow adapter', () => {
  it('uses the clone without credentials and falls back when the PDI is down', async () => {
    assert.equal((await createServiceNowRecord({}, 'sc_request', {})).system, 'servicenow-clone');
    const down = (async () => new Response('x', { status: 503 })) as typeof fetch;
    const r = await createServiceNowRecord({ SERVICENOW_INSTANCE_URL: 'https://pdi.example', SERVICENOW_CREDENTIALS: '{"user":"integ","password":"x"}' }, 'task', {}, down);
    assert.equal(r.system, 'servicenow-clone');
    const up = (async () => Response.json({ result: { number: 'REQ0010001' } }, { status: 201 })) as typeof fetch;
    const r2 = await createServiceNowRecord({ SERVICENOW_INSTANCE_URL: 'https://pdi.example', SERVICENOW_CREDENTIALS: '{"user":"integ","password":"x"}' }, 'sc_request', {}, up);
    assert.deepEqual(r2, { number: 'REQ0010001', system: 'servicenow-pdi' });
  });
  it('reports why it fell back and remembers the last real call', async () => {
    resetServiceNowLastCall();
    const env = { SERVICENOW_INSTANCE_URL: 'https://pdi.example', SERVICENOW_CREDENTIALS: '{"user":"integ","password":"x"}' };
    const denied = (async () => new Response('no', { status: 403 })) as typeof fetch;
    const r = await createServiceNowRecord(env, 'sc_request', {}, denied);
    assert.equal(r.system, 'servicenow-clone');
    assert.equal(r.fallbackReason, 'PDI_HTTP_403');
    assert.equal(getServiceNowLastCall()?.ok, false);
    assert.equal(getServiceNowLastCall()?.reason, 'PDI_HTTP_403');
    const up = (async () => Response.json({ result: { number: 'REQ0010002' } }, { status: 201 })) as typeof fetch;
    await createServiceNowRecord(env, 'sc_request', {}, up);
    assert.equal(getServiceNowLastCall()?.ok, true);
    resetServiceNowLastCall();
    assert.equal((await createServiceNowRecord({}, 'task', {})).fallbackReason, undefined, 'clone by configuration is not a fallback');
    assert.equal(getServiceNowLastCall(), null);
  });
});

describe('servicenow credentials from Secret Manager', () => {
  const env = { SERVICENOW_INSTANCE_URL: 'https://pdi.example', GCP_PROJECT_ID: 'p1', GCP_ACCESS_TOKEN: 'tok' };
  it('reads the latest version at runtime and caches it', async () => {
    resetServiceNowCache();
    let calls = 0;
    const sm = (async (url: string | URL | Request) => {
      calls++;
      assert.match(String(url), /projects\/p1\/secrets\/afi-servicenow-integration\/versions\/latest:access$/);
      return Response.json({ payload: { data: btoa('{"user":"integ","password":"x"}') } });
    }) as typeof fetch;
    assert.deepEqual(await resolveServiceNowCredentials(env, sm), { user: 'integ', password: 'x' });
    await resolveServiceNowCredentials(env, sm);
    assert.equal(calls, 1);
  });
  it('stays on the clone when no version exists yet', async () => {
    resetServiceNowCache();
    const none = (async () => new Response('', { status: 404 })) as unknown as typeof fetch;
    assert.equal(await resolveServiceNowCredentials(env, none), null);
    assert.equal((await createServiceNowRecord(env, 'task', {}, none)).system, 'servicenow-clone');
  });
  it('never reads the secret when the clone is forced', async () => {
    resetServiceNowCache();
    const boom = (async () => { throw new Error('should not fetch'); }) as unknown as typeof fetch;
    assert.equal(await resolveServiceNowCredentials({ ...env, SERVICENOW_CLONE_ONLY: 'true' }, boom), null);
  });
});

describe('KmsSigner fail-closed init', () => {
  it('rejects on initial KMS 500 when KMS_FAIL_CLOSED is true and succeeds on retry when KMS returns 200', async () => {
    const { publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const realFetch = globalThis.fetch;
    let kmsCalls = 0;
    globalThis.fetch = (async (input: string | URL | Request) => {
      const url = String(input instanceof Request ? input.url : input);
      if (url.includes('metadata.google.internal')) {
        return Response.json({ access_token: 'test-token', expires_in: 3600 });
      }
      if (url.endsWith('/publicKey')) {
        kmsCalls += 1;
        if (kmsCalls === 1) {
          return new Response('kms unavailable', { status: 500 });
        }
        return Response.json({ pem: publicKey.export({ type: 'spki', format: 'pem' }) });
      }
      return new Response('not found', { status: 404 });
    }) as typeof fetch;

    try {
      const signer = new KmsSigner(
        { KMS_SANDBOX_FALLBACK: 'false', KMS_FAIL_CLOSED: 'true' },
        'projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1',
        'token'
      );
      await assert.rejects(() => signer.getMode(), /KMS_INIT_FAILED:token:GCP_KMS_HTTP_500/);
      assert.equal(await signer.getMode(), 'gcp-cloud-kms');
    } finally {
      globalThis.fetch = realFetch;
    }
  });
});

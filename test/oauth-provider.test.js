import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import assert from 'node:assert/strict';

import { Agent } from '../src/agent.js';
import {
  generateAgentKey,
  jwsVerify,
  pkceChallenge,
  randomBase64Url,
  utf8,
} from '../src/crypto.js';
import { HttpError, RateLimiter, Router, securityHeaders, sendJson, serveStatic } from '../src/http.js';
import {
  CONSENT_TTL_MS,
  OAuthError,
  createOAuthProvider,
  loadClients,
  normalizeClients,
  HUMAN_DECLARATION,
} from '../src/oauth.js';
import { registerOAuthRoutes } from '../src/oauth-routes.js';
import {
  anchorName,
  b64url,
  canonicalize,
  didFromPublicJwk,
  EVENT_TYPES,
  finalizeEvent,
  publicJwkOf,
  reduceEvents,
  signEs256,
} from '../public/shared.js';
import { generateRevKey, proofCardBody, signRevProof } from '../public/rev-proof.js';

const GENESIS = '04627886594c5fd5a213ef7d0caa6ec85801b32ef24b7be2e9162080d6c82cbe';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PUBLIC_DIR = path.join(ROOT, 'public');

const CLIENT_ID = 'byoid-connect-demo';
const CLIENT_NAME = 'BYOID Connect demo';
const REDIRECT_URI = 'http://127.0.0.1:4321/callback';
const OTHER_REDIRECT = 'http://127.0.0.1:9999/callback';
const PUBLIC_URL = 'https://byoid.example';
const STATE = 'state-abc123';

const CLIENT_REGISTRY = {
  clients: [
    { client_id: CLIENT_ID, name: CLIENT_NAME, redirect_uris: [REDIRECT_URI] },
    { client_id: 'other-client', name: 'Other App', redirect_uris: [OTHER_REDIRECT] },
  ],
};

const BASE_TIME = Date.parse('2026-01-01T00:00:00.000Z');

async function makeAgent() {
  const key = await generateAgentKey();
  return new Agent({ key, client: null, enabled: false });
}

function makeClock(start = BASE_TIME) {
  let current = start;
  return {
    now: () => current,
    advance(ms) {
      current += ms;
    },
  };
}

async function makeIdentity(agent) {
  const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
    'sign',
    'verify',
  ]);
  const publicJwk = publicJwkOf(await crypto.subtle.exportKey('jwk', pair.publicKey));
  const did = await didFromPublicJwk(publicJwk);
  const createdAt = new Date(BASE_TIME).toISOString();
  const body = {
    v: 1,
    type: EVENT_TYPES.CREATE,
    did,
    seq: 1,
    prev: null,
    at: createdAt,
    payload: { publicKeyJwk: publicJwk, method: { chain: 'rholo', name: anchorName(did) } },
  };
  const signature = await signEs256(pair.privateKey, utf8(canonicalize(body)));
  const create = await finalizeEvent(body, signature);
  return { pair, privateKey: pair.privateKey, publicJwk, did, events: [create], tick: 1, agent };
}

async function addLink(identity, { provider, subject, demo = false, handle = null, email = null, emailVerified = false, name = null }) {
  const signed = await identity.agent.signAttestation(
    {
      provider,
      subject,
      demo,
      handle: handle || undefined,
      email: email || undefined,
      emailVerified,
      name: name || undefined,
    },
    identity.did,
  );
  identity.tick += 1;
  const at = new Date(BASE_TIME + identity.tick * 1000).toISOString();
  const prev = identity.events[identity.events.length - 1];
  const body = {
    v: 1,
    type: EVENT_TYPES.LINK,
    did: identity.did,
    seq: prev.seq + 1,
    prev: prev.id,
    at,
    payload: {
      provider,
      subjectHash: signed.subjectHash,
      attestationHash: signed.attestationHash,
      linkedAt: at,
    },
  };
  const signature = await signEs256(identity.privateKey, utf8(canonicalize(body)));
  const event = await finalizeEvent(body, signature);
  identity.events.push(event);
  return {
    provider,
    subject,
    attestation: signed.attestation,
    subjectHash: signed.subjectHash,
    attestationHash: signed.attestationHash,
    event,
    linkedAt: at,
    handle,
  };
}

async function makeRevCard({ identity, agent, links, revKey = generateRevKey() }) {
  const proofs = links.map((link) => ({
    provider: link.provider,
    handle: link.handle || null,
    subjectHash: link.subjectHash,
    attestation: link.attestation,
    attestationHash: link.attestationHash,
    linkEventId: link.event.id,
    linkedAt: link.linkedAt,
    demo: false,
  }));
  const body = proofCardBody({
    revAddress: revKey.address,
    revPublicKey: revKey.publicKeyHex,
    did: identity.did,
    proofs,
    network: 'playground',
    shardId: '/playground',
    genesisHash: GENESIS,
    agentFingerprint: agent.fingerprint,
  });
  const bytes = utf8(canonicalize(body));
  const didSignature = b64url(await signEs256(identity.privateKey, bytes));
  const card = { ...body, didSignature, revSignature: signRevProof(revKey.privateKeyHex, bytes) };
  return { card, revKey };
}

async function startApp(provider, { rateLimiter, tokenRateLimiter } = {}) {
  const router = new Router();
  registerOAuthRoutes(router, {
    provider,
    publicDir: PUBLIC_DIR,
    ...(rateLimiter ? { rateLimiter } : {}),
    ...(tokenRateLimiter ? { tokenRateLimiter } : {}),
  });
  const server = http.createServer(async (req, res) => {
    securityHeaders(res);
    const base = `http://${req.headers.host || '127.0.0.1'}`;
    const url = new URL(req.url || '/', base);
    try {
      const match = router.match(req.method, url.pathname);
      if (match?.handler) {
        await match.handler(req, res, { params: match.params, url });
        return;
      }
      if (match?.methodNotAllowed) {
        throw new HttpError(405, 'method-not-allowed', 'method not allowed');
      }
      if (req.method === 'GET' || req.method === 'HEAD') {
        if (await serveStatic(res, PUBLIC_DIR, url.pathname)) return;
      }
      throw new HttpError(404, 'not-found', 'not found');
    } catch (error) {
      if (res.headersSent) {
        res.destroy();
        return;
      }
      if (error instanceof OAuthError) {
        const headers = { 'cache-control': 'no-store' };
        if (error.extra?.retryAfter) headers['retry-after'] = String(error.extra.retryAfter);
        sendJson(
          res,
          error.status,
          { error: error.error, error_description: error.description },
          headers,
        );
        return;
      }
      if (error instanceof HttpError) {
        const headers = {};
        if (error.extra?.retryAfter) headers['retry-after'] = String(error.extra.retryAfter);
        sendJson(
          res,
          error.status,
          { error: { code: error.code, message: error.message }, ...error.extra },
          headers,
        );
        return;
      }
      console.error(error);
      sendJson(res, 500, { error: { code: 'internal', message: 'internal server error' } });
    }
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  return {
    baseUrl: `http://127.0.0.1:${port}`,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

async function setup({
  maxConsents,
  maxCodes,
  rateLimitMax,
  tokenRateLimitMax,
} = {}) {
  const agent = await makeAgent();
  const clock = makeClock();
  const resolutions = new Map();
  const cards = new Map();
  const provider = createOAuthProvider({
    agent,
    clients: CLIENT_REGISTRY,
    publicUrl: PUBLIC_URL,
    now: clock.now,
    resolveDid: async (did) => resolutions.get(did) || null,
    readRevCards: async (address) => cards.get(address) || [],
    readGenesisHash: async () => GENESIS,
    ...(maxConsents !== undefined ? { maxConsents } : {}),
    ...(maxCodes !== undefined ? { maxCodes } : {}),
  });
  const rateLimiter = new RateLimiter({ max: rateLimitMax ?? 10_000 });
  const tokenRateLimiter = new RateLimiter({ max: tokenRateLimitMax ?? 10_000 });
  const app = await startApp(provider, { rateLimiter, tokenRateLimiter });
  return { agent, clock, resolutions, cards, provider, app, rateLimiter, tokenRateLimiter };
}

function makeAuthorizeParams(overrides = {}) {
  const verifier = randomBase64Url(48);
  const params = new URLSearchParams({
    response_type: 'code',
    client_id: CLIENT_ID,
    redirect_uri: REDIRECT_URI,
    state: STATE,
    code_challenge: pkceChallenge(verifier),
    code_challenge_method: 'S256',
    scope: 'openid',
    byoid_trust: '1',
  });
  for (const [key, value] of Object.entries(overrides)) {
    if (value === undefined || value === null) params.delete(key);
    else params.set(key, String(value));
  }
  return { verifier, params };
}

async function buildWallet(ctx, {
  providers = [['google', 'acct-1'], ['github', 'acct-2']],
  demo = false,
  withRev = true,
} = {}) {
  const identity = await makeIdentity(ctx.agent);
  const links = [];
  for (const [provider, subject, handle, extra = {}] of providers) {
    links.push(await addLink(identity, { provider, subject, demo, handle, ...extra }));
  }
  const resolution = await reduceEvents(identity.did, identity.events);
  ctx.resolutions.set(identity.did, resolution);
  let rev = null;
  if (withRev && links.length) {
    rev = await makeRevCard({ identity, agent: ctx.agent, links });
    ctx.cards.set(rev.revKey.address, [rev.card]);
  }
  return { identity, links, resolution, rev };
}

function buildAssessBody(wallet, { overrides = {}, attestations, revAddress } = {}) {
  const { verifier, params } = makeAuthorizeParams(overrides);
  const body = { ...Object.fromEntries(params.entries()) };
  body.did = wallet.identity.did;
  body.attestations = attestations ?? wallet.links.map((link) => link.attestation);
  if (revAddress !== undefined) body.revAddress = revAddress;
  else if (wallet.rev) body.revAddress = wallet.rev.revKey.address;
  return { body, verifier };
}

async function postJson(baseUrl, route, body) {
  return fetch(`${baseUrl}${route}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  });
}

async function assessWallet(ctx, wallet, options = {}) {
  const { body, verifier } = buildAssessBody(wallet, options);
  const res = await postJson(ctx.app.baseUrl, '/api/oauth/assess', body);
  const text = await res.text();
  assert.equal(res.status, 200, text);
  return { data: JSON.parse(text), body, verifier };
}

async function signConsent(wallet, consent) {
  return b64url(await signEs256(wallet.identity.privateKey, utf8(canonicalize(consent))));
}

async function obtainCode(ctx, wallet, options = {}) {
  const { data, verifier, body } = await assessWallet(ctx, wallet, options);
  const signature = await signConsent(wallet, data.consent);
  const res = await postJson(ctx.app.baseUrl, '/api/oauth/approve', {
    consentId: data.consentId,
    signature,
  });
  const text = await res.text();
  assert.equal(res.status, 200, text);
  const redirect = new URL(JSON.parse(text).redirectTo);
  const code = redirect.searchParams.get('code');
  assert.equal(typeof code, 'string');
  return {
    assessed: data,
    code,
    verifier,
    authorizeBody: body,
    form: {
      grant_type: 'authorization_code',
      code,
      redirect_uri: REDIRECT_URI,
      client_id: CLIENT_ID,
      code_verifier: verifier,
    },
  };
}

async function tokenRequest(ctx, fields) {
  const res = await fetch(`${ctx.app.baseUrl}/oauth/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams(fields),
  });
  const text = await res.text();
  return { status: res.status, headers: res.headers, body: text ? JSON.parse(text) : null };
}

async function expectAuthorizeRefused(ctx, params, pattern) {
  const res = await fetch(`${ctx.app.baseUrl}/oauth/authorize?${params}`, { redirect: 'manual' });
  assert.equal(res.status, 400);
  assert.match(res.headers.get('content-type'), /text\/html/);
  assert.equal(res.headers.get('location'), null);
  assert.match(res.headers.get('content-security-policy'), /script-src 'self'/);
  const html = await res.text();
  assert.match(html, pattern);
  assert.equal(/<script/i.test(html), false);
  return html;
}

test('discovery document and JWKS have the required shape', async (t) => {
  const ctx = await setup();
  t.after(() => ctx.app.close());

  const res = await fetch(`${ctx.app.baseUrl}/.well-known/openid-configuration`);
  assert.equal(res.status, 200);
  assert.match(res.headers.get('content-type'), /application\/json/);
  assert.equal(res.headers.get('cache-control'), 'no-store');
  const doc = await res.json();
  const alternate = await fetch(`${ctx.app.baseUrl}/.well-known/oauth-authorization-server`);
  assert.equal(alternate.status, 200);
  assert.deepEqual(await alternate.json(), doc);

  assert.equal(doc.issuer, PUBLIC_URL);
  assert.equal(doc.authorization_endpoint, `${PUBLIC_URL}/oauth/authorize`);
  assert.equal(doc.token_endpoint, `${PUBLIC_URL}/oauth/token`);
  assert.equal(doc.jwks_uri, `${PUBLIC_URL}/oauth/jwks.json`);
  assert.deepEqual(doc.response_types_supported, ['code']);
  assert.deepEqual(doc.grant_types_supported, ['authorization_code']);
  assert.deepEqual(doc.code_challenge_methods_supported, ['S256']);
  assert.deepEqual(doc.id_token_signing_alg_values_supported, ['ES256']);
  assert.deepEqual(doc.scopes_supported, ['openid', 'email', 'profile']);
  assert.deepEqual(doc.token_endpoint_auth_methods_supported, ['none']);
  assert.deepEqual(doc.claims_supported, [
    'sub',
    'iss',
    'aud',
    'exp',
    'iat',
    'byoid_trust',
    'byoid_factors',
    'byoid_points',
    'byoid_self_declared_human',
    'byoid_accounts',
    'email',
    'email_verified',
    'preferred_username',
    'name',
  ]);
  assert.equal(doc.byoid_trust.shared_details.claim, 'byoid_accounts');
  assert.equal(doc.byoid_trust.optional_declaration.text, HUMAN_DECLARATION);
  assert.equal(doc.byoid_trust.optional_declaration.verified, false);
  assert.equal(doc.byoid_trust.optional_declaration.points, 0);
  assert.equal(doc.byoid_trust.authorize_parameter, 'byoid_trust');
  assert.deepEqual(doc.byoid_trust.thresholds, [2, 4, 8, 16]);
  assert.equal(doc.byoid_trust.demo_links_count, false);

  const jwksRes = await fetch(`${ctx.app.baseUrl}/oauth/jwks.json`);
  assert.equal(jwksRes.status, 200);
  const jwks = await jwksRes.json();
  assert.equal(jwks.keys.length, 1);
  const jwk = jwks.keys[0];
  assert.equal(jwk.kty, 'EC');
  assert.equal(jwk.crv, 'P-256');
  assert.equal(jwk.kid, ctx.agent.kid);
  assert.equal(jwk.use, 'sig');
  assert.equal(jwk.alg, 'ES256');
  assert.equal(typeof jwk.x, 'string');
  assert.equal(typeof jwk.y, 'string');
  assert.equal('d' in jwk, false);
  assert.equal(jwk.x, ctx.agent.publicJwk.x);
});

test('the sample client registry loads and malformed registries are refused', async () => {
  const clients = await loadClients(path.join(ROOT, 'config/oauth-clients.json'));
  const sample = clients.find((client) => client.clientId === 'byoid-connect-demo');
  assert.ok(sample, 'sample client is registered');
  assert.equal(sample.name, 'BYOID Connect demo');
  assert.deepEqual(sample.redirectUris, ['http://127.0.0.1:4321/callback']);
  assert.throws(
    () => normalizeClients({ clients: [{ client_id: 'x', name: 'X', redirect_uris: [] }] }),
    /redirect_uris/,
  );
  assert.throws(
    () =>
      normalizeClients({
        clients: [{ client_id: 'x', name: 'X', redirect_uris: ['http://127.0.0.1/cb#fragment'] }],
      }),
    /fragment/,
  );
});

test('authorize serves the external-script connect page for a valid request', async (t) => {
  const ctx = await setup();
  t.after(() => ctx.app.close());
  const { params } = makeAuthorizeParams();

  const res = await fetch(`${ctx.app.baseUrl}/oauth/authorize?${params}`, { redirect: 'manual' });
  assert.equal(res.status, 200);
  assert.match(res.headers.get('content-type'), /text\/html/);
  assert.equal(res.headers.get('location'), null);
  assert.match(res.headers.get('content-security-policy'), /script-src 'self'/);
  assert.match(res.headers.get('content-security-policy'), /frame-ancestors 'none'/);
  const html = await res.text();
  assert.match(html, /Connect with BYOID/);
  assert.match(html, /<script type="module" src="\/connect\.js"><\/script>/);
  assert.equal(/<script(?![^>]*\bsrc=)[^>]*>[\s\S]*?<\/script>/i.test(html), false);

  const jsRes = await fetch(`${ctx.app.baseUrl}/connect.js`);
  assert.equal(jsRes.status, 200);
  assert.match(jsRes.headers.get('content-type'), /javascript/);
  const js = await jsRes.text();
  assert.match(js, /\/api\/oauth\/assess/);
  assert.match(js, /\/api\/oauth\/approve/);
  assert.match(js, /\/api\/oauth\/deny/);
  assert.match(js, /byoid\.wallet\.v1/);
  assert.match(js, /wallet-key/);
  assert.match(js, /signEs256/);
  assert.match(js, /canonicalize\(signed\)/);
  assert.match(js, /declaration: state\.data\.optionalDeclaration/);
  assert.match(js, /\.\.\.\(share\.length \? \{ share \} : \{\}\)/);
  assert.match(js, /signature, declared, disclosures/);

  const sharedRes = await fetch(`${ctx.app.baseUrl}/shared.js`);
  assert.equal(sharedRes.status, 200);
});

test('authorize refuses an unknown client without redirecting', async (t) => {
  const ctx = await setup();
  t.after(() => ctx.app.close());
  const { params } = makeAuthorizeParams({ client_id: 'unknown-client' });
  await expectAuthorizeRefused(ctx, params, /unknown client_id/);
});

test('authorize refuses a redirect URI that is not an exact registered match', async (t) => {
  const ctx = await setup();
  t.after(() => ctx.app.close());
  const { params } = makeAuthorizeParams({ redirect_uri: 'https://evil.example/callback' });
  const html = await expectAuthorizeRefused(ctx, params, /redirect_uri/);
  assert.equal(html.includes('evil.example'), false);

  const suffix = makeAuthorizeParams({ redirect_uri: `${REDIRECT_URI}/extra` });
  await expectAuthorizeRefused(ctx, suffix.params, /redirect_uri/);
});

test('authorize refuses a missing PKCE challenge', async (t) => {
  const ctx = await setup();
  t.after(() => ctx.app.close());
  const { params } = makeAuthorizeParams({ code_challenge: undefined });
  await expectAuthorizeRefused(ctx, params, /PKCE code_challenge is required/);
});

test('authorize refuses a PKCE method other than S256', async (t) => {
  const ctx = await setup();
  t.after(() => ctx.app.close());
  const { params } = makeAuthorizeParams({ code_challenge_method: 'plain' });
  await expectAuthorizeRefused(ctx, params, /S256/);
});

test('authorize refuses a response_type other than code', async (t) => {
  const ctx = await setup();
  t.after(() => ctx.app.close());
  const { params } = makeAuthorizeParams({ response_type: 'token' });
  await expectAuthorizeRefused(ctx, params, /unsupported_response_type/);
});

test('authorize refuses a byoid_trust value outside 0..4', async (t) => {
  const ctx = await setup();
  t.after(() => ctx.app.close());
  for (const value of ['5', '-1', 'abc', '1.5']) {
    const { params } = makeAuthorizeParams({ byoid_trust: value });
    await expectAuthorizeRefused(ctx, params, /byoid_trust must be an integer from 0 to 4/);
  }
  const { params } = makeAuthorizeParams({ byoid_trust: undefined });
  const res = await fetch(`${ctx.app.baseUrl}/oauth/authorize?${params}`, { redirect: 'manual' });
  assert.equal(res.status, 200, 'absent byoid_trust defaults to 0');
});

test('authorize refuses a missing state or an unsupported scope', async (t) => {
  const ctx = await setup();
  t.after(() => ctx.app.close());
  const noState = makeAuthorizeParams({ state: undefined });
  await expectAuthorizeRefused(ctx, noState.params, /state is required/);
  const badScope = makeAuthorizeParams({ scope: 'openid address' });
  await expectAuthorizeRefused(ctx, badScope.params, /invalid_scope/);
  const noOpenid = makeAuthorizeParams({ scope: 'email' });
  await expectAuthorizeRefused(ctx, noOpenid.params, /invalid_scope/);
});

test('assess returns the server-computed rating, counted factors and a signable consent', async (t) => {
  const ctx = await setup();
  t.after(() => ctx.app.close());
  const wallet = await buildWallet(ctx);

  const { data, body, verifier } = await assessWallet(ctx, wallet, {
    overrides: { byoid_trust: '1' },
  });
  assert.equal(data.did, wallet.identity.did);
  assert.equal(data.didAnchored, true);
  assert.equal(data.didDeactivated, false);
  assert.equal(data.client.clientId, CLIENT_ID);
  assert.equal(data.client.name, CLIENT_NAME);
  assert.equal(data.factorCount, 3);
  assert.equal(data.rating, 1);
  assert.equal(data.factors.length, 3);
  assert.equal(data.factors.filter((factor) => factor.type === 'rev').length, 1);
  assert.equal(data.guidance.requiredRating, 1);
  assert.equal(data.guidance.requirementMet, true);
  assert.equal(data.guidance.nextRating, 2);
  assert.equal(data.guidance.nextThreshold, 4);
  assert.equal(data.guidance.factorsNeeded, 1);
  assert.equal(data.ladder.length, 5);
  assert.equal(typeof data.consentId, 'string');
  assert.equal(data.consentId.length >= 40, true);
  assert.equal(data.consent.consentId, data.consentId);
  assert.equal(data.consent.type, 'byoid.oauth.consent');
  assert.equal(data.consent.did, wallet.identity.did);
  assert.equal(data.consent.clientId, CLIENT_ID);
  assert.equal(data.consent.redirectUri, REDIRECT_URI);
  assert.equal(data.consent.state, STATE);
  assert.equal(data.consent.rating, 1);
  assert.equal(data.consent.factorCount, 3);
  assert.equal(data.consent.requiredRating, 1);
  assert.equal(data.consent.codeChallenge, body.code_challenge);
  assert.equal(data.consent.codeChallenge, pkceChallenge(verifier));
  assert.equal(data.consent.codeChallengeMethod, 'S256');
  assert.equal(typeof data.consent.issuedAt, 'number');
  assert.equal(data.consent.expiresAt, data.consent.issuedAt + CONSENT_TTL_MS / 1000);
  assert.match(data.consentExpiresAt, /^\d{4}-\d{2}-\d{2}T/);
  assert.equal(Array.isArray(data.ignored), true);
});

test('demo links are ignored by assess and cannot satisfy a trust requirement', async (t) => {
  const ctx = await setup();
  t.after(() => ctx.app.close());
  const wallet = await buildWallet(ctx, {
    providers: [['google', 'demo-1'], ['github', 'demo-2']],
    demo: true,
    withRev: false,
  });

  const { data } = await assessWallet(ctx, wallet, { overrides: { byoid_trust: '1' } });
  assert.equal(data.factorCount, 0);
  assert.equal(data.rating, 0);
  assert.equal(data.factors.length, 0);
  assert.equal(data.ignored.length, 2);
  const demoEntries = data.ignored.filter((entry) => entry.reason === 'demo');
  assert.equal(demoEntries.length, 2);
  for (const entry of demoEntries) {
    assert.equal(entry.demo, true);
    assert.equal(entry.label, 'demo, not counted');
  }
  assert.equal(data.guidance.requirementMet, false);
  assert.equal(data.guidance.factorsNeededForRequirement, 2);
  assert.ok(data.guidance.suggestions.some((line) => /Demo provider links/.test(line)));

  const signature = await signConsent(wallet, data.consent);
  const res = await postJson(ctx.app.baseUrl, '/api/oauth/approve', {
    consentId: data.consentId,
    signature,
  });
  assert.equal(res.status, 403);
  const body = await res.json();
  assert.equal(body.error.code, 'trust-requirement-not-met');
});

test('assess validates the authorize request, DID, attestations and revAddress', async (t) => {
  const ctx = await setup();
  t.after(() => ctx.app.close());
  const wallet = await buildWallet(ctx);
  const { body } = buildAssessBody(wallet);

  let res = await postJson(ctx.app.baseUrl, '/api/oauth/assess', {
    ...body,
    redirect_uri: 'https://evil.example/callback',
  });
  assert.equal(res.status, 400);
  assert.equal((await res.json()).error.code, 'invalid_request');

  res = await postJson(ctx.app.baseUrl, '/api/oauth/assess', { ...body, did: 'not-a-did' });
  assert.equal(res.status, 400);
  assert.equal((await res.json()).error.code, 'invalid-did');

  res = await postJson(ctx.app.baseUrl, '/api/oauth/assess', { ...body, attestations: 'nope' });
  assert.equal(res.status, 400);
  assert.equal((await res.json()).error.code, 'invalid-attestations');

  res = await postJson(ctx.app.baseUrl, '/api/oauth/assess', { ...body, revAddress: 'bad address' });
  assert.equal(res.status, 400);
  assert.equal((await res.json()).error.code, 'invalid-rev-address');
});

test('approve verifies the DID-key consent signature and redirects with a one-time code', async (t) => {
  const ctx = await setup();
  t.after(() => ctx.app.close());
  const wallet = await buildWallet(ctx);
  const { data } = await assessWallet(ctx, wallet, { overrides: { byoid_trust: '1' } });
  const signature = await signConsent(wallet, data.consent);

  const res = await postJson(ctx.app.baseUrl, '/api/oauth/approve', {
    consentId: data.consentId,
    signature,
  });
  assert.equal(res.status, 200);
  const body = await res.json();
  const redirect = new URL(body.redirectTo);
  assert.equal(`${redirect.origin}${redirect.pathname}`, REDIRECT_URI);
  assert.equal(redirect.searchParams.get('state'), STATE);
  const code = redirect.searchParams.get('code');
  assert.equal(typeof code, 'string');
  assert.equal(code.length >= 40, true);
  assert.equal(redirect.searchParams.has('error'), false);

  const replay = await postJson(ctx.app.baseUrl, '/api/oauth/approve', {
    consentId: data.consentId,
    signature,
  });
  assert.equal(replay.status, 400);
  assert.equal((await replay.json()).error.code, 'consent-used');
});

test('approve refuses a signature from the wrong key or over a tampered consent', async (t) => {
  const ctx = await setup();
  t.after(() => ctx.app.close());
  const wallet = await buildWallet(ctx);

  const first = await assessWallet(ctx, wallet, { overrides: { byoid_trust: '1' } });
  const other = await makeIdentity(ctx.agent);
  const wrongKeySignature = b64url(
    await signEs256(other.privateKey, utf8(canonicalize(first.data.consent))),
  );
  let res = await postJson(ctx.app.baseUrl, '/api/oauth/approve', {
    consentId: first.data.consentId,
    signature: wrongKeySignature,
  });
  assert.equal(res.status, 400);
  assert.equal((await res.json()).error.code, 'invalid-signature');

  // A failed attempt consumes its consent; replaying it is refused even with the right signature.
  const goodSignature = await signConsent(wallet, first.data.consent);
  res = await postJson(ctx.app.baseUrl, '/api/oauth/approve', {
    consentId: first.data.consentId,
    signature: goodSignature,
  });
  assert.equal(res.status, 400);
  assert.equal((await res.json()).error.code, 'consent-used');

  const second = await assessWallet(ctx, wallet, { overrides: { byoid_trust: '1' } });
  const tampered = { ...second.data.consent, rating: 4, factorCount: 16, requiredRating: 0 };
  const tamperedSignature = await signConsent(wallet, tampered);
  res = await postJson(ctx.app.baseUrl, '/api/oauth/approve', {
    consentId: second.data.consentId,
    signature: tamperedSignature,
  });
  assert.equal(res.status, 400);
  assert.equal((await res.json()).error.code, 'invalid-signature');

  // A fresh consent approved with the real signature over the server object works.
  const third = await assessWallet(ctx, wallet, { overrides: { byoid_trust: '1' } });
  res = await postJson(ctx.app.baseUrl, '/api/oauth/approve', {
    consentId: third.data.consentId,
    signature: await signConsent(wallet, third.data.consent),
  });
  assert.equal(res.status, 200);
  const redirect = new URL((await res.json()).redirectTo);
  assert.equal(typeof redirect.searchParams.get('code'), 'string');
});

test('the human declaration is optional, signed when made, and reported as self-declared', async (t) => {
  const ctx = await setup();
  t.after(() => ctx.app.close());
  const wallet = await buildWallet(ctx);

  // The consent itself carries no declaration; the page is offered it separately.
  const first = await assessWallet(ctx, wallet, { overrides: { byoid_trust: '1' } });
  assert.equal('declaration' in first.data.consent, false);
  assert.equal(first.data.optionalDeclaration, HUMAN_DECLARATION);
  assert.equal(first.data.consent.v, 2);

  // declared: true with a signature over the plain consent is refused.
  let res = await postJson(ctx.app.baseUrl, '/api/oauth/approve', {
    consentId: first.data.consentId,
    signature: await signConsent(wallet, first.data.consent),
    declared: true,
  });
  assert.equal(res.status, 400);
  assert.equal((await res.json()).error.code, 'invalid-signature');

  // Signing the consent plus the declaration approves and adds the claim.
  const second = await assessWallet(ctx, wallet, { overrides: { byoid_trust: '1' } });
  res = await postJson(ctx.app.baseUrl, '/api/oauth/approve', {
    consentId: second.data.consentId,
    signature: await signConsent(wallet, { ...second.data.consent, declaration: HUMAN_DECLARATION }),
    declared: true,
  });
  const text = await res.text();
  assert.equal(res.status, 200, text);
  const code = new URL(JSON.parse(text).redirectTo).searchParams.get('code');
  const token = await tokenRequest(ctx, {
    grant_type: 'authorization_code',
    code,
    redirect_uri: REDIRECT_URI,
    client_id: CLIENT_ID,
    code_verifier: second.verifier,
  });
  assert.equal(token.status, 200, JSON.stringify(token.body));
  const verified = await jwsVerify(ctx.agent.publicJwk, token.body.id_token);
  assert.equal(verified.payload.byoid_self_declared_human, true);
  assert.equal(verified.payload.byoid_points, 3);
});

test('the person picks each detail to share, each email separately; only those reach the ID token', async (t) => {
  const ctx = await setup();
  t.after(() => ctx.app.close());
  const wallet = await buildWallet(ctx, {
    providers: [
      ['google', 'acct-1', 'alice', { email: 'alice@gmail.example', emailVerified: true, name: 'Alice A' }],
      ['github', 'acct-2', 'alice-gh', { email: 'alice@work.example', emailVerified: true }],
      ['facebook', 'acct-3', 'alice.fb', { email: 'alice@fb.example', emailVerified: false }],
    ],
  });
  const [google, github, facebook] = wallet.links;
  const disclose = (link, field, value) => ({
    provider: link.provider,
    subjectHash: link.subjectHash,
    attestation: link.attestation,
    attestationHash: link.attestationHash,
    field,
    value,
  });

  const approveWith = async (disclosures, { scope = 'openid', signedShare, sent } = {}) => {
    const assessed = await assessWallet(ctx, wallet, { overrides: { byoid_trust: '1', scope } });
    const share = signedShare ?? disclosures.map(({ provider, subjectHash, field, value }) => ({ provider, subjectHash, field, value }));
    const signed = share.length ? { ...assessed.data.consent, share } : assessed.data.consent;
    const res = await postJson(ctx.app.baseUrl, '/api/oauth/approve', {
      consentId: assessed.data.consentId,
      signature: await signConsent(wallet, signed),
      disclosures: sent ?? disclosures,
    });
    return { res, verifier: assessed.verifier, assessed: assessed.data };
  };
  const idTokenFor = async ({ res, verifier }) => {
    const text = await res.text();
    assert.equal(res.status, 200, text);
    const code = new URL(JSON.parse(text).redirectTo).searchParams.get('code');
    const token = await tokenRequest(ctx, {
      grant_type: 'authorization_code',
      code,
      redirect_uri: REDIRECT_URI,
      client_id: CLIENT_ID,
      code_verifier: verifier,
    });
    assert.equal(token.status, 200, JSON.stringify(token.body));
    return { payload: (await jwsVerify(ctx.agent.publicJwk, token.body.id_token)).payload, body: token.body };
  };

  // Nothing chosen: no account or standard claims.
  const none = await idTokenFor(await approveWith([]));
  assert.equal('byoid_accounts' in none.payload, false);
  assert.equal('email' in none.payload, false);

  // The scope tells the page what the app asked for.
  const asked = await approveWith([], { scope: 'openid email profile' });
  assert.deepEqual(asked.assessed.requestedDetails, ['email', 'handle', 'name']);
  const askedToken = await idTokenFor(asked);
  assert.equal(askedToken.body.scope, 'openid email profile');

  // Two emails from two logins are separate choices; the unverified one says so.
  const two = await idTokenFor(await approveWith(
    [
      disclose(facebook, 'email', 'alice@fb.example'),
      disclose(github, 'email', 'alice@work.example'),
      disclose(google, 'handle', 'alice'),
    ],
    { scope: 'openid email profile' },
  ));
  assert.deepEqual(two.payload.byoid_accounts, [
    { provider: 'facebook', email: 'alice@fb.example', email_verified: false },
    { provider: 'github', email: 'alice@work.example', email_verified: true },
    { provider: 'google', handle: 'alice' },
  ]);
  // The standard email claim prefers a verified address.
  assert.equal(two.payload.email, 'alice@work.example');
  assert.equal(two.payload.email_verified, true);
  assert.equal(two.payload.preferred_username, 'alice');
  assert.equal('name' in two.payload, false);

  // A detail swapped after signing is refused.
  let attempt = await approveWith([disclose(google, 'email', 'alice@gmail.example')], {
    sent: [disclose(github, 'email', 'alice@work.example')],
  });
  assert.equal(attempt.res.status, 400);
  assert.equal((await attempt.res.json()).error.code, 'invalid-signature');

  // A value the provider did not report is refused.
  attempt = await approveWith([disclose(google, 'email', 'mallory@evil.example')]);
  assert.equal(attempt.res.status, 400);
  assert.equal((await attempt.res.json()).error.code, 'disclosure-invalid');

  // Another DID's account is refused.
  const other = await buildWallet(ctx, { providers: [['google', 'acct-9', 'bob']], withRev: false });
  attempt = await approveWith([disclose(other.links[0], 'handle', 'bob')]);
  assert.equal(attempt.res.status, 400);
  assert.equal((await attempt.res.json()).error.code, 'disclosure-invalid');

  // Malformed disclosures are refused before the consent is touched.
  const assessed = await assessWallet(ctx, wallet);
  const res = await postJson(ctx.app.baseUrl, '/api/oauth/approve', {
    consentId: assessed.data.consentId,
    signature: 'x',
    disclosures: [{ field: 'password', value: 'x' }],
  });
  assert.equal(res.status, 400);
  assert.equal((await res.json()).error.code, 'invalid-disclosures');
});

test('approve refuses when the DID does not meet the required trust rating', async (t) => {
  const ctx = await setup();
  t.after(() => ctx.app.close());
  const wallet = await buildWallet(ctx);
  const { data } = await assessWallet(ctx, wallet, { overrides: { byoid_trust: '2' } });
  assert.equal(data.rating, 1);
  assert.equal(data.guidance.requirementMet, false);
  const signature = await signConsent(wallet, data.consent);
  const res = await postJson(ctx.app.baseUrl, '/api/oauth/approve', {
    consentId: data.consentId,
    signature,
  });
  assert.equal(res.status, 403);
  const body = await res.json();
  assert.equal(body.error.code, 'trust-requirement-not-met');
});

test('consent ids are short-lived and unknown ids are refused', async (t) => {
  const ctx = await setup();
  t.after(() => ctx.app.close());
  const wallet = await buildWallet(ctx);

  let res = await postJson(ctx.app.baseUrl, '/api/oauth/approve', {
    consentId: 'not-a-consent',
    signature: 'not-a-signature',
  });
  assert.equal(res.status, 400);
  assert.equal((await res.json()).error.code, 'invalid-consent');

  const { data } = await assessWallet(ctx, wallet, { overrides: { byoid_trust: '1' } });
  const signature = await signConsent(wallet, data.consent);
  ctx.clock.advance(CONSENT_TTL_MS + 1000);
  res = await postJson(ctx.app.baseUrl, '/api/oauth/approve', {
    consentId: data.consentId,
    signature,
  });
  assert.equal(res.status, 400);
  assert.equal((await res.json()).error.code, 'consent-expired');
});

test('approve refuses when the DID becomes invalid or deactivated after assess', async (t) => {
  const ctx = await setup();
  t.after(() => ctx.app.close());
  const wallet = await buildWallet(ctx);
  const original = wallet.resolution;

  let assessed = await assessWallet(ctx, wallet, { overrides: { byoid_trust: '1' } });
  let res = await postJson(ctx.app.baseUrl, '/api/oauth/approve', {
    consentId: assessed.data.consentId,
    signature: await signConsent(wallet, assessed.data.consent),
  });
  // Sanity: the consent is valid before we change the DID state.
  assert.equal(res.status, 200);

  ctx.resolutions.set(wallet.identity.did, original);
  assessed = await assessWallet(ctx, wallet, { overrides: { byoid_trust: '1' } });
  ctx.resolutions.set(wallet.identity.did, {
    ...original,
    status: { ...original.status, deactivated: true },
  });
  res = await postJson(ctx.app.baseUrl, '/api/oauth/approve', {
    consentId: assessed.data.consentId,
    signature: await signConsent(wallet, assessed.data.consent),
  });
  assert.equal(res.status, 400);
  assert.equal((await res.json()).error.code, 'did-not-resolved');

  ctx.resolutions.set(wallet.identity.did, original);
  assessed = await assessWallet(ctx, wallet, { overrides: { byoid_trust: '1' } });
  ctx.resolutions.set(wallet.identity.did, {
    ...original,
    status: { ...original.status, valid: false },
  });
  res = await postJson(ctx.app.baseUrl, '/api/oauth/approve', {
    consentId: assessed.data.consentId,
    signature: await signConsent(wallet, assessed.data.consent),
  });
  assert.equal(res.status, 400);
  assert.equal((await res.json()).error.code, 'did-not-resolved');

  ctx.resolutions.set(wallet.identity.did, original);
  assessed = await assessWallet(ctx, wallet, { overrides: { byoid_trust: '1' } });
  ctx.resolutions.delete(wallet.identity.did);
  res = await postJson(ctx.app.baseUrl, '/api/oauth/approve', {
    consentId: assessed.data.consentId,
    signature: await signConsent(wallet, assessed.data.consent),
  });
  assert.equal(res.status, 400);
  assert.equal((await res.json()).error.code, 'did-not-resolved');
});

test('OAuth JSON endpoints rate-limit per IP with retry-after', async (t) => {
  const ctx = await setup({ rateLimitMax: 2 });
  t.after(() => ctx.app.close());
  const wallet = await buildWallet(ctx);
  const { body } = buildAssessBody(wallet);
  const assess = () => postJson(ctx.app.baseUrl, '/api/oauth/assess', body);

  let res = await assess();
  assert.equal(res.status, 200);
  res = await assess();
  assert.equal(res.status, 200);
  res = await assess();
  assert.equal(res.status, 429);
  assert.equal(res.headers.get('cache-control'), 'no-store');
  assert.match(res.headers.get('retry-after'), /^\d+$/);
  let data = await res.json();
  assert.equal(data.error.code, 'rate-limited');
  assert.equal(typeof data.retryAfter, 'number');

  // approve and deny share the same OAuth limiter.
  res = await postJson(ctx.app.baseUrl, '/api/oauth/approve', {
    consentId: 'not-a-consent',
    signature: 'not-a-signature',
  });
  assert.equal(res.status, 429);
  assert.match(res.headers.get('retry-after'), /^\d+$/);
  res = await postJson(ctx.app.baseUrl, '/api/oauth/deny', { consentId: 'not-a-consent' });
  assert.equal(res.status, 429);
  data = await res.json();
  assert.equal(data.error.code, 'rate-limited');
});

test('token endpoint rate-limit returns temporarily_unavailable', async (t) => {
  const ctx = await setup({ tokenRateLimitMax: 1 });
  t.after(() => ctx.app.close());
  const wallet = await buildWallet(ctx);

  const first = await obtainCode(ctx, wallet, { overrides: { byoid_trust: '1' } });
  let result = await tokenRequest(ctx, first.form);
  assert.equal(result.status, 200);

  const second = await obtainCode(ctx, wallet, { overrides: { byoid_trust: '1' } });
  result = await tokenRequest(ctx, second.form);
  assert.equal(result.status, 429);
  assert.equal(result.body.error, 'temporarily_unavailable');
  assert.equal(result.headers.get('cache-control'), 'no-store');
  assert.match(result.headers.get('retry-after'), /^\d+$/);
});

test('the consent and code stores are capped and evict the oldest entries', async (t) => {
  const ctx = await setup({ maxConsents: 2, maxCodes: 1 });
  t.after(() => ctx.app.close());
  const wallet = await buildWallet(ctx);

  const first = await assessWallet(ctx, wallet, { overrides: { byoid_trust: '1' } });
  const second = await assessWallet(ctx, wallet, { overrides: { byoid_trust: '1' } });
  const third = await assessWallet(ctx, wallet, { overrides: { byoid_trust: '1' } });

  // maxConsents=2: the third assessment evicted the first consent.
  let res = await postJson(ctx.app.baseUrl, '/api/oauth/approve', {
    consentId: first.data.consentId,
    signature: await signConsent(wallet, first.data.consent),
  });
  assert.equal(res.status, 400);
  assert.equal((await res.json()).error.code, 'invalid-consent');

  res = await postJson(ctx.app.baseUrl, '/api/oauth/approve', {
    consentId: second.data.consentId,
    signature: await signConsent(wallet, second.data.consent),
  });
  assert.equal(res.status, 200);
  const secondCode = new URL((await res.json()).redirectTo).searchParams.get('code');

  res = await postJson(ctx.app.baseUrl, '/api/oauth/approve', {
    consentId: third.data.consentId,
    signature: await signConsent(wallet, third.data.consent),
  });
  assert.equal(res.status, 200);
  const thirdCode = new URL((await res.json()).redirectTo).searchParams.get('code');

  // maxCodes=1: the second approval evicted the first code.
  let token = await tokenRequest(ctx, {
    grant_type: 'authorization_code',
    code: secondCode,
    redirect_uri: REDIRECT_URI,
    client_id: CLIENT_ID,
    code_verifier: second.verifier,
  });
  assert.equal(token.status, 400);
  assert.equal(token.body.error, 'invalid_grant');

  token = await tokenRequest(ctx, {
    grant_type: 'authorization_code',
    code: thirdCode,
    redirect_uri: REDIRECT_URI,
    client_id: CLIENT_ID,
    code_verifier: third.verifier,
  });
  assert.equal(token.status, 200);
  assert.equal(typeof token.body.id_token, 'string');
});

test('token endpoint refuses a non-form content type and an unknown code', async (t) => {
  const ctx = await setup();
  t.after(() => ctx.app.close());

  const wrongType = await fetch(`${ctx.app.baseUrl}/oauth/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ grant_type: 'authorization_code', code: 'x' }),
  });
  assert.equal(wrongType.status, 400);
  assert.equal(wrongType.headers.get('cache-control'), 'no-store');
  const wrongBody = await wrongType.json();
  assert.equal(wrongBody.error, 'invalid_request');
  assert.match(wrongBody.error_description, /application\/x-www-form-urlencoded/);

  const unknown = await tokenRequest(ctx, {
    grant_type: 'authorization_code',
    code: 'not-a-real-code',
    redirect_uri: REDIRECT_URI,
    client_id: CLIENT_ID,
    code_verifier: randomBase64Url(48),
  });
  assert.equal(unknown.status, 400);
  assert.equal(unknown.body.error, 'invalid_grant');
});

test('the full code flow returns an ES256 ID token with the DID and trust rating', async (t) => {
  const ctx = await setup();
  t.after(() => ctx.app.close());
  const wallet = await buildWallet(ctx);
  const grant = await obtainCode(ctx, wallet, { overrides: { byoid_trust: '1' } });

  const result = await tokenRequest(ctx, grant.form);
  assert.equal(result.status, 200, JSON.stringify(result.body));
  assert.equal(result.headers.get('cache-control'), 'no-store');
  assert.equal(result.body.token_type, 'Bearer');
  assert.equal(result.body.expires_in, 3600);
  assert.equal(typeof result.body.access_token, 'string');
  assert.equal(result.body.access_token.length >= 40, true);
  assert.equal(result.body.scope, 'openid');
  const parts = result.body.id_token.split('.');
  assert.equal(parts.length, 3);

  const verified = await jwsVerify(ctx.agent.publicJwk, result.body.id_token);
  assert.equal(verified.ok, true);
  assert.equal(verified.header.alg, 'ES256');
  assert.equal(verified.header.kid, ctx.agent.kid);
  const payload = verified.payload;
  const issuedAt = Math.floor(ctx.clock.now() / 1000);
  assert.deepEqual(payload, {
    iss: PUBLIC_URL,
    sub: wallet.identity.did,
    aud: CLIENT_ID,
    iat: issuedAt,
    exp: issuedAt + 3600,
    byoid_trust: 1,
    byoid_factors: 3,
    byoid_points: 3,
  });
  assert.equal('byoid_self_declared_human' in payload, false);

  // The sample relying app verifies with the JWK served at /oauth/jwks.json.
  const jwks = await (await fetch(`${ctx.app.baseUrl}/oauth/jwks.json`)).json();
  const jwk = jwks.keys.find((key) => key.kid === verified.header.kid);
  assert.ok(jwk);
  const publicKey = await crypto.subtle.importKey(
    'jwk',
    { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y },
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['verify'],
  );
  const signatureOk = await crypto.subtle.verify(
    { name: 'ECDSA', hash: 'SHA-256' },
    publicKey,
    Buffer.from(parts[2], 'base64url'),
    utf8(`${parts[0]}.${parts[1]}`),
  );
  assert.equal(signatureOk, true);

  // The code is single-use.
  const replay = await tokenRequest(ctx, grant.form);
  assert.equal(replay.status, 400);
  assert.equal(replay.body.error, 'invalid_grant');
});

test('racing approvals and token exchanges have exactly one winner', async (t) => {
  const ctx = await setup();
  t.after(() => ctx.app.close());
  const wallet = await buildWallet(ctx);
  const { data, verifier } = await assessWallet(ctx, wallet, { overrides: { byoid_trust: '1' } });
  const signature = await signConsent(wallet, data.consent);

  const approvals = await Promise.all(
    [1, 2].map(() =>
      postJson(ctx.app.baseUrl, '/api/oauth/approve', {
        consentId: data.consentId,
        signature,
      }),
    ),
  );
  assert.deepEqual(approvals.map((res) => res.status).sort(), [200, 400]);
  const lost = approvals.find((res) => res.status === 400);
  assert.equal((await lost.json()).error.code, 'consent-used');
  const winner = approvals.find((res) => res.status === 200);
  const redirect = new URL((await winner.json()).redirectTo);
  const code = redirect.searchParams.get('code');
  assert.equal(typeof code, 'string');

  const form = {
    grant_type: 'authorization_code',
    code,
    redirect_uri: REDIRECT_URI,
    client_id: CLIENT_ID,
    code_verifier: verifier,
  };
  const exchanges = await Promise.all([1, 2].map(() => tokenRequest(ctx, form)));
  assert.deepEqual(exchanges.map((res) => res.status).sort(), [200, 400]);
  const refusedExchange = exchanges.find((res) => res.status === 400);
  assert.equal(refusedExchange.body.error, 'invalid_grant');
  const acceptedExchange = exchanges.find((res) => res.status === 200);
  assert.equal(typeof acceptedExchange.body.id_token, 'string');
});

test('token exchange refuses a wrong verifier, redirect, client, grant type and expired code', async (t) => {
  const ctx = await setup();
  t.after(() => ctx.app.close());
  const wallet = await buildWallet(ctx);

  let grant = await obtainCode(ctx, wallet);
  let result = await tokenRequest(ctx, {
    ...grant.form,
    code_verifier: randomBase64Url(48),
  });
  assert.equal(result.status, 400);
  assert.equal(result.body.error, 'invalid_grant');
  assert.equal(result.headers.get('cache-control'), 'no-store');
  // A failed PKCE check consumes the code.
  result = await tokenRequest(ctx, grant.form);
  assert.equal(result.status, 400);
  assert.equal(result.body.error, 'invalid_grant');

  grant = await obtainCode(ctx, wallet);
  result = await tokenRequest(ctx, { ...grant.form, redirect_uri: OTHER_REDIRECT });
  assert.equal(result.status, 400);
  assert.equal(result.body.error, 'invalid_grant');

  grant = await obtainCode(ctx, wallet);
  result = await tokenRequest(ctx, { ...grant.form, client_id: 'other-client' });
  assert.equal(result.status, 400);
  assert.equal(result.body.error, 'invalid_grant');

  grant = await obtainCode(ctx, wallet);
  result = await tokenRequest(ctx, { ...grant.form, client_id: 'unknown-client' });
  assert.equal(result.status, 400);
  assert.equal(result.body.error, 'invalid_client');

  grant = await obtainCode(ctx, wallet);
  result = await tokenRequest(ctx, { ...grant.form, grant_type: 'password' });
  assert.equal(result.status, 400);
  assert.equal(result.body.error, 'unsupported_grant_type');

  grant = await obtainCode(ctx, wallet);
  const missingVerifier = { ...grant.form };
  delete missingVerifier.code_verifier;
  result = await tokenRequest(ctx, missingVerifier);
  assert.equal(result.status, 400);
  assert.equal(result.body.error, 'invalid_request');

  grant = await obtainCode(ctx, wallet);
  ctx.clock.advance(120 * 1000 + 1);
  result = await tokenRequest(ctx, grant.form);
  assert.equal(result.status, 400);
  assert.equal(result.body.error, 'invalid_grant');
});

test('deny returns access_denied without a code and consumes the consent', async (t) => {
  const ctx = await setup();
  t.after(() => ctx.app.close());
  const wallet = await buildWallet(ctx);
  const { data } = await assessWallet(ctx, wallet, { overrides: { byoid_trust: '1' } });

  let res = await postJson(ctx.app.baseUrl, '/api/oauth/deny', { consentId: data.consentId });
  assert.equal(res.status, 200);
  const redirect = new URL((await res.json()).redirectTo);
  assert.equal(`${redirect.origin}${redirect.pathname}`, REDIRECT_URI);
  assert.equal(redirect.searchParams.get('error'), 'access_denied');
  assert.equal(redirect.searchParams.get('state'), STATE);
  assert.equal(redirect.searchParams.has('code'), false);

  const signature = await signConsent(wallet, data.consent);
  res = await postJson(ctx.app.baseUrl, '/api/oauth/approve', {
    consentId: data.consentId,
    signature,
  });
  assert.equal(res.status, 400);
  assert.equal((await res.json()).error.code, 'consent-used');

  res = await postJson(ctx.app.baseUrl, '/api/oauth/deny', { consentId: 'not-a-consent' });
  assert.equal(res.status, 400);
  assert.equal((await res.json()).error.code, 'invalid-consent');
});

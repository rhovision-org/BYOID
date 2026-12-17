// BYOID as an OAuth 2.0 / OpenID Connect identity provider (first increment).
//
// The relying app sends the person to GET /oauth/authorize with PKCE (S256) and
// an optional byoid_trust minimum rating. The connect page asks the server to
// assess the wallet's anchored factors, signs the server-issued consent object
// with the DID key, and receives a one-time authorization code on the
// registered redirect URI. The app exchanges the code (with its PKCE verifier)
// for an ES256 ID token that carries the DID and the trust rating.
//
// Security properties:
//   * client_id and redirect_uri are validated against the static registry;
//     errors are never redirected to an unvalidated URI;
//   * consent ids and authorization codes are random, single-use and
//     short-lived, and are bound to the request, the DID and the PKCE challenge;
//   * approval requires an ES256 signature by the DID private key over the
//     canonical consent object, verified against the public key in the
//     resolved DID log, so public evidence alone cannot mint a token for
//     somebody else's DID;
//   * authorization codes are marked used before the token is issued.

import fs from 'node:fs/promises';

import { HttpError } from './http.js';
import {
  jwsSign,
  pkceChallenge,
  randomBase64Url,
  safeEqual,
  sha256B64url,
  unb64url,
  utf8,
  verifyEs256,
} from './crypto.js';
import { canonicalize, isDid, isRevAddress, publicJwkOf, verifyCredential } from '../public/shared.js';
import { evaluateTrust, ratingLadder } from './trust.js';

export const CONSENT_TTL_MS = 10 * 60 * 1000;
export const CODE_TTL_MS = 120 * 1000;
export const ID_TOKEN_TTL_SECONDS = 3600;
export const SUPPORTED_SCOPES = Object.freeze(['openid']);
export const MAX_CONSENTS = 10_000;
export const MAX_CODES = 10_000;
export const MAX_SHARED_CREDENTIALS = 8;

// Account fields a shared credential may disclose, mapped to ID-token names.
const SHARED_ACCOUNT_FIELDS = Object.freeze([
  ['handle', 'handle'],
  ['email', 'email'],
  ['name', 'name'],
  ['emailVerified', 'email_verified'],
  ['verifiedAt', 'verified_at'],
]);

/** The digest that binds one shared credential into the signed consent. */
export async function credentialDigest(credential) {
  return sha256B64url(canonicalize(credential));
}

const CONSENT_TYPE = 'byoid.oauth.consent';
const CONSENT_VERSION = 2;

// An optional statement the person may sign along with the consent. Approval
// never requires it. When the person ticks it, the connect page signs
// { ...consent, declaration } and sends declared: true; the ID token then says
// byoid_self_declared_human: true, and omits the claim otherwise. It is not
// proof of personhood (a script holding the key can sign it too), so it adds 0
// points. It is a signed, attributable statement only. See docs/factors.md.
export const HUMAN_DECLARATION =
  'I am a human being, I am approving this myself, and this DID is mine.';
const PKCE_CHALLENGE_RE = /^[A-Za-z0-9_-]{43,128}$/;
const PKCE_VERIFIER_RE = /^[A-Za-z0-9\-._~]{43,128}$/;

/** Standard OAuth token-endpoint error, rendered as { error, error_description }. */
export class OAuthError extends Error {
  constructor(status, error, description, extra = {}) {
    super(description || error);
    this.name = 'OAuthError';
    this.status = status;
    this.error = error;
    this.description = description || error;
    this.extra = extra;
  }
}

function isAbsoluteHttpUri(value) {
  try {
    const url = new URL(value);
    return (url.protocol === 'http:' || url.protocol === 'https:') && !url.hash;
  } catch {
    return false;
  }
}

/**
 * Validate a client registry document ({ clients: [...] }) or an already
 * normalised client array. Returns frozen { clientId, name, redirectUris }.
 */
export function normalizeClients(document) {
  const raw = Array.isArray(document) ? document : document?.clients;
  if (!Array.isArray(raw)) {
    throw new Error('OAuth client registry must contain a "clients" array');
  }
  const clients = [];
  const seen = new Set();
  for (const [index, entry] of raw.entries()) {
    const clientId = typeof (entry?.client_id ?? entry?.clientId) === 'string'
      ? String(entry.client_id ?? entry.clientId).trim()
      : '';
    const name = typeof entry?.name === 'string' ? entry.name.trim() : '';
    const rawUris = entry?.redirect_uris ?? entry?.redirectUris;
    if (!clientId) throw new Error(`OAuth client ${index}: client_id is required`);
    if (!name) throw new Error(`OAuth client ${clientId}: name is required`);
    if (seen.has(clientId)) throw new Error(`OAuth client ${clientId}: duplicate client_id`);
    if (!Array.isArray(rawUris) || !rawUris.length) {
      throw new Error(`OAuth client ${clientId}: redirect_uris must list at least one redirect URI`);
    }
    const redirectUris = [];
    for (const uri of rawUris) {
      if (typeof uri !== 'string' || !isAbsoluteHttpUri(uri)) {
        throw new Error(`OAuth client ${clientId}: redirect URI must be an absolute http(s) URI without a fragment`);
      }
      if (!redirectUris.includes(uri)) redirectUris.push(uri);
    }
    seen.add(clientId);
    clients.push(Object.freeze({ clientId, name, redirectUris: Object.freeze(redirectUris) }));
  }
  return clients;
}

export async function loadClients(file) {
  let text;
  try {
    text = await fs.readFile(file, 'utf8');
  } catch (error) {
    throw new Error(`Cannot read OAuth client registry (${file}): ${error.message}`);
  }
  let document;
  try {
    document = JSON.parse(text);
  } catch (error) {
    throw new Error(`OAuth client registry (${file}) is not valid JSON: ${error.message}`);
  }
  return normalizeClients(document);
}

function readParam(params, name) {
  if (params instanceof URLSearchParams) return params.get(name);
  const value = params?.[name];
  if (value === undefined || value === null) return null;
  if (Array.isArray(value)) return value.length ? String(value[0]) : null;
  return typeof value === 'string' ? value : String(value);
}

function redirectWith(redirectUri, entries) {
  const url = new URL(redirectUri);
  for (const [key, value] of Object.entries(entries)) {
    if (value !== undefined && value !== null) url.searchParams.set(key, String(value));
  }
  return url.toString();
}

export function createOAuthProvider({
  agent,
  resolveDid,
  readRevCards = async () => [],
  clients,
  publicUrl,
  now = () => Date.now(),
  consentTtlMs = CONSENT_TTL_MS,
  codeTtlMs = CODE_TTL_MS,
  idTokenTtlSeconds = ID_TOKEN_TTL_SECONDS,
  maxBodyBytes = 64 * 1024,
  maxConsents = MAX_CONSENTS,
  maxCodes = MAX_CODES,
} = {}) {
  if (!agent?.publicJwk || !agent?.privateJwk || !agent?.kid) {
    throw new Error('OAuth provider requires a signing agent (privateJwk, publicJwk, kid)');
  }
  if (typeof resolveDid !== 'function') {
    throw new Error('OAuth provider requires a resolveDid(did) function');
  }
  const issuer = String(publicUrl || '').replace(/\/+$/, '');
  if (!issuer) throw new Error('OAuth provider requires publicUrl');

  const registry = new Map(normalizeClients(clients).map((client) => [client.clientId, client]));
  const consents = new Map();
  const codes = new Map();
  const consentCap = Number.isInteger(maxConsents) && maxConsents > 0 ? maxConsents : MAX_CONSENTS;
  const codeCap = Number.isInteger(maxCodes) && maxCodes > 0 ? maxCodes : MAX_CODES;

  function sweep(store, nowMs, minTtlMs) {
    for (const [key, record] of store) {
      if (nowMs > record.expiresAt + minTtlMs) store.delete(key);
    }
  }

  /** Bound an in-memory store by evicting its oldest entries (Map insertion order). */
  function capStore(store, max) {
    while (store.size >= max) {
      const oldest = store.keys().next().value;
      if (oldest === undefined) break;
      store.delete(oldest);
    }
  }

  const discoveryDocument = {
    issuer,
    authorization_endpoint: `${issuer}/oauth/authorize`,
    token_endpoint: `${issuer}/oauth/token`,
    jwks_uri: `${issuer}/oauth/jwks.json`,
    response_types_supported: ['code'],
    grant_types_supported: ['authorization_code'],
    code_challenge_methods_supported: ['S256'],
    id_token_signing_alg_values_supported: ['ES256'],
    scopes_supported: [...SUPPORTED_SCOPES],
    token_endpoint_auth_methods_supported: ['none'],
    claims_supported: [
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
    ],
    subject_types_supported: ['public'],
    byoid_trust: {
      authorize_parameter: 'byoid_trust',
      min_rating: 0,
      max_rating: 4,
      thresholds: [2, 4, 8, 16],
      id_token_claims: [
        'byoid_trust',
        'byoid_factors',
        'byoid_points',
        'byoid_self_declared_human',
        'byoid_accounts',
      ],
      shared_credentials: {
        chosen_by: 'person',
        default: 'none',
        max: MAX_SHARED_CREDENTIALS,
        claim: 'byoid_accounts',
      },
      thresholds_apply_to: 'points',
      optional_declaration: {
        text: HUMAN_DECLARATION,
        claim: 'byoid_self_declared_human',
        verified: false,
        points: 0,
      },
      demo_links_count: false,
    },
  };

  function discovery() {
    return structuredClone(discoveryDocument);
  }

  function jwks() {
    return {
      keys: [
        {
          ...publicJwkOf(agent.publicJwk),
          kid: agent.kid,
          use: 'sig',
          alg: 'ES256',
        },
      ],
    };
  }

  function validateAuthorize(params) {
    const fail = (code, message) => ({ ok: false, error: { code, message } });

    const responseType = readParam(params, 'response_type');
    if (!responseType) return fail('invalid_request', 'response_type=code is required');
    if (responseType !== 'code') {
      return fail('unsupported_response_type', 'only response_type=code is supported');
    }

    const clientId = readParam(params, 'client_id');
    if (!clientId) return fail('invalid_request', 'client_id is required');
    const client = registry.get(clientId);
    if (!client) return fail('invalid_client', 'unknown client_id');

    const redirectUri = readParam(params, 'redirect_uri');
    if (!redirectUri) return fail('invalid_request', 'redirect_uri is required');
    if (!client.redirectUris.includes(redirectUri)) {
      return fail(
        'invalid_request',
        'redirect_uri does not exactly match a redirect URI registered for this client',
      );
    }

    const state = readParam(params, 'state');
    if (!state) return fail('invalid_request', 'state is required');
    if (state.length > 512) return fail('invalid_request', 'state is too long');

    const codeChallenge = readParam(params, 'code_challenge');
    if (!codeChallenge) return fail('invalid_request', 'PKCE code_challenge is required');
    if (!PKCE_CHALLENGE_RE.test(codeChallenge)) {
      return fail('invalid_request', 'code_challenge must be a base64url S256 challenge');
    }

    const method = readParam(params, 'code_challenge_method');
    if (method !== 'S256') {
      return fail('invalid_request', 'code_challenge_method must be S256');
    }

    const rawScope = readParam(params, 'scope');
    let scope = 'openid';
    if (rawScope !== null && rawScope.trim() !== '') {
      const requested = rawScope.trim().split(/\s+/);
      if (requested.some((value) => !SUPPORTED_SCOPES.includes(value))) {
        return fail('invalid_scope', 'only the openid scope is supported');
      }
      scope = 'openid';
    }

    const rawTrust = readParam(params, 'byoid_trust');
    let requiredRating = 0;
    if (rawTrust !== null && rawTrust !== '') {
      if (!/^[0-4]$/.test(rawTrust)) {
        return fail('invalid_request', 'byoid_trust must be an integer from 0 to 4');
      }
      requiredRating = Number(rawTrust);
    }

    return {
      ok: true,
      request: {
        clientId: client.clientId,
        clientName: client.name,
        redirectUri,
        state,
        codeChallenge,
        codeChallengeMethod: 'S256',
        scope,
        requiredRating,
      },
    };
  }

  async function assess(body = {}) {
    const validation = validateAuthorize(body);
    if (!validation.ok) {
      throw new HttpError(400, validation.error.code, validation.error.message);
    }
    const request = validation.request;

    const did = typeof body.did === 'string' ? body.did.trim() : '';
    if (!isDid(did)) {
      throw new HttpError(400, 'invalid-did', 'a valid did:byoid identifier is required');
    }

    const attestations = body.attestations === undefined ? [] : body.attestations;
    if (
      !Array.isArray(attestations) ||
      attestations.length > 64 ||
      attestations.some((value) => typeof value !== 'string')
    ) {
      throw new HttpError(
        400,
        'invalid-attestations',
        'attestations must be an array of compact JWS strings (max 64)',
      );
    }

    let revAddress = null;
    if (body.revAddress !== undefined && body.revAddress !== null && body.revAddress !== '') {
      if (typeof body.revAddress !== 'string' || !isRevAddress(body.revAddress)) {
        throw new HttpError(400, 'invalid-rev-address', 'revAddress must be a valid REV address');
      }
      revAddress = body.revAddress.trim();
    }

    const resolution = await resolveDid(did);
    const revCards = revAddress ? await readRevCards(revAddress) : [];
    const assessment = await evaluateTrust({
      did,
      resolution,
      agent,
      attestations,
      revAddress,
      revCards,
      requiredRating: request.requiredRating,
      nowMs: now(),
    });

    const nowMs = now();
    sweep(consents, nowMs, consentTtlMs);
    sweep(codes, nowMs, codeTtlMs);

    const consentId = randomBase64Url(32);
    const issuedAt = Math.floor(nowMs / 1000);
    const expiresAt = Math.floor((nowMs + consentTtlMs) / 1000);
    const consent = {
      v: CONSENT_VERSION,
      type: CONSENT_TYPE,
      consentId,
      clientId: request.clientId,
      redirectUri: request.redirectUri,
      state: request.state,
      codeChallenge: request.codeChallenge,
      codeChallengeMethod: request.codeChallengeMethod,
      scope: request.scope,
      requiredRating: request.requiredRating,
      did,
      rating: assessment.rating,
      factorCount: assessment.factorCount,
      factorValue: assessment.factorValue,
      issuedAt,
      expiresAt,
    };
    capStore(consents, consentCap);
    consents.set(consentId, {
      consent,
      request,
      createdAt: nowMs,
      expiresAt: nowMs + consentTtlMs,
      used: false,
      rating: assessment.rating,
      factorCount: assessment.factorCount,
      factorValue: assessment.factorValue,
    });

    return {
      did,
      client: { clientId: request.clientId, name: request.clientName },
      request: {
        redirectUri: request.redirectUri,
        state: request.state,
        scope: request.scope,
        requiredRating: request.requiredRating,
      },
      didAnchored: assessment.didAnchored,
      didDeactivated: assessment.didDeactivated,
      factorCount: assessment.factorCount,
      factorValue: assessment.factorValue,
      rating: assessment.rating,
      ladder: assessment.ladder,
      factors: assessment.factors,
      ignored: assessment.ignored,
      revProof: assessment.revProof,
      guidance: assessment.guidance,
      consentId,
      consent,
      optionalDeclaration: HUMAN_DECLARATION,
      consentExpiresAt: new Date(nowMs + consentTtlMs).toISOString(),
    };
  }

  function loadConsent(consentId) {
    const nowMs = now();
    const record = consents.get(consentId);
    if (!record) {
      throw new HttpError(400, 'invalid-consent', 'unknown consent id; run the assessment again');
    }
    if (record.used) {
      throw new HttpError(400, 'consent-used', 'this consent was already used');
    }
    if (nowMs > record.expiresAt) {
      throw new HttpError(400, 'consent-expired', 'this consent expired; run the assessment again');
    }
    return record;
  }

  async function approve(body = {}) {
    const consentId = typeof body.consentId === 'string' ? body.consentId : '';
    if (!consentId) throw new HttpError(400, 'invalid-consent', 'consentId is required');
    const signature = typeof body.signature === 'string' ? body.signature : '';
    if (!signature) {
      throw new HttpError(
        400,
        'missing-signature',
        'a DID-key signature over the consent object is required',
      );
    }

    const shared = body.credentials === undefined ? [] : body.credentials;
    if (
      !Array.isArray(shared) ||
      shared.length > MAX_SHARED_CREDENTIALS ||
      shared.some((credential) => !credential || typeof credential !== 'object' || Array.isArray(credential))
    ) {
      throw new HttpError(
        400,
        'invalid-credentials',
        `credentials must be an array of at most ${MAX_SHARED_CREDENTIALS} credential objects`,
      );
    }

    const record = loadConsent(consentId);
    // Single use: consume synchronously before any await so two racing
    // approvals cannot both mint a code. A failed attempt burns the consent;
    // the connect page re-assesses to obtain a fresh one.
    record.used = true;
    const resolution = await resolveDid(record.consent.did);
    if (
      !resolution?.status?.valid ||
      resolution.status.deactivated ||
      resolution.did !== record.consent.did ||
      !resolution.publicKeyJwk
    ) {
      throw new HttpError(
        400,
        'did-not-resolved',
        'the DID log is not valid and anchored on this rholo node',
      );
    }

    let signatureBytes;
    try {
      signatureBytes = unb64url(signature);
    } catch {
      throw new HttpError(400, 'invalid-signature', 'the consent signature is not valid base64url');
    }
    // With declared: true the signature must cover the consent plus the
    // declaration text, so the claim is only ever issued for a signed statement.
    const declared = body.declared === true;
    // Shared credentials are bound by digest, so the signature covers exactly
    // what the person chose to share. With nothing shared the signed object is
    // the consent itself (plus the optional declaration).
    const share = [];
    for (const credential of shared) {
      share.push({ id: typeof credential.id === 'string' ? credential.id : null, digest: await credentialDigest(credential) });
    }
    const signed = {
      ...record.consent,
      ...(declared ? { declaration: HUMAN_DECLARATION } : {}),
      ...(share.length ? { share } : {}),
    };
    const consentBytes = utf8(canonicalize(signed));
    const verified = await verifyEs256(resolution.publicKeyJwk, consentBytes, signatureBytes);
    if (!verified) {
      throw new HttpError(
        400,
        'invalid-signature',
        'the consent signature does not verify with the DID public key',
      );
    }

    // Each shared credential must be issued by this DID and verify in full:
    // DID-key signature, not revoked, agent attestation, anchored link, and
    // every disclosed field matching its attested hash.
    const accounts = [];
    for (const credential of shared) {
      if (credential.issuer !== record.consent.did) {
        throw new HttpError(400, 'credential-invalid', 'a shared credential was issued by another DID');
      }
      const result = await verifyCredential({
        credential,
        resolution,
        agentPublicJwk: agent.publicJwk,
        agentKid: agent.kid,
        now: now(),
      });
      if (!result.ok) {
        throw new HttpError(
          400,
          'credential-invalid',
          `a shared credential did not verify: ${result.errors[0] || 'unknown reason'}. Remove it or issue it again in the BYOID wallet.`,
        );
      }
      const subjectAccounts = Array.isArray(credential.credentialSubject?.accounts)
        ? credential.credentialSubject.accounts
        : [credential.credentialSubject?.account];
      for (const [index, account] of subjectAccounts.entries()) {
        const entry = { provider: account.provider };
        for (const [field, claim] of SHARED_ACCOUNT_FIELDS) {
          if (account[field] !== undefined && account[field] !== null) entry[claim] = account[field];
        }
        if (result.claims[index]?.demo) entry.demo = true;
        accounts.push(entry);
      }
    }

    if (record.rating < record.request.requiredRating) {
      throw new HttpError(
        403,
        'trust-requirement-not-met',
        `this app requires rating ${record.request.requiredRating} and this DID has rating ${record.rating}`,
      );
    }

    const nowMs = now();
    sweep(codes, nowMs, codeTtlMs);
    const code = randomBase64Url(32);
    capStore(codes, codeCap);
    codes.set(code, {
      code,
      createdAt: nowMs,
      expiresAt: nowMs + codeTtlMs,
      used: false,
      clientId: record.request.clientId,
      redirectUri: record.request.redirectUri,
      codeChallenge: record.request.codeChallenge,
      codeChallengeMethod: record.request.codeChallengeMethod,
      scope: record.request.scope,
      did: record.consent.did,
      rating: record.rating,
      factorCount: record.factorCount,
      factorValue: record.factorValue,
      declared,
      accounts,
    });

    return {
      redirectTo: redirectWith(record.request.redirectUri, {
        code,
        state: record.request.state,
      }),
    };
  }

  async function deny(body = {}) {
    const consentId = typeof body.consentId === 'string' ? body.consentId : '';
    if (!consentId) throw new HttpError(400, 'invalid-consent', 'consentId is required');
    const record = loadConsent(consentId);
    record.used = true;
    return {
      redirectTo: redirectWith(record.request.redirectUri, {
        error: 'access_denied',
        state: record.request.state,
      }),
    };
  }

  async function token(form) {
    const get = (name) => {
      if (form instanceof URLSearchParams) return form.get(name);
      const value = form?.[name];
      if (value === undefined || value === null) return null;
      return Array.isArray(value) ? (value.length ? String(value[0]) : null) : String(value);
    };

    const grantType = get('grant_type');
    if (!grantType) throw new OAuthError(400, 'invalid_request', 'grant_type is required');
    if (grantType !== 'authorization_code') {
      throw new OAuthError(400, 'unsupported_grant_type', 'only grant_type=authorization_code is supported');
    }
    const clientId = get('client_id');
    if (!clientId) throw new OAuthError(400, 'invalid_request', 'client_id is required');
    const client = registry.get(clientId);
    if (!client) throw new OAuthError(400, 'invalid_client', 'unknown client_id');
    const redirectUri = get('redirect_uri');
    if (!redirectUri) throw new OAuthError(400, 'invalid_request', 'redirect_uri is required');
    const code = get('code');
    if (!code) throw new OAuthError(400, 'invalid_request', 'code is required');
    const codeVerifier = get('code_verifier');
    if (!codeVerifier) throw new OAuthError(400, 'invalid_request', 'code_verifier is required');

    const nowMs = now();
    const record = codes.get(code);
    if (!record) {
      throw new OAuthError(400, 'invalid_grant', 'authorization code is unknown or was already used');
    }
    if (record.used) {
      throw new OAuthError(400, 'invalid_grant', 'authorization code has already been used');
    }
    if (nowMs > record.expiresAt) {
      codes.delete(code);
      throw new OAuthError(400, 'invalid_grant', 'authorization code has expired');
    }

    // Consume the code before verifying or issuing anything: one winner only.
    record.used = true;

    if (record.clientId !== clientId) {
      throw new OAuthError(400, 'invalid_grant', 'authorization code was issued to a different client');
    }
    if (record.redirectUri !== redirectUri || !client.redirectUris.includes(redirectUri)) {
      throw new OAuthError(400, 'invalid_grant', 'redirect_uri does not match the authorization request');
    }
    if (record.codeChallengeMethod !== 'S256') {
      throw new OAuthError(400, 'invalid_grant', 'unsupported PKCE code_challenge_method');
    }
    if (!PKCE_VERIFIER_RE.test(codeVerifier)) {
      throw new OAuthError(400, 'invalid_grant', 'code_verifier is malformed');
    }
    if (!safeEqual(record.codeChallenge, pkceChallenge(codeVerifier))) {
      throw new OAuthError(400, 'invalid_grant', 'PKCE verification failed');
    }

    const issuedAt = Math.floor(nowMs / 1000);
    const claims = {
      iss: issuer,
      sub: record.did,
      aud: client.clientId,
      iat: issuedAt,
      exp: issuedAt + idTokenTtlSeconds,
      byoid_trust: record.rating,
      byoid_factors: record.factorCount,
      byoid_points: record.factorValue,
    };
    // Present only when the DID key signed HUMAN_DECLARATION with the consent.
    // Self-declared: not verified and worth 0 points.
    if (record.declared) claims.byoid_self_declared_human = true;
    // Only what the person ticked on the connect page, verified at approval.
    if (Array.isArray(record.accounts) && record.accounts.length) {
      claims.byoid_accounts = record.accounts;
    }
    const idToken = await jwsSign(agent.privateJwk, agent.kid, claims);
    const accessToken = randomBase64Url(32);

    return {
      token_type: 'Bearer',
      expires_in: idTokenTtlSeconds,
      access_token: accessToken,
      id_token: idToken,
      scope: record.scope || 'openid',
    };
  }

  return {
    issuer,
    maxBodyBytes,
    discovery,
    jwks,
    validateAuthorize,
    assess,
    approve,
    deny,
    token,
    // Exposed for tests and documentation only; not used by HTTP routes.
    ladder: ratingLadder,
  };
}

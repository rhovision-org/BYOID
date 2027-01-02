# Connect with BYOID: OAuth/OIDC identity provider

Status: **Implemented in source and tested** with the `node:test` suites
`test/trust.test.js` and `test/oauth-provider.test.js` (in-memory DID resolver
and agent key, real HTTP routes on an ephemeral loopback server). Not tested
end-to-end against a live rholo node or a browser wallet in CI; the sample app
is loopback-only and needs a running BYOID server plus a browser wallet.

This is the first increment of **Connect with BYOID**. BYOID acts as an
OAuth 2.0 / OpenID Connect identity provider for relying apps. An app sends the
person to BYOID with a required minimum trust rating; BYOID shows the person
their server-computed rating and counted factors, guides them on what is
missing, and on approval redirects back with a one-time code. The app exchanges
the code (PKCE) for a signed ID token containing the DID and the trust rating.

## Trust rating (server-computed, authoritative)

The rating is computed only on the server from the canonical anchored DID log.
Clients never compute it for an authorization decision.

The ladder counts **points**, not factors: each counted factor is worth
points by the rules in [factors.md](factors.md), and the rating comes from the
total.

| Rating | Points | Label |
| --- | --- | --- |
| 0 | 0–1 | Unrated |
| 1 | 2–3 | Starter |
| 2 | 4–7 | Established |
| 3 | 8–15 | Trusted |
| 4 | 16+ | Highly trusted |

Thresholds are 2, 4, 8 and 16 points. Factors available today:

1. **Verified linked public-provider account** — one factor per distinct
   `(provider, subjectHash)` pair in `resolution.links` from
   `anchors.resolve(did)`. A second account on the same provider counts;
   re-linking the same account does not. A link counts only when all of these
   hold:
   - the link event is in the canonical anchored DID chain (and the DID log is
     valid and not deactivated);
   - the wallet supplies the agent JWS attestation;
   - the attestation verifies with the current agent public key and `kid`
     (ES256, issuer `byoid:agent`);
   - `payload.sub === did`;
   - `payload.provider` and `payload.providerSubjectHash` match the link;
   - `sha256(attestation) === link.attestationHash`;
   - `payload.demo !== true`.

   It is worth 1 point, with two exceptions decided by the coarse signals the
   agent attests (`accountCreatedMonth`, `accountActivity`; today only GitHub
   reports them): an account under 30 days old is worth 0 and is listed under
   `ignored` with `reason: "account-too-new"` until it is old enough, and an
   account at least 2 years old with public activity (10+ public repos and
   followers combined) is worth 2. Age is measured from the end of the creation
   month, so it is never overstated.
2. **REV proof card** (1 point) — one factor when a card for this DID at
   `byoid:rev:<address>` verifies with `public/rev-proof.js` `verifyProofCard`
   against the resolved DID and the current agent key. A valid card counts once
   no matter how many provider proofs it lists. The DID log must be valid and
   anchored, and the card must name this chain, be signed by the DID key and the REV key and
   list at least one anchored provider proof.

**Demo evidence caveat.** Demo provider links (`payload.demo === true`) are
displayed as ignored with the label **"demo, not counted"** and never count
toward the rating. There is no conversion of demo evidence into real evidence.
Without live OAuth provider configuration (`docs/oauth.md`), every provider
link is demo evidence, so a fresh demo wallet has rating 0; a sample app asking
for rating 1 cannot be approved until real factors exist (for example a REV
proof card plus one live provider link, or two distinct live provider links).

No other factor types exist yet; `guidance.options` lists the planned ones
(passkeys, peer vouching, recovery guardians) with a value of "planned". MRE/risk scoring and credentials or
attestations as trust factors are future work; see the roadmap and issue #11.

`POST /api/oauth/assess` returns:

| Field | Meaning |
| --- | --- |
| `did` | The assessed `did:byoid` |
| `didAnchored`, `didDeactivated` | Whether the DID log resolved as valid/anchored and whether it is deactivated |
| `factorCount` | Number of counted factors |
| `factorValue` | Total points of the counted factors; the ladder applies to this |
| `rating` | Server-computed rating, 0–4 |
| `ladder` | `[{ rating, minFactors, maxFactors, label }]` for display |
| `factors` | Counted factors: provider `{ provider, subjectHash, attestationHash, linkedAt, eventId, label, value, valueBasis, accountCreatedMonth, accountActivity }` or REV `{ address, label, value, valueBasis }` |
| `ignored` | Uncounted links/evidence with `reason`, `demo` and a human `label`; demo links use `reason: "demo"`, `label: "demo, not counted"` |
| `revProof` | `{ address, counted, reason, cardsChecked }` for the supplied REV address |
| `guidance` | `{ requiredRating, requirementMet, nextRating, nextThreshold, factorsNeeded, factorsNeededForRequirement, suggestions[], options[] }`; `factorsNeeded*` are in points, and `options` is every factor kind the person can choose next with its value |
| `client` | `{ clientId, name }` from the registry |
| `request` | Normalised `{ redirectUri, state, scope, requiredRating }` |
| `consentId`, `consent`, `consentExpiresAt` | The single-use consent id, the canonical consent object the page signs, and its ISO expiry |

## Flow

```
 relying app                 browser / connect page                 BYOID server
     |                                  |                                  |
     |-- GET /oauth/authorize (PKCE S256, byoid_trust) -------------------->|
     |                                  |<--- validated connect.html ------|
     |                                  |-- read wallet (localStorage)     |
     |                                  |   + DID key (IndexedDB)          |
     |                                  |-- POST /api/oauth/assess ------->| resolve DID,
     |                                  |                                  | read REV cards,
     |                                  |<-- rating, factors, consent -----| compute rating
     |                                  |-- sign canonicalize(consent)     |
     |                                  |-- POST /api/oauth/approve ------>| verify DID-key
     |                                  |                                  | signature, mark
     |                                  |<-- redirectTo?code=&state= ------| consent used
     |<-- 302 /callback?code=...&state=... -------------------------------|
     |-- POST /oauth/token (code + code_verifier, form-urlencoded) ------>| S256 check, mark
     |<-- { id_token, access_token, token_type, expires_in } -------------| code used
     | verifies id_token via /oauth/jwks.json (ES256, iss, aud, exp)
```

If the person presses **Deny**, the page calls `POST /api/oauth/deny` and is
redirected to the registered redirect URI with `error=access_denied` and the
original `state`; no code is issued.

## Endpoints

All endpoints are served by the existing Node server (`src/server.js`, routes
in `src/oauth-routes.js`).

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/.well-known/openid-configuration` | OIDC discovery document |
| GET | `/.well-known/oauth-authorization-server` | Same discovery document |
| GET | `/oauth/jwks.json` | Agent public JWK: `{ keys: [{ kty, crv, x, y, kid, use: "sig", alg: "ES256" }] }` |
| GET | `/oauth/authorize` | Validates the request and serves `public/connect.html` |
| POST | `/api/oauth/assess` | JSON: computes rating and issues a consent |
| POST | `/api/oauth/approve` | JSON `{ consentId, signature }` → `{ redirectTo }` |
| POST | `/api/oauth/deny` | JSON `{ consentId }` → `{ redirectTo }` with `error=access_denied` |
| POST | `/oauth/token` | `application/x-www-form-urlencoded` token exchange |

Discovery is `issuer = PUBLIC_URL` and endpoints are under `PUBLIC_URL`.
`response_types_supported: ["code"]`, `grant_types_supported:
["authorization_code"]`, `code_challenge_methods_supported: ["S256"]`,
`id_token_signing_alg_values_supported: ["ES256"]`, `scopes_supported:
["openid","email","profile"]`, `token_endpoint_auth_methods_supported: ["none"]`,
`claims_supported: ["sub","iss","aud","exp","iat","byoid_trust","byoid_factors","byoid_points","byoid_self_declared_human","byoid_accounts","email","email_verified","preferred_username","name"]`. A
`byoid_trust` extension object documents the `byoid_trust` minimum-rating
parameter (0–4) and the 2/4/8/16 thresholds.

### `GET /oauth/authorize`

Query parameters:

| Parameter | Rule |
| --- | --- |
| `response_type` | Required; must be `code` |
| `client_id` | Required; must exist in the static client registry |
| `redirect_uri` | Required; must **exactly** match one of that client's registered redirect URIs |
| `state` | Required, non-empty, at most 512 characters |
| `code_challenge` | Required; base64url PKCE challenge (43–128 chars) |
| `code_challenge_method` | Required; must be `S256` |
| `scope` | Optional; `openid`, plus `email` and/or `profile` to ask for those details (the person still chooses). Must include `openid` |
| `byoid_trust` | Optional minimum rating, integer `0`–`4`; absent means `0` |

Invalid requests return HTTP 400 with a static same-origin HTML error page
(`renderAuthorizeErrorPage`, no script) and **never** a `Location` header, so
an unvalidated redirect URI is never used. Error codes include
`invalid_request`, `invalid_client`, `invalid_scope` and
`unsupported_response_type`.

Valid requests serve `public/connect.html` at the `/oauth/authorize` URL. The
page loads external same-origin modules only (`/connect.js`, `/shared.js`) and
runs under the existing CSP (`script-src 'self'`, no inline script). It:

- reads the wallet from `localStorage` key `byoid.wallet.v1`
  (`did`, `links[].attestation`, `revProof.address`);
- reads the DID private key (`CryptoKey`) from IndexedDB database `byoid-poc`,
  store `keys`, key `wallet-key`, and signs with `public/shared.js`
  `signEs256`;
- says so and links to BYOID home when no wallet is present;
- calls `POST /api/oauth/assess` with the authorize request plus `did`,
  `attestations` and `revAddress`;
- shows the app name, what is shared (DID, trust rating and factor count,
  plus any details the person ticks under "Choose what to share"),
  the rating ladder and current rating, counted factors, ignored demo links
  labelled "demo, not counted", guidance/what is missing, a re-check action,
  and an "Open BYOID wallet to add a factor" link;
- approves only when `guidance.requirementMet` is true and the local DID key is
  available; it signs `canonicalize(consent)` and posts the signature;
- on approval or denial navigates to the `redirectTo` returned by the server.

### Consent object (signed by the DID key)

`POST /api/oauth/assess` returns a server-generated consent object. The page
signs `utf8(canonicalize(consent))` with the DID P-256 private key and posts
`{ consentId, signature }` (base64url raw ES256 signature) to
`/api/oauth/approve`:

```json
{
  "v": 2,
  "type": "byoid.oauth.consent",
  "consentId": "<32 random bytes, base64url>",
  "clientId": "byoid-connect-demo",
  "redirectUri": "http://127.0.0.1:4321/callback",
  "state": "…",
  "codeChallenge": "…",
  "codeChallengeMethod": "S256",
  "scope": "openid",
  "requiredRating": 1,
  "did": "did:byoid:z…",
  "rating": 1,
  "factorCount": 3,
  "factorValue": 3,
  "issuedAt": 1767225600,
  "expiresAt": 1767226200
}
```

**The optional human declaration.** Assess also returns `optionalDeclaration`.
The connect page shows it as an unticked checkbox and Approve does not depend
on it. If the person ticks it, the page signs `{ ...consent, declaration }`
instead of the consent alone and posts `declared: true`; the server verifies
the signature over exactly that object, and the ID token then carries
`byoid_self_declared_human: true`. It is self-declared and unverified (a script
holding the key can sign it too) and adds no points. See
[factors.md](factors.md#the-i-am-human-declaration).

**Choosing what to share.** Beyond the DID and rating, the person decides what
the app learns, one detail at a time. The connect page lists every email,
username and name from the wallet's live linked accounts, one checkbox each, so
two email addresses from two logins are two separate choices. Demo links are
not offered.

- **What the app requested starts ticked.** An app asks with the standard
  scopes: `email` for an email address, `profile` for a username and name
  (assess returns them as `requestedDetails`). For each requested field the
  first verified value is ticked; any other values, such as a second email,
  start unticked. With scope `openid` alone nothing is ticked.
- **Unverified emails are labelled.** An email the provider did not mark
  verified (Facebook never does) shows "not verified by the provider" and is
  never ticked by default.

For the ticked details the page signs `{ ...consent, share }` (plus the
declaration if ticked), where `share` is `[{ provider, subjectHash, field, value }]`,
and posts `disclosures` (each also carrying the link's agent attestation and
its hash). The server (`src/disclosure.js`):

- rebuilds `share` from the disclosures, so a detail swapped after signing fails
  the signature check;
- requires, for each one, a valid agent attestation bound to this DID and
  account, a matching link anchored in the DID log, and the value hashing to
  the one the provider reported when the account was linked; otherwise it
  refuses with `disclosure-invalid`;
- puts the details, grouped by account, in `byoid_accounts`, for example
  `[{ "provider": "github", "email": "alice@work.example", "email_verified": true }, { "provider": "google", "handle": "alice" }]`,
  and fills the standard claims for the requested scopes: `email` and
  `email_verified` from the first verified shared email (else the first
  shared email), `preferred_username` from the first shared username, `name`
  from the first shared name. With nothing ticked none of these claims appear.

At most 16 details can be shared per approval. Emails today come only from
provider logins; separately certified claims, email first, are planned (see
[factors.md](factors.md#certified-claims)).

The server verifies the signature against the DID's resolved
`publicKeyJwk` (from the valid, anchored, non-deactivated DID log). A third
party who only sees public evidence (the DID document, anchored links,
attestations) cannot mint a token for somebody else's DID because it does not
hold the DID private key in the person's browser. The consent is bound to
client, redirect URI, state, PKCE challenge, DID and the assessed rating.
`POST /api/oauth/approve` consumes the consent synchronously before any await
or code creation, so two racing approvals cannot both mint a code and a failed
signature or requirement check burns the consent (the connect page re-checks
for a fresh one). Consent ids expire after 10 minutes and are single-use.

The rating is computed at **assess** time and frozen in the consent for its
lifetime (at most 10 minutes). `POST /api/oauth/approve` re-resolves the DID
and re-checks that the log is still valid and not deactivated, but it does
**not** re-run the rating or re-read REV proof cards; a card or agent-key
change between assess and approve is only seen after a re-check. Append-only
links limit how much can change in that window. Use **Re-check** on the
connect page (a fresh `POST /api/oauth/assess`) whenever the wallet changed.

### `POST /oauth/token`

Form fields (`application/x-www-form-urlencoded`):

| Field | Rule |
| --- | --- |
| `grant_type` | `authorization_code` |
| `code` | Random, single-use, valid for 120 seconds, bound to client, redirect URI, PKCE challenge, DID, rating and factor count |
| `redirect_uri` | Must match the authorization request and the client registry |
| `client_id` | Must match the client the code was issued to |
| `code_verifier` | PKCE verifier; `BASE64URL(SHA256(ASCII(code_verifier)))` must equal the stored `code_challenge` |

The code is marked used **before** verification completes, so one code has at
most one winner and a failed PKCE attempt burns it. Errors are standard
`{ "error": "invalid_grant", "error_description": "…" }` (or
`invalid_request`, `invalid_client`, `invalid_grant`,
`unsupported_grant_type`) with HTTP 400 and `Cache-Control: no-store`.

Success response (`Cache-Control: no-store`):

```json
{
  "token_type": "Bearer",
  "expires_in": 3600,
  "access_token": "<opaque random bearer token>",
  "id_token": "<compact ES256 JWS>",
  "scope": "openid"
}
```

`id_token` is signed ES256 by the BYOID agent key with `kid` in the header.
Claims:

| Claim | Value |
| --- | --- |
| `iss` | `PUBLIC_URL` |
| `sub` | The person's `did:byoid` |
| `aud` | `client_id` |
| `iat`, `exp` | Issued at / issued at + 3600 seconds |
| `byoid_trust` | Server-computed rating 0–4 |
| `byoid_factors` | Counted factor count |
| `byoid_points` | Total points of the counted factors (the rating is computed from this) |
| `byoid_self_declared_human` | Present and `true` only if the person chose to sign the optional declaration with the consent; self-declared, not verified, 0 points |
| `byoid_accounts` | Present only if the person ticked details to share: one entry per account with `provider` and only the ticked `email` (with `email_verified`), `handle` and `name`, verified at approval |
| `email`, `email_verified` | With scope `email` and a shared email: the first verified shared email, else the first shared email |
| `preferred_username`, `name` | With scope `profile` and a shared username or name: the first shared one |

`access_token` is an opaque random bearer token reserved for a future
protected-resource / userinfo endpoint; no resource endpoint consumes it in
this increment.

## Client registry

Static file `config/oauth-clients.json`; no dynamic registration in this
increment. Override the file with the `OAUTH_CLIENTS_FILE` environment variable
(for example to add a deployment-specific client or test redirect URI):

```json
{
  "clients": [
    {
      "client_id": "byoid-connect-demo",
      "name": "BYOID Connect demo",
      "redirect_uris": ["http://127.0.0.1:4321/callback"]
    }
  ]
}
```

Client ids and names are required and unique. Each client must list at least
one absolute `http(s)` redirect URI without a fragment. Redirect URIs are
matched by exact string equality; a trailing slash or extra query differs. A
malformed registry stops the server at startup with a clear error. The registry
contains no secrets.

## Sample relying app (`examples/connect-demo/`)

A dependency-free Node server + page demonstrating the flow. Run:

```bash
# terminal 1 — BYOID server (PUBLIC_URL defaults to http://localhost:3000)
npm start
# terminal 2 — sample app on http://127.0.0.1:4321
npm run example:connect
```

Open `http://127.0.0.1:4321`, pick a required trust rating (0–4, default 1)
and click **Connect with BYOID**. The sample generates `state` and a PKCE
verifier server-side, redirects to `/oauth/authorize`, validates `state` on
`/callback`, exchanges the code at `/oauth/token`, verifies the ID token
against `/oauth/jwks.json` (exact `header.kid` match with no fallback, ES256
signature, `iss`, `aud`, `exp`, `iat`, `byoid_trust` / `byoid_factors`), rejects
an ID token whose `byoid_trust` is below the rating the person requested, and
displays the DID, trust rating, requested minimum and factor count. It never
prints tokens or codes in its access log.

Environment variables: `PORT` (default `4321`), `BYOID_URL` (default
`http://localhost:3000`; must equal the BYOID `PUBLIC_URL`), `BYOID_CLIENT_ID`
(default `byoid-connect-demo`) and `BYOID_REDIRECT_URI` (default
`http://127.0.0.1:4321/callback`). If you change the port or redirect URI,
update `config/oauth-clients.json` (or point `OAUTH_CLIENTS_FILE` at a copy).

The sample app is loopback-only, not a production client, and does not persist
pending requests across restarts.

## Limits and abuse controls

- **Per-IP rate limits.** `POST /api/oauth/assess`, `/api/oauth/approve` and
  `/api/oauth/deny` share one `RateLimiter`; `POST /oauth/token` has its own.
  Each allows `OAUTH_RATE_LIMIT` requests per minute per client IP (default
  60). The JSON routes answer HTTP 429 with
  `{ "error": { "code": "rate-limited", "message": … }, "retryAfter": n }`
  and a `Retry-After` header. `/oauth/token` answers HTTP 429 with
  `{ "error": "temporarily_unavailable", "error_description": … }`, a
  `Retry-After` header and `Cache-Control: no-store`. In the documented nginx
  deployment (`deploy/nginx/byoid.rhobot.net.conf`) the proxy connects from
  loopback, and `X-Forwarded-For` is not trusted, so the limiter sees the proxy
  address: behind that proxy the limit behaves as one shared bucket for all
  clients. Size `OAUTH_RATE_LIMIT` for the deployment; trusted-proxy client IP
  handling is a later change.
- **Bounded in-memory stores.** Consents and authorization codes are capped at
  10,000 entries each (`MAX_CONSENTS`, `MAX_CODES`). Entries past twice their
  TTL are swept first, then the oldest entry is evicted, so repeated
  assessments cannot grow memory without bound. Eviction only invalidates the
  evicted consent/code; the page re-checks or the client restarts the flow.

## Tests and honest limits

```bash
npm test
```

`npm test` runs 66 tests: 31 existing tests, 9 in `test/trust.test.js` and 26
in `test/oauth-provider.test.js`.

- `test/trust.test.js` — rating thresholds at 2/4/8/16 and below 2; distinct
  accounts; second account on the same provider; re-link not double counting;
  demo attestations ignored ("demo, not counted"); attestation matching and
  failure modes (including links committing to another DID's, another
  provider's or another subject's valid attestation, reported as
  `attestation-mismatch`); REV card counted once, invalid/non-matching/
  unanchored cards not counted; guidance fields.
- `test/oauth-provider.test.js` — discovery/JWKS shape; client registry
  validation; authorize refusals (unknown client, bad redirect, missing PKCE,
  bad method, bad response type, bad trust, missing state, unsupported scope);
  assess rating/factors/consent; demo links ignored end-to-end; consent
  signature verification (wrong key and tampered consent refused); trust
  requirement refusal; approve refused when the DID becomes invalid or
  deactivated after assess; consent expiry and single use; full code flow with
  ID-token claims and signature verified from the served JWKS; wrong
  verifier/redirect/client/grant/expiry refused; code replay refused; token
  content-type and unknown-code refusals; OAuth JSON and token rate-limit 429
  paths; consent/code store cap eviction; deny returns `access_denied` without
  a code; racing approvals and token exchanges have exactly one winner.

Not covered / known debt:

- No browser automation or live rholo end-to-end test in CI; the suites inject
  an in-memory DID resolver, REV card reader, frozen clock and fresh agent key.
  The same route registration is mounted by `src/server.js` and exercised by
  the tests, and a local smoke test of `/oauth/authorize`, discovery, JWKS and
  the sample app was run manually during development.
- The existing BYOID wallet UI stores one link per provider, so although the
  provider counts distinct accounts on the same provider, the current demo
  wallet does not create a second link for the same provider. Trust rules are
  enforced server-side and tested directly.
- Consents and codes are in-memory per server process (capped at 10,000 each);
  a restart drops pending consents and codes (they are short-lived).
- The rating is computed at assess time and frozen for the consent lifetime;
  approve re-checks DID validity/deactivation but does not re-run the rating or
  re-read REV cards (see the consent section above).
- OIDC `nonce` is not supported: a relying app that sends `nonce` gets no
  `nonce` claim back. Use `state` + PKCE for request binding; accepting and
  echoing a `nonce` (authorize parameter, consent binding, id_token claim) is
  future work.
- No dynamic client registration, no userinfo or protected-resource endpoint,
  no refresh tokens.
- Demo provider links never count; live provider verification requires live
  OAuth provider configuration (`docs/oauth.md`) and is not claimed here.

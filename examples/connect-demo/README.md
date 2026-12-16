# BYOID Connect demo (sample relying app)

A dependency-free Node server and page that connect to BYOID as an OAuth/OIDC
identity provider. It asks for a minimum trust rating, sends the person to
BYOID, exchanges the one-time code with PKCE, verifies the ES256 ID token
against BYOID's JWKS, and displays the DID, trust rating and factor count.

## Run

From the repository root:

```bash
# terminal 1 — BYOID server (http://localhost:3000 unless .env says otherwise)
npm start
# terminal 2 — this sample app on http://127.0.0.1:4321
npm run example:connect
```

Open <http://127.0.0.1:4321>.

The sample uses client id `byoid-connect-demo` and redirect URI
`http://127.0.0.1:4321/callback`, which are registered in
[`config/oauth-clients.json`](../../config/oauth-clients.json). The redirect URI
must match exactly; if you change the port or redirect URI, update
`config/oauth-clients.json` (or copy it and set `OAUTH_CLIENTS_FILE` for the
BYOID server).

## Try the flow

1. Open the BYOID app at `BYOID_URL` (default `http://localhost:3000`), create a
   DID identity, anchor it on rholo and link accounts (`docs/oauth.md` covers
   live provider configuration).
2. Optionally publish a REV proof card in the BYOID Chain tab (one trust
   factor).
3. On the sample app, pick a required minimum trust rating (0–4, default 1) and
   click **Connect with BYOID**.
4. BYOID shows your rating, counted factors and guidance. Approve to share your
   DID, trust rating and factor count.
5. The sample callback validates `state`, exchanges the code at `/oauth/token`,
   verifies the ID token against `/oauth/jwks.json`, and shows the DID, trust
   rating and factor count.

Demo provider links (`payload.demo === true`) are shown by BYOID but never
count, so with only demo links the rating is 0 and a required rating of 1
cannot be approved. That is intentional evidence that demo links are excluded.
To reach rating 1 you need two distinct real factors (for example two live
provider accounts, or one live provider account plus a REV proof card). Rating
thresholds are 2, 4, 8 and 16 factors for ratings 1, 2, 3 and 4.

## Environment

| Variable | Default | Notes |
| --- | --- | --- |
| `PORT` | `4321` | Loopback port for this sample |
| `HOST` | `127.0.0.1` | Keep on loopback |
| `BYOID_URL` | `http://localhost:3000` | Must equal the BYOID server's `PUBLIC_URL`; also the expected `iss` |
| `BYOID_CLIENT_ID` | `byoid-connect-demo` | Must be in the client registry |
| `BYOID_REDIRECT_URI` | `http://127.0.0.1:4321/callback` | Must exactly match a registered redirect URI |

## What it verifies

- The callback `state` matches a pending request (single-use, 10 minute TTL).
- `/oauth/token` accepts the code with the PKCE `code_verifier` and returns an
  `id_token`.
- The ID token is a compact JWS with `alg: ES256`; its `header.kid` must be
  present and match a P-256 JWK in `/oauth/jwks.json` exactly (no `keys[0]`
  fallback), and the signature verifies with WebCrypto.
- `iss` equals `BYOID_URL`, `aud` equals the client id, `exp` is in the future,
  and `iat` is not in the future.
- `sub` is a `did:byoid:` identifier, `byoid_trust` is an integer 0–4, and
  `byoid_factors` is a non-negative integer.
- `byoid_trust` is at least the minimum rating selected on the home page; an
  ID token below the requested rating is rejected and the page says so.

This is a loopback demo, not a production client. It keeps pending requests in
memory and does not display or use the opaque `access_token` (there is no
protected-resource endpoint yet).

// BYOID Connect demo — a dependency-free sample relying app.
//
// 1. GET / renders a page with a "Connect with BYOID" button and a selectable
//    required trust rating (0..4, default 1).
// 2. GET /start generates state + PKCE (S256) and redirects to
//    BYOID_URL/oauth/authorize with byoid_trust=<rating>.
// 3. GET /callback validates state, exchanges the code at /oauth/token with
//    the PKCE verifier, and verifies the returned ES256 ID token against
//    /oauth/jwks.json (signature with an exact kid match, iss, aud, exp,
//    byoid_trust >= the requested minimum, byoid_factors).
//
// The client id / redirect URI here match config/oauth-clients.json in the
// BYOID repository. Run with: npm run example:connect

import http from 'node:http';
import { createHash, randomBytes } from 'node:crypto';

const PORT = Number(process.env.PORT || 4321);
const HOST = process.env.HOST || '127.0.0.1';
const BYOID_URL = (process.env.BYOID_URL || 'http://localhost:3000').replace(/\/+$/, '');
const CLIENT_ID = process.env.BYOID_CLIENT_ID || 'byoid-connect-demo';
const REDIRECT_URI = process.env.BYOID_REDIRECT_URI || `http://127.0.0.1:${PORT}/callback`;
const PENDING_TTL_MS = 10 * 60 * 1000;

/** state -> { verifier, trust, createdAt }. Single-use in-memory store. */
const pending = new Map();

const randomToken = (bytes) => randomBytes(bytes).toString('base64url');
const pkceChallenge = (verifier) => createHash('sha256').update(verifier).digest('base64url');

function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, (ch) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;',
  }[ch]));
}

function page(title, body) {
  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>${esc(title)} — BYOID Connect demo</title>
    <style>
      :root { color-scheme: light; --ink: #19211b; --muted: #6b756c; --line: #e3ded1; --surface: #fffdf8; --accent: #4d3df0; --soft: #ece9ff; }
      * { box-sizing: border-box; }
      body { margin: 0; font: 15px/1.55 ui-sans-serif, -apple-system, "Segoe UI", Roboto, Arial, sans-serif; color: var(--ink);
             background: radial-gradient(900px 420px at 10% -10%, rgba(77,61,240,.12), transparent 60%),
                         radial-gradient(800px 420px at 100% 0%, rgba(14,138,116,.12), transparent 60%), #f4f1e9; min-height: 100vh; }
      header { border-bottom: 1px solid var(--line); background: rgba(247,244,237,.8); }
      .wrap { max-width: 720px; margin: 0 auto; padding: 0 22px; }
      header .wrap { padding-top: 14px; padding-bottom: 14px; display: flex; justify-content: space-between; align-items: center; gap: 12px; }
      .brand strong { letter-spacing: .01em; }
      .pill { font-size: .72rem; font-weight: 650; padding: 5px 10px; border-radius: 999px; background: #f2eee3; border: 1px solid var(--line); color: var(--muted); }
      main { padding-top: 34px; padding-bottom: 70px; }
      .card { background: var(--surface); border: 1px solid var(--line); border-radius: 18px; padding: 26px; box-shadow: 0 2px 4px rgba(30,35,28,.04), 0 18px 40px -18px rgba(30,35,28,.22); }
      .eyebrow { margin: 0 0 6px; color: var(--muted); font-size: .72rem; font-weight: 700; letter-spacing: .12em; text-transform: uppercase; }
      h1 { font-family: Georgia, "Times New Roman", serif; font-weight: 500; font-size: 1.9rem; line-height: 1.15; margin: 0 0 10px; }
      p { margin-top: 0; }
      .lede { color: var(--muted); font-size: .9rem; }
      form { display: flex; flex-direction: column; gap: 12px; margin-top: 20px; }
      label { font-size: .78rem; font-weight: 650; color: var(--muted); }
      select { font: inherit; padding: 10px 12px; border-radius: 10px; border: 1px solid var(--line); background: #fff; max-width: 340px; }
      .btn { appearance: none; border: 0; border-radius: 11px; padding: 11px 16px; font: inherit; font-weight: 680; cursor: pointer;
             background: var(--accent); color: #fff; text-decoration: none; display: inline-flex; align-items: center; justify-content: center; gap: 8px; }
      .btn.secondary { background: #fffdf8; color: var(--ink); border: 1px solid #d2cbbb; }
      .btn-row { display: flex; flex-wrap: wrap; gap: 10px; margin-top: 18px; }
      dl { display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: 8px 16px; margin: 18px 0 0; }
      dt { color: var(--muted); font-size: .8rem; }
      dd { margin: 0; word-break: break-all; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: .82rem; }
      .rating { font-family: Georgia, "Times New Roman", serif; font-size: 2.2rem; line-height: 1; margin: 6px 0 2px; }
      .callout { border-radius: 10px; padding: 10px 12px; font-size: .82rem; line-height: 1.5; margin: 14px 0; }
      .callout.ok { background: #e1f3e8; border: 1px solid #bfe2cd; color: #136f45; }
      .callout.bad { background: #fbe6e3; border: 1px solid #ecc5bf; color: #b0392f; }
      .small { font-size: .78rem; color: var(--muted); }
    </style>
  </head>
  <body>
    <header><div class="wrap"><span class="brand"><strong>BYOID Connect demo</strong></span><span class="pill">sample relying app</span></div></header>
    <main class="wrap">${body}</main>
  </body>
</html>`;
}

function homePage() {
  const options = [0, 1, 2, 3, 4]
    .map((rating) => `<option value="${rating}"${rating === 1 ? ' selected' : ''}>${rating} — ${
      ['unrated or higher', 'starter', 'established', 'trusted', 'highly trusted'][rating]
    }</option>`)
    .join('');
  return page(
    'Connect with BYOID',
    `<div class="card">
      <p class="eyebrow">Sample relying app</p>
      <h1>Connect with BYOID</h1>
      <p class="lede">
        This tiny demo app asks BYOID to verify a minimum trust rating. On approval it receives a
        one-time code, exchanges it for a signed ID token, verifies the ES256 signature against
        BYOID's <code>/oauth/jwks.json</code>, and shows the DID, trust rating and factor count.
      </p>
      <form method="get" action="/start">
        <label for="trust">Required minimum trust rating</label>
        <select id="trust" name="trust">${options}</select>
        <div class="btn-row">
          <button class="btn" type="submit">Connect with BYOID</button>
        </div>
      </form>
      <p class="small" style="margin-top:18px">
        BYOID trusted issuer: <code>${esc(BYOID_URL)}</code><br />
        client_id <code>${esc(CLIENT_ID)}</code> · redirect_uri <code>${esc(REDIRECT_URI)}</code>
      </p>
    </div>`,
  );
}

function errorPage(message) {
  return page(
    'Connection failed',
    `<div class="card">
      <p class="eyebrow">BYOID Connect demo</p>
      <h1>Connection not completed</h1>
      <div class="callout bad">${esc(message)}</div>
      <div class="btn-row"><a class="btn" href="/">Start again</a></div>
    </div>`,
  );
}

function resultPage(payload, requiredRating) {
  const expires = new Date(payload.exp * 1000).toISOString();
  const issued = new Date(payload.iat * 1000).toISOString();
  return page(
    'Connected with BYOID',
    `<div class="card">
      <p class="eyebrow">BYOID Connect demo</p>
      <h1>Connected with BYOID</h1>
      <div class="callout ok">
        <strong>ID token verified.</strong> ES256 signature checked against <code>/oauth/jwks.json</code>;
        issuer, audience and expiry are valid.
      </div>
      <p class="small">Trust rating</p>
      <div class="rating">${esc(payload.byoid_trust)} <span class="small">/ 4</span></div>
      <p class="small">Counted factors: <strong>${esc(payload.byoid_factors)}</strong></p>
      <dl>
        <dt>DID (sub)</dt><dd>${esc(payload.sub)}</dd>
        <dt>Trust rating (byoid_trust)</dt><dd>${esc(payload.byoid_trust)}</dd>
        <dt>Requested minimum</dt><dd>${esc(requiredRating)}</dd>
        <dt>Factor count (byoid_factors)</dt><dd>${esc(payload.byoid_factors)}</dd>
        <dt>Points (byoid_points)</dt><dd>${esc(payload.byoid_points ?? payload.byoid_factors)}</dd>
        <dt>Self-declared human, unverified (byoid_self_declared_human)</dt><dd>${esc(payload.byoid_self_declared_human === true ? 'yes' : 'not declared')}</dd>
        <dt>Accounts the person chose to share (byoid_accounts)</dt><dd>${
          Array.isArray(payload.byoid_accounts) && payload.byoid_accounts.length
            ? payload.byoid_accounts.map((account) => esc(Object.entries(account).map(([k, v]) => `${k}: ${v}`).join(', '))).join('<br>')
            : 'none shared'
        }</dd>
        <dt>Issuer (iss)</dt><dd>${esc(payload.iss)}</dd>
        <dt>Audience (aud)</dt><dd>${esc(payload.aud)}</dd>
        <dt>Issued (iat)</dt><dd>${esc(issued)}</dd>
        <dt>Expires (exp)</dt><dd>${esc(expires)}</dd>
      </dl>
      <div class="btn-row"><a class="btn secondary" href="/">Connect another app</a></div>
    </div>`,
  );
}

function sendHtml(res, status, html) {
  const payload = String(html);
  res.writeHead(status, {
    'content-type': 'text/html; charset=utf-8',
    'content-length': Buffer.byteLength(payload),
    'cache-control': 'no-store',
  });
  res.end(payload);
}

function redirect(res, location) {
  res.writeHead(302, { location, 'cache-control': 'no-store' });
  res.end();
}

function handleStart(url, res) {
  const trust = url.searchParams.get('trust') ?? '1';
  if (!/^[0-4]$/.test(trust)) {
    sendHtml(res, 400, errorPage('The required trust rating must be an integer from 0 to 4.'));
    return;
  }
  const now = Date.now();
  for (const [state, record] of pending) {
    if (now - record.createdAt > PENDING_TTL_MS) pending.delete(state);
  }
  const state = randomToken(32);
  const verifier = randomToken(48);
  pending.set(state, { verifier, trust: Number(trust), createdAt: now });
  const params = new URLSearchParams({
    response_type: 'code',
    client_id: CLIENT_ID,
    redirect_uri: REDIRECT_URI,
    state,
    code_challenge: pkceChallenge(verifier),
    code_challenge_method: 'S256',
    scope: 'openid',
    byoid_trust: trust,
  });
  redirect(res, `${BYOID_URL}/oauth/authorize?${params.toString()}`);
}

async function verifyIdToken(idToken, { requiredRating = 0 } = {}) {
  const parts = String(idToken).split('.');
  if (parts.length !== 3) throw new Error('not a compact JWS');
  const header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
  const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
  const signature = Buffer.from(parts[2], 'base64url');
  if (header.alg !== 'ES256') throw new Error('unexpected signing algorithm');
  if (typeof header.kid !== 'string' || !header.kid) {
    throw new Error('ID token header has no kid');
  }

  const jwksResponse = await fetch(`${BYOID_URL}/oauth/jwks.json`);
  if (!jwksResponse.ok) throw new Error(`JWKS fetch failed (HTTP ${jwksResponse.status})`);
  const jwks = await jwksResponse.json();
  const keys = Array.isArray(jwks.keys) ? jwks.keys : [];
  const jwk = keys.find((key) => key.kid === header.kid);
  if (!jwk || jwk.kty !== 'EC' || jwk.crv !== 'P-256') {
    throw new Error(`no matching P-256 JWK in /oauth/jwks.json for kid ${header.kid}`);
  }
  if (jwk.alg && jwk.alg !== 'ES256') throw new Error('JWK algorithm is not ES256');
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
    signature,
    Buffer.from(`${parts[0]}.${parts[1]}`),
  );
  if (!signatureOk) throw new Error('ES256 signature did not verify against /oauth/jwks.json');

  const now = Math.floor(Date.now() / 1000);
  if (payload.iss !== BYOID_URL) throw new Error('issuer mismatch');
  if (payload.aud !== CLIENT_ID) throw new Error('audience mismatch');
  if (typeof payload.exp !== 'number' || payload.exp <= now) throw new Error('ID token is expired');
  if (typeof payload.iat !== 'number' || payload.iat > now + 300) {
    throw new Error('issued-at time is in the future');
  }
  if (typeof payload.sub !== 'string' || !payload.sub.startsWith('did:byoid:')) {
    throw new Error('subject is not a did:byoid identifier');
  }
  if (!Number.isInteger(payload.byoid_trust) || payload.byoid_trust < 0 || payload.byoid_trust > 4) {
    throw new Error('byoid_trust claim is missing or invalid');
  }
  if (!Number.isInteger(payload.byoid_factors) || payload.byoid_factors < 0) {
    throw new Error('byoid_factors claim is missing or invalid');
  }
  const parsedRequired = Number(requiredRating);
  const requested =
    Number.isInteger(parsedRequired) && parsedRequired >= 0 && parsedRequired <= 4
      ? parsedRequired
      : 0;
  if (payload.byoid_trust < requested) {
    throw new Error(
      `trust rating ${payload.byoid_trust} is below the requested minimum ${requested}`,
    );
  }
  return payload;
}

async function handleCallback(url, res) {
  const state = url.searchParams.get('state') || '';
  const record = state ? pending.get(state) : null;
  if (!record) {
    sendHtml(
      res,
      400,
      errorPage('The state parameter did not match a pending request. Start the connection again.'),
    );
    return;
  }
  // Single use: consume the pending request before any network call.
  pending.delete(state);

  const oauthError = url.searchParams.get('error');
  if (oauthError) {
    const description = url.searchParams.get('error_description') || '';
    sendHtml(
      res,
      400,
      errorPage(`BYOID returned ${oauthError}${description ? `: ${description}` : ''}. No token was issued.`),
    );
    return;
  }
  const code = url.searchParams.get('code') || '';
  if (!code) {
    sendHtml(res, 400, errorPage('BYOID did not return an authorization code.'));
    return;
  }

  let tokenResponse;
  let tokens;
  try {
    tokenResponse = await fetch(`${BYOID_URL}/oauth/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        redirect_uri: REDIRECT_URI,
        client_id: CLIENT_ID,
        code_verifier: record.verifier,
      }),
    });
    tokens = await tokenResponse.json().catch(() => null);
  } catch (error) {
    sendHtml(res, 502, errorPage(`Could not reach BYOID at ${BYOID_URL}: ${error.message}`));
    return;
  }
  if (!tokenResponse.ok || !tokens?.id_token) {
    const detail = tokens?.error
      ? `${tokens.error}${tokens.error_description ? `: ${tokens.error_description}` : ''}`
      : `HTTP ${tokenResponse.status}`;
    sendHtml(res, 400, errorPage(`The token exchange failed (${detail}).`));
    return;
  }

  try {
    const payload = await verifyIdToken(tokens.id_token, { requiredRating: record.trust });
    sendHtml(res, 200, resultPage(payload, record.trust));
  } catch (error) {
    sendHtml(res, 400, errorPage(`The ID token was not accepted: ${error.message}`));
  }
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url || '/', `http://${req.headers.host || '127.0.0.1'}`);
  res.on('finish', () => {
    console.log(`[connect-demo] ${req.method} ${url.pathname} ${res.statusCode}`);
  });
  try {
    if (req.method !== 'GET') {
      sendHtml(res, 405, errorPage('This sample app only supports GET.'));
      return;
    }
    if (url.pathname === '/') {
      sendHtml(res, 200, homePage());
      return;
    }
    if (url.pathname === '/start') {
      handleStart(url, res);
      return;
    }
    if (url.pathname === '/callback') {
      await handleCallback(url, res);
      return;
    }
    sendHtml(res, 404, errorPage('Not found.'));
  } catch (error) {
    console.error('[connect-demo] unexpected error', error.message);
    if (!res.headersSent) sendHtml(res, 500, errorPage('The sample app hit an unexpected error.'));
    else res.destroy();
  }
});

server.listen(PORT, HOST, () => {
  console.log('');
  console.log('  BYOID Connect demo (sample relying app)');
  console.log(`  app        http://${HOST}:${PORT}`);
  console.log(`  BYOID      ${BYOID_URL}`);
  console.log(`  client_id  ${CLIENT_ID}`);
  console.log(`  redirect   ${REDIRECT_URI}`);
  console.log('');
});

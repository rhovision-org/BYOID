// HTTP routes for the BYOID OAuth/OIDC provider.
//
// Registered on the existing Router by src/server.js; the tests register the
// same routes on an ephemeral in-process server. Authorization errors are
// rendered as a static HTML page and never redirect to an unvalidated URI.

import {
  HttpError,
  readBody,
  readJsonBody,
  sendHtml,
  sendJson,
  serveStaticFile,
} from './http.js';
import { OAuthError } from './oauth.js';

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/** Static HTML error page for an invalid authorization request. No inline script. */
export function renderAuthorizeErrorPage(error) {
  const code = escapeHtml(error?.code || 'invalid_request');
  const message = escapeHtml(error?.message || 'the authorization request is not valid');
  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <meta name="color-scheme" content="light" />
    <meta name="robots" content="noindex" />
    <title>BYOID — connection request refused</title>
    <link rel="icon" href="/favicon.svg" type="image/svg+xml" />
    <link rel="stylesheet" href="/styles.css" />
  </head>
  <body>
    <header class="site-header">
      <div class="header-inner">
        <a class="brand" href="/" aria-label="BYOID home">
          <span class="brand-mark" aria-hidden="true">
            <svg viewBox="0 0 32 32" fill="none">
              <path d="M16 3.5 27 9.2v13.6L16 28.5 5 22.8V9.2L16 3.5Z" stroke="currentColor" stroke-width="1.6" />
              <circle cx="16" cy="14" r="3.2" stroke="currentColor" stroke-width="1.6" />
              <path d="M16 17.2v6.2M12.8 20.4h6.4" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" />
            </svg>
          </span>
          <span class="brand-text">
            <strong>BYOID</strong>
            <small>Bring Your Own Identity</small>
          </span>
        </a>
      </div>
    </header>
    <main class="layout">
      <div class="card connect-error">
        <p class="eyebrow">Connect with BYOID</p>
        <h1>Connection request refused</h1>
        <div class="demo-callout callout-error">
          <strong>${code}.</strong> ${message}
        </div>
        <p class="card-lede">
          BYOID did not send you to the app because the request did not match the
          registered client and redirect URI. No code was issued. Return to the app
          and start the connection again.
        </p>
        <div class="card-actions">
          <a class="btn btn-secondary" href="/">Open BYOID home</a>
        </div>
      </div>
    </main>
  </body>
</html>
`;
}

/**
 * Register the provider routes on a Router.
 *
 * @param {import('./http.js').Router} router
 * @param {{ provider: ReturnType<import('./oauth.js').createOAuthProvider>, publicDir: string }} options
 */
export function registerOAuthRoutes(router, { provider, publicDir }) {
  const sendDiscovery = async (req, res) => {
    sendJson(res, 200, provider.discovery());
  };

  router.get('/.well-known/openid-configuration', sendDiscovery);
  router.get('/.well-known/oauth-authorization-server', sendDiscovery);

  router.get('/oauth/jwks.json', async (req, res) => {
    sendJson(res, 200, provider.jwks());
  });

  router.get('/oauth/authorize', async (req, res, { url }) => {
    const validation = provider.validateAuthorize(url.searchParams);
    if (!validation.ok) {
      sendHtml(res, 400, renderAuthorizeErrorPage(validation.error));
      return;
    }
    const served = await serveStaticFile(res, publicDir, 'connect.html');
    if (!served) throw new HttpError(500, 'connect-page-missing', 'the connect page is missing');
  });

  router.post('/api/oauth/assess', async (req, res) => {
    const body = await readJsonBody(req, provider.maxBodyBytes);
    sendJson(res, 200, await provider.assess(body));
  });

  router.post('/api/oauth/approve', async (req, res) => {
    const body = await readJsonBody(req, provider.maxBodyBytes);
    sendJson(res, 200, await provider.approve(body));
  });

  router.post('/api/oauth/deny', async (req, res) => {
    const body = await readJsonBody(req, provider.maxBodyBytes);
    sendJson(res, 200, await provider.deny(body));
  });

  router.post('/oauth/token', async (req, res) => {
    try {
      const contentType = String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
      if (contentType !== 'application/x-www-form-urlencoded') {
        throw new OAuthError(
          400,
          'invalid_request',
          'the token endpoint requires application/x-www-form-urlencoded',
        );
      }
      const raw = await readBody(req, 16 * 1024);
      const form = new URLSearchParams(raw.toString('utf8'));
      const tokens = await provider.token(form);
      sendJson(res, 200, tokens, { pragma: 'no-cache' });
    } catch (error) {
      if (error instanceof OAuthError) {
        sendJson(
          res,
          error.status,
          { error: error.error, error_description: error.description },
          { 'cache-control': 'no-store' },
        );
        return;
      }
      throw error;
    }
  });
}

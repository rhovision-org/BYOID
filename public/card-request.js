// A request from another app (rhogov, a quantum-os room) for a proof card that
// names the app's own REV address instead of the one in this wallet.
//
//   1. The app opens BYOID at  <byoid>/#card-request=<base64url JSON>.
//   2. The person picks the accounts to show, and the DID key signs the card.
//   3. BYOID hands the card back at  <returnUrl>#byoid-card=<base64url JSON>,
//      or as text to copy when the app gave no return address.
//   4. The app checks the card with openCardResponse, signs it with its REV key
//      (signCardWithRevKey in rev-proof.js) and publishes it.
//
// Neither private key leaves its app. A request proves nothing about who sent
// it, so nothing in it is shown as fact except the address and return site.

import { b64url, parseB64urlJson, utf8 } from './shared.js';
import { assertCardForKey, revAddressFromPublicKeyHex } from './rev-proof.js';

export const REQUEST_TYPE = 'byoid.card.request';
export const RESPONSE_TYPE = 'byoid.card.response';
export const REQUEST_HASH = 'card-request=';
export const RESPONSE_HASH = 'byoid-card=';
const VERSION = 1;
const MAX_REQUEST_CHARS = 4_000;
const MAX_RESPONSE_CHARS = 24_000;
const HASH_RE = /^[0-9a-f]{64}$/;
const STATE_RE = /^[A-Za-z0-9_-]{16,128}$/;
const NETWORK_RE = /^[A-Za-z0-9._-]{1,80}$/;
const LOOPBACK = new Set(['localhost', '127.0.0.1', '[::1]']);

// Sites BYOID can name. Any other site is shown by its address alone.
const KNOWN_APPS = [
  { name: 'rhogov', origin: 'https://rhovision-org.github.io', path: '/rhogov/' },
  { name: 'quantum-os', origin: 'https://rhovision-org.github.io', path: '/quantum-os/' },
];

function checkReturnUrl(value) {
  let url;
  try {
    url = new URL(String(value));
  } catch {
    throw new Error('the return address is not a URL');
  }
  const loopback = url.protocol === 'http:' && LOOPBACK.has(url.hostname);
  if (url.protocol !== 'https:' && !loopback) {
    throw new Error('the return address must use https');
  }
  if (url.username || url.password || url.hash) {
    throw new Error('the return address must have no credentials or fragment');
  }
  return url.href;
}

/** How to name the site a card goes back to: a known app, or its address. */
export function requestSite(returnUrl) {
  if (!returnUrl) return { name: null, site: null };
  const url = new URL(returnUrl);
  const known = KNOWN_APPS.find(
    (app) => app.origin === url.origin && (url.pathname === app.path || url.pathname === `${app.path}index.html`),
  );
  return { name: known?.name || null, site: `${url.host}${url.pathname === '/' ? '' : url.pathname}` };
}

function checkRequest(input) {
  if (!input || typeof input !== 'object' || input.type !== REQUEST_TYPE || input.v !== VERSION) {
    throw new Error('this is not a BYOID card request');
  }
  const revPublicKey = String(input.revPublicKey || '').toLowerCase();
  let revAddress;
  try {
    revAddress = revAddressFromPublicKeyHex(revPublicKey);
  } catch {
    throw new Error('the request has no valid REV public key');
  }
  if (!HASH_RE.test(String(input.genesisHash || ''))) {
    throw new Error('the request does not name its chain');
  }
  if (!STATE_RE.test(String(input.state || ''))) {
    throw new Error('the request has no valid state value');
  }
  const networkId = NETWORK_RE.test(String(input.networkId || '')) ? input.networkId : null;
  return {
    v: VERSION,
    type: REQUEST_TYPE,
    revPublicKey,
    revAddress,
    genesisHash: input.genesisHash,
    networkId,
    state: input.state,
    returnUrl: input.returnUrl ? checkReturnUrl(input.returnUrl) : null,
  };
}

/** App side: the text after `#card-request=`. `state` is a fresh random value the app keeps. */
export function encodeCardRequest({ revPublicKey, genesisHash, networkId = null, state, returnUrl = null }) {
  const { revAddress: _derived, ...request } = checkRequest({
    v: VERSION, type: REQUEST_TYPE, revPublicKey, genesisHash, networkId, state, returnUrl,
  });
  return b64url(utf8(JSON.stringify(request)));
}

/** BYOID side: a checked request with the REV address derived from its key. Throws when invalid. */
export function parseCardRequest(text) {
  if (typeof text !== 'string' || !text || text.length > MAX_REQUEST_CHARS) {
    throw new Error('the card request is empty or too long');
  }
  let decoded;
  try {
    decoded = parseB64urlJson(text);
  } catch {
    throw new Error('the card request cannot be read');
  }
  return checkRequest(decoded);
}

/** BYOID side: the answer as text, and as a link when the app gave a return address. */
export function cardResponse(request, card) {
  const text = b64url(utf8(JSON.stringify({ v: VERSION, type: RESPONSE_TYPE, state: request.state, card })));
  return { text, url: request.returnUrl ? `${request.returnUrl}#${RESPONSE_HASH}${text}` : null };
}

/**
 * App side: the DID-signed card from a response, once it is known to answer
 * this app's own request and to name its key and chain. The card still needs
 * the app's REV signature, and verifyProofCard once the DID is resolved.
 */
export function openCardResponse(text, { state, revPublicKey, genesisHash }) {
  if (typeof text !== 'string' || !text || text.length > MAX_RESPONSE_CHARS) {
    throw new Error('the card response is empty or too long');
  }
  let response;
  try {
    response = parseB64urlJson(text);
  } catch {
    throw new Error('the card response cannot be read');
  }
  if (response?.type !== RESPONSE_TYPE || response.v !== VERSION) {
    throw new Error('this is not a BYOID card response');
  }
  if (!STATE_RE.test(String(state || '')) || response.state !== state) {
    throw new Error('this card does not answer a request from this app');
  }
  assertCardForKey(response.card, { revPublicKey, genesisHash });
  return response.card;
}

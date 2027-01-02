import test from 'node:test';
import assert from 'node:assert/strict';

import { b64url, canonicalize, utf8 } from '../public/shared.js';
import { generateRevKey, proofCardBody, signCardWithRevKey, verifyRevProof } from '../public/rev-proof.js';
import {
  cardResponse,
  encodeCardRequest,
  openCardResponse,
  parseCardRequest,
  requestSite,
} from '../public/card-request.js';

const GENESIS = '04627886594c5fd5a213ef7d0caa6ec85801b32ef24b7be2e9162080d6c82cbe';
const OTHER = 'b'.repeat(64);
const STATE = 'state-value-0123456789';
const RHOGOV = 'https://rhovision-org.github.io/rhogov/';
const encode = (value) => b64url(utf8(JSON.stringify(value)));

function setup() {
  const key = generateRevKey();
  const expected = { state: STATE, revPublicKey: key.publicKeyHex, genesisHash: GENESIS };
  const text = encodeCardRequest({ ...expected, networkId: 'playground', returnUrl: RHOGOV });
  const card = {
    ...proofCardBody({
      revAddress: key.address, revPublicKey: key.publicKeyHex, did: 'did:byoid:z', proofs: [], genesisHash: GENESIS,
    }),
    didSignature: 'sig',
  };
  return { key, expected, text, card };
}

test('a card request round-trips and derives the address from the key', () => {
  const { key, text } = setup();
  const request = parseCardRequest(text);
  assert.equal(request.revAddress, key.address);
  assert.equal(request.returnUrl, RHOGOV);
  // An address the sender claims is ignored.
  const claimed = { ...request, revAddress: generateRevKey().address };
  assert.equal(parseCardRequest(encode(claimed)).revAddress, key.address);
});

test('malformed card requests are refused', () => {
  const good = parseCardRequest(setup().text);
  for (const change of [
    { type: 'other' }, { v: 2 }, { revPublicKey: '04' }, { revPublicKey: `04${'11'.repeat(64)}` },
    { genesisHash: 'x' }, { genesisHash: undefined }, { state: 'short' }, { state: '<script>alert(1)</script>' },
    { returnUrl: 'javascript:alert(1)' }, { returnUrl: 'http://evil.example/' }, { returnUrl: 'https://u:p@a.example/' },
    { returnUrl: 'https://a.example/#x' }, { returnUrl: '/relative' },
  ]) {
    assert.throws(() => parseCardRequest(encode({ ...good, ...change })), JSON.stringify(change));
  }
  for (const text of ['', null, '!!!', encode(null), 'a'.repeat(4_001)]) assert.throws(() => parseCardRequest(text));
  for (const returnUrl of ['http://127.0.0.1:5180/', 'http://localhost:5180/', null]) {
    assert.equal(parseCardRequest(encode({ ...good, returnUrl })).returnUrl, returnUrl);
  }
});

test('only the exact rhogov and quantum-os pages are named', () => {
  assert.equal(requestSite(RHOGOV).name, 'rhogov');
  for (const url of [
    'https://rhovision-org.github.io/other/', 'https://rhovision-org.github.io.evil.example/rhogov/',
    'https://rhovision-org.github.io/rhogov/../other/', 'https://evil.example/rhogov/',
  ]) {
    assert.equal(requestSite(url).name, null, url);
  }
  assert.deepEqual(requestSite(null), { name: null, site: null });
});

test('the app accepts only the answer to its own request, for its key and chain', () => {
  const { expected, text, card } = setup();
  const answer = cardResponse(parseCardRequest(text), card);
  assert.equal(answer.url, `${RHOGOV}#byoid-card=${answer.text}`);
  assert.deepEqual(openCardResponse(answer.text, expected), card);
  assert.throws(() => openCardResponse(answer.text, { ...expected, state: 'another-state-012345' }), /does not answer/);
  assert.throws(() => openCardResponse(answer.text, { ...expected, state: undefined }), /does not answer/);
  assert.throws(() => openCardResponse(answer.text, { ...expected, revPublicKey: generateRevKey().publicKeyHex }), /different REV/);
  assert.throws(() => openCardResponse(answer.text, { ...expected, genesisHash: OTHER }), /different chain/);
});

test('the REV key signs only a proof card for itself and its chain', () => {
  const { key, card } = setup();
  const signed = signCardWithRevKey(card, key.privateKeyHex, { genesisHash: GENESIS });
  const { didSignature, revSignature, ...body } = signed;
  assert.equal(didSignature, 'sig');
  assert.equal(verifyRevProof(key.publicKeyHex, utf8(canonicalize(body)), revSignature), true);
  const sign = (value, genesisHash = GENESIS) => signCardWithRevKey(value, key.privateKeyHex, { genesisHash });
  assert.throws(() => sign({ ...card, type: 'something-else' }));
  assert.throws(() => sign({ ...card, revAddress: generateRevKey().address }));
  assert.throws(() => sign({ ...card, didSignature: undefined }));
  assert.throws(() => sign(card, OTHER));
});

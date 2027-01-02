import test from 'node:test';
import assert from 'node:assert/strict';

import { generateAgentKey, jwsSign } from '../src/crypto.js';
import {
  canonicalize,
  didFromPublicJwk,
  hashField,
  providerSubjectHash,
  publicJwkOf,
  sha256B64url,
  signEs256,
  utf8,
} from '../public/shared.js';
import {
  generateRevKey,
  proofCardBody,
  signRevProof,
  verifyProofCard,
  verifyRevProof,
} from '../public/rev-proof.js';

const GENESIS = '04627886594c5fd5a213ef7d0caa6ec85801b32ef24b7be2e9162080d6c82cbe';

async function makeCard({ tamper = false } = {}) {
  const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
    'sign',
    'verify',
  ]);
  const publicKeyJwk = publicJwkOf(await crypto.subtle.exportKey('jwk', pair.publicKey));
  const did = await didFromPublicJwk(publicKeyJwk);
  const revKey = generateRevKey();
  const agent = await generateAgentKey();
  const provider = 'github';
  const handle = 'octocat';
  const subjectHash = await providerSubjectHash(provider, 'github-subject-1');
  const attestation = await jwsSign(agent.privateJwk, 'byoid-agent-1', {
    iss: 'byoid:agent',
    sub: did,
    aud: 'byoid.verifier',
    provider,
    providerSubjectHash: subjectHash,
    handleHash: await hashField('handle', handle),
    emailHash: null,
    emailVerified: false,
    nameHash: null,
    avatarHash: null,
    demo: false,
  });
  const attestationHash = await sha256B64url(attestation);
  const body = proofCardBody({
    revAddress: revKey.address,
    revPublicKey: revKey.publicKeyHex,
    did,
    proofs: [
      {
        provider,
        handle,
        subjectHash,
        attestation,
        attestationHash,
        linkEventId: 'event-1',
        linkedAt: new Date().toISOString(),
        demo: false,
      },
    ],
    network: 'playground',
    shardId: '/playground',
    genesisHash: GENESIS,
    agentFingerprint: `sha256:${await sha256B64url(canonicalize(agent.publicJwk))}`,
  });
  if (tamper) body.proofs[0].handle = 'mallory';
  const bytes = utf8(canonicalize(body));
  const card = {
    ...body,
    didSignature: Buffer.from(await signEs256(pair.privateKey, bytes)).toString('base64url'),
    revSignature: signRevProof(revKey.privateKeyHex, bytes),
  };
  const resolution = {
    status: { valid: true, deactivated: false, errors: [] },
    publicKeyJwk,
    links: [
      {
        eventId: 'event-1',
        provider,
        subjectHash,
        attestationHash,
        linkedAt: body.proofs[0].linkedAt,
      },
    ],
  };
  const agentInfo = {
    publicJwk: agent.publicJwk,
    fingerprint: `sha256:${await sha256B64url(canonicalize(agent.publicJwk))}`,
  };
  return { card, revKey, resolution, agentInfo, bodyBytes: bytes };
}

test('REV proof cards verify with both keys and an anchored link', async () => {
  const { card, revKey, resolution, agentInfo, bodyBytes } = await makeCard();
  // Sanity-check the raw REV signature primitive separately.
  assert.equal(verifyRevProof(revKey.publicKeyHex, bodyBytes, card.revSignature), true);
  const result = await verifyProofCard({
    card,
    address: revKey.address,
    resolution,
    agent: agentInfo,
    genesisHash: GENESIS,
  });
  assert.equal(result.ok, true);
  assert.equal(result.proofs.length, 1);
  assert.equal(result.errors.length, 0);
});

test('REV proof card verification rejects a changed handle', async () => {
  const { card, revKey, resolution, agentInfo } = await makeCard({ tamper: true });
  const result = await verifyProofCard({
    card,
    address: revKey.address,
    resolution,
    agent: agentInfo,
    genesisHash: GENESIS,
  });
  assert.equal(result.ok, false);
  assert.equal(result.checks.find((check) => check.id === 'proof-0').ok, false);
});

test('REV proof cards verify only on the chain they name', async () => {
  const { card, revKey, resolution, agentInfo } = await makeCard();
  const verify = (candidate, genesisHash) =>
    verifyProofCard({ card: candidate, address: revKey.address, resolution, agent: agentInfo, genesisHash });
  for (const genesisHash of ['a'.repeat(64), undefined, null, '']) {
    const result = await verify(card, genesisHash);
    assert.equal(result.ok, false);
    assert.deepEqual(result.checks.filter((check) => !check.ok).map((check) => check.id), ['chain']);
  }
  // Renaming the chain on a signed card breaks both signatures.
  const moved = await verify({ ...card, genesisHash: 'a'.repeat(64) }, 'a'.repeat(64));
  assert.deepEqual(
    moved.checks.filter((check) => !check.ok).map((check) => check.id),
    ['rev-signature', 'did-signature'],
  );
  // Version 1 cards named no chain; both absent must not count as equal.
  const { genesisHash: _gone, ...old } = card;
  assert.equal((await verify({ ...old, v: 1 }, undefined)).ok, false);
});

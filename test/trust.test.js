import test from 'node:test';
import assert from 'node:assert/strict';

import { Agent } from '../src/agent.js';
import { generateAgentKey } from '../src/crypto.js';
import {
  anchorName,
  b64url,
  canonicalize,
  didFromPublicJwk,
  EVENT_TYPES,
  finalizeEvent,
  publicJwkOf,
  reduceEvents,
  sha256B64url,
  signEs256,
  utf8,
} from '../public/shared.js';
import { generateRevKey, proofCardBody, signRevProof } from '../public/rev-proof.js';
import {
  evaluateTrust,
  nextThreshold,
  ratingForFactors,
  ratingLadder,
} from '../src/trust.js';

const GENESIS = '04627886594c5fd5a213ef7d0caa6ec85801b32ef24b7be2e9162080d6c82cbe';

async function makeAgent() {
  const key = await generateAgentKey();
  return new Agent({ key, client: null, enabled: false });
}

const BASE_TIME = Date.parse('2026-01-01T00:00:00.000Z');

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
    payload: {
      publicKeyJwk: publicJwk,
      method: { chain: 'rholo', name: anchorName(did) },
    },
  };
  const signature = await signEs256(pair.privateKey, utf8(canonicalize(body)));
  const create = await finalizeEvent(body, signature);
  return {
    pair,
    privateKey: pair.privateKey,
    publicJwk,
    did,
    events: [create],
    tick: 1,
    agent,
  };
}

async function addLinkRecord(identity, { provider, subjectHash, attestationHash }) {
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
    payload: { provider, subjectHash, attestationHash, linkedAt: at },
  };
  const signature = await signEs256(identity.privateKey, utf8(canonicalize(body)));
  const event = await finalizeEvent(body, signature);
  identity.events.push(event);
  return event;
}

async function addLink(
  identity,
  { provider, subject, demo = false, handle = null, agent = identity.agent, profile = {} },
) {
  const signed = await agent.signAttestation(
    { provider, subject, demo, handle: handle || undefined, ...profile },
    identity.did,
  );
  const event = await addLinkRecord(identity, {
    provider,
    subjectHash: signed.subjectHash,
    attestationHash: signed.attestationHash,
  });
  return {
    provider,
    subject,
    attestation: signed.attestation,
    subjectHash: signed.subjectHash,
    attestationHash: signed.attestationHash,
    event,
    linkedAt: event.payload.linkedAt,
    handle,
  };
}

async function makeRevCard({ identity, resolution, agent, links, revKey = generateRevKey() }) {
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

test('rating thresholds map factor counts to ratings at 2/4/8/16', () => {
  const cases = [
    [0, 0],
    [1, 0],
    [2, 1],
    [3, 1],
    [4, 2],
    [7, 2],
    [8, 3],
    [15, 3],
    [16, 4],
    [25, 4],
  ];
  for (const [factors, rating] of cases) {
    assert.equal(ratingForFactors(factors), rating, `factors ${factors}`);
  }
  assert.equal(nextThreshold(0), 2);
  assert.equal(nextThreshold(1), 4);
  assert.equal(nextThreshold(2), 8);
  assert.equal(nextThreshold(3), 16);
  assert.equal(nextThreshold(4), null);
  assert.deepEqual(
    ratingLadder().map((step) => [step.rating, step.minFactors, step.maxFactors]),
    [
      [0, 0, 1],
      [1, 2, 3],
      [2, 4, 7],
      [3, 8, 15],
      [4, 16, null],
    ],
  );
});

test('evaluateTrust counts distinct accounts and applies the 2/4/8/16 ladder', async () => {
  const agent = await makeAgent();
  const identity = await makeIdentity(agent);
  const links = [];
  for (let index = 0; index < 16; index += 1) {
    const provider = index < 2 ? 'google' : ['google', 'github', 'facebook', 'apple'][index % 4];
    links.push(await addLink(identity, { provider, subject: `subject-${index}` }));
  }
  assert.equal(links[0].provider, 'google');
  assert.equal(links[1].provider, 'google');
  const resolution = await reduceEvents(identity.did, identity.events);
  assert.equal(resolution.links.length, 16);

  const expectations = [
    [1, 1, 0],
    [2, 2, 1],
    [4, 4, 2],
    [8, 8, 3],
    [16, 16, 4],
  ];
  for (const [suppliedCount, factorCount, rating] of expectations) {
    const result = await evaluateTrust({
      did: identity.did,
      resolution,
      agent,
      attestations: links.slice(0, suppliedCount).map((link) => link.attestation),
    });
    assert.equal(result.factorCount, factorCount, `supplied ${suppliedCount}`);
    assert.equal(result.rating, rating, `supplied ${suppliedCount}`);
    assert.equal(result.factors.length, factorCount);
  }

  // Two accounts on the same provider are two distinct factors.
  const sameProvider = await evaluateTrust({
    did: identity.did,
    resolution,
    agent,
    attestations: [links[0].attestation, links[1].attestation],
  });
  assert.equal(sameProvider.factorCount, 2);
  assert.equal(sameProvider.rating, 1);
});

test('re-linking the same account does not double count', async () => {
  const agent = await makeAgent();
  const identity = await makeIdentity(agent);
  const first = await addLink(identity, { provider: 'github', subject: 'acct-1' });
  const relink = await addLink(identity, { provider: 'github', subject: 'acct-1' });
  assert.notEqual(first.attestationHash, relink.attestationHash);
  const resolution = await reduceEvents(identity.did, identity.events);
  assert.equal(resolution.links.length, 2);

  const result = await evaluateTrust({
    did: identity.did,
    resolution,
    agent,
    attestations: [first.attestation, relink.attestation],
  });
  assert.equal(result.factorCount, 1);
  assert.equal(result.rating, 0);
  assert.equal(result.factors[0].provider, 'github');
  assert.equal(result.factors[0].subjectHash, first.subjectHash);
});

test('demo attestations are shown as ignored and never count', async () => {
  const agent = await makeAgent();
  const identity = await makeIdentity(agent);
  const demo = await addLink(identity, { provider: 'google', subject: 'demo-subject', demo: true });
  const real = await addLink(identity, { provider: 'github', subject: 'real-subject', demo: false });
  const resolution = await reduceEvents(identity.did, identity.events);

  const result = await evaluateTrust({
    did: identity.did,
    resolution,
    agent,
    attestations: [demo.attestation, real.attestation],
    requiredRating: 1,
  });
  assert.equal(result.factorCount, 1);
  assert.equal(result.rating, 0);
  assert.equal(result.guidance.requirementMet, false);
  const ignoredDemo = result.ignored.find((entry) => entry.reason === 'demo');
  assert.ok(ignoredDemo, 'demo link is reported as ignored');
  assert.equal(ignoredDemo.demo, true);
  assert.equal(ignoredDemo.label, 'demo, not counted');
  assert.equal(ignoredDemo.provider, 'google');
  assert.equal(result.factors.some((factor) => factor.provider === 'google'), false);
  assert.equal(result.factors.some((factor) => factor.provider === 'github'), true);

  const onlyDemo = await evaluateTrust({
    did: identity.did,
    resolution,
    agent,
    attestations: [demo.attestation],
    requiredRating: 1,
  });
  assert.equal(onlyDemo.factorCount, 0);
  assert.equal(onlyDemo.rating, 0);
  assert.equal(onlyDemo.guidance.requirementMet, false);
  assert.ok(onlyDemo.guidance.suggestions.some((line) => /Demo provider links/.test(line)));
});

test('provider links count only with a matching anchored attestation', async () => {
  const agent = await makeAgent();
  const identity = await makeIdentity(agent);
  const link = await addLink(identity, { provider: 'github', subject: 'acct-1' });
  const resolution = await reduceEvents(identity.did, identity.events);

  const missing = await evaluateTrust({ did: identity.did, resolution, agent, attestations: [] });
  assert.equal(missing.factorCount, 0);
  assert.equal(missing.rating, 0);
  assert.equal(missing.ignored[0].reason, 'attestation-missing');

  const tampered = `${link.attestation.slice(0, -2)}AA`;
  const withTampered = await evaluateTrust({
    did: identity.did,
    resolution,
    agent,
    attestations: [tampered],
  });
  assert.equal(withTampered.factorCount, 0);

  // An agent-signed attestation for a different DID cannot be pasted in.
  const other = await makeIdentity(agent);
  const foreign = await agent.signAttestation(
    { provider: 'github', subject: 'acct-1', demo: false },
    other.did,
  );
  const withForeign = await evaluateTrust({
    did: identity.did,
    resolution,
    agent,
    attestations: [foreign.attestation],
  });
  assert.equal(withForeign.factorCount, 0);

  // An anchored link whose hash points at an attestation from another agent key fails verification.
  const rogue = await makeAgent();
  const rogueSigned = await rogue.signAttestation(
    { provider: 'apple', subject: 'rogue-1', demo: false },
    identity.did,
  );
  await addLinkRecord(identity, {
    provider: 'apple',
    subjectHash: rogueSigned.subjectHash,
    attestationHash: rogueSigned.attestationHash,
  });
  const resolutionWithRogue = await reduceEvents(identity.did, identity.events);
  const withRogue = await evaluateTrust({
    did: identity.did,
    resolution: resolutionWithRogue,
    agent,
    attestations: [rogueSigned.attestation],
  });
  assert.equal(withRogue.factorCount, 0);
  const rogueIgnored = withRogue.ignored.find((entry) => entry.provider === 'apple');
  assert.equal(rogueIgnored.reason, 'attestation-invalid');
});

test('links committing to mismatched attestations are ignored as attestation-mismatch', async () => {
  const agent = await makeAgent();
  const identity = await makeIdentity(agent);
  const other = await makeIdentity(agent);

  // Agent-signed attestation for another DID; identity's link commits to its hash.
  const foreign = await agent.signAttestation(
    { provider: 'github', subject: 'acct-1', demo: false },
    other.did,
  );
  await addLinkRecord(identity, {
    provider: 'github',
    subjectHash: foreign.subjectHash,
    attestationHash: foreign.attestationHash,
  });

  // Agent-signed attestation for this DID but a different provider than the link says.
  const wrongProvider = await agent.signAttestation(
    { provider: 'apple', subject: 'acct-2', demo: false },
    identity.did,
  );
  await addLinkRecord(identity, {
    provider: 'github',
    subjectHash: wrongProvider.subjectHash,
    attestationHash: wrongProvider.attestationHash,
  });

  // Provider matches, but the attestation commits to a different subject hash than the link.
  const wrongSubject = await agent.signAttestation(
    { provider: 'github', subject: 'acct-3', demo: false },
    identity.did,
  );
  await addLinkRecord(identity, {
    provider: 'github',
    subjectHash: await sha256B64url('some-other-subject'),
    attestationHash: wrongSubject.attestationHash,
  });

  const resolution = await reduceEvents(identity.did, identity.events);
  assert.equal(resolution.links.length, 3);
  const result = await evaluateTrust({
    did: identity.did,
    resolution,
    agent,
    attestations: [foreign.attestation, wrongProvider.attestation, wrongSubject.attestation],
  });
  assert.equal(result.factorCount, 0);
  assert.equal(result.rating, 0);
  assert.equal(result.factors.length, 0);
  assert.equal(result.ignored.length, 3);
  assert.deepEqual(
    result.ignored.map((entry) => entry.reason),
    ['attestation-mismatch', 'attestation-mismatch', 'attestation-mismatch'],
  );
  assert.equal(result.ignored.every((entry) => entry.demo === false), true);
  assert.equal(result.ignored.every((entry) => entry.label.includes('not counted')), true);
});

test('a valid REV proof card adds one factor once', async () => {
  const agent = await makeAgent();
  const identity = await makeIdentity(agent);
  const link = await addLink(identity, { provider: 'github', subject: 'acct-1' });
  const resolution = await reduceEvents(identity.did, identity.events);
  const { card, revKey } = await makeRevCard({ identity, resolution, agent, links: [link] });

  const result = await evaluateTrust({
    did: identity.did,
    resolution,
    agent,
    attestations: [link.attestation],
    revAddress: revKey.address,
    revCards: [card],
    genesisHash: GENESIS,
  });
  assert.equal(result.revProof.counted, true);
  assert.equal(result.revProof.reason, null);
  assert.equal(result.revProof.address, revKey.address);
  assert.equal(result.factorCount, 2);
  assert.equal(result.rating, 1);
  assert.equal(result.factors.filter((factor) => factor.type === 'rev').length, 1);
  assert.ok(result.factors.some((factor) => factor.type === 'rev' && factor.address === revKey.address));

  // Duplicate copies of a valid card at the same address still count once.
  const duplicated = await evaluateTrust({
    did: identity.did,
    resolution,
    agent,
    attestations: [link.attestation],
    revAddress: revKey.address,
    revCards: [card, card],
    genesisHash: GENESIS,
  });
  assert.equal(duplicated.factorCount, 2);
  assert.equal(duplicated.rating, 1);
});

test('invalid or non-matching REV proof cards are not counted', async () => {
  const agent = await makeAgent();
  const identity = await makeIdentity(agent);
  const link = await addLink(identity, { provider: 'github', subject: 'acct-1' });
  const resolution = await reduceEvents(identity.did, identity.events);
  const { card, revKey } = await makeRevCard({ identity, resolution, agent, links: [link] });

  const tampered = JSON.parse(JSON.stringify(card));
  tampered.issuedAt = '2030-01-01T00:00:00.000Z';
  const bad = await evaluateTrust({
    did: identity.did,
    resolution,
    agent,
    attestations: [link.attestation],
    revAddress: revKey.address,
    revCards: [tampered],
    genesisHash: GENESIS,
  });
  assert.equal(bad.factorCount, 1);
  assert.equal(bad.rating, 0);
  assert.equal(bad.revProof.counted, false);
  assert.equal(bad.revProof.reason, 'card-invalid');

  const missing = await evaluateTrust({
    did: identity.did,
    resolution,
    agent,
    attestations: [link.attestation],
    revAddress: revKey.address,
    revCards: [],
    genesisHash: GENESIS,
  });
  assert.equal(missing.factorCount, 1);
  assert.equal(missing.revProof.reason, 'card-missing');

  // A valid card for a different DID/address is not counted for this DID.
  const other = await makeIdentity(agent);
  const otherLink = await addLink(other, { provider: 'github', subject: 'acct-1' });
  const otherResolution = await reduceEvents(other.did, other.events);
  const { card: otherCard, revKey: otherRevKey } = await makeRevCard({
    identity: other,
    resolution: otherResolution,
    agent,
    links: [otherLink],
  });
  const mismatch = await evaluateTrust({
    did: identity.did,
    resolution,
    agent,
    attestations: [link.attestation],
    revAddress: otherRevKey.address,
    revCards: [otherCard],
    genesisHash: GENESIS,
  });
  assert.equal(mismatch.factorCount, 1);
  assert.equal(mismatch.revProof.counted, false);
  assert.equal(mismatch.revProof.reason, 'card-did-mismatch');

  // Nothing counts when the DID log is not valid/anchored.
  const unanchored = await evaluateTrust({
    did: identity.did,
    resolution: null,
    agent,
    attestations: [link.attestation],
    revAddress: revKey.address,
    revCards: [card],
    genesisHash: GENESIS,
  });
  assert.equal(unanchored.factorCount, 0);
  assert.equal(unanchored.rating, 0);
  assert.equal(unanchored.didAnchored, false);
  assert.equal(unanchored.revProof.counted, false);
  assert.equal(unanchored.revProof.reason, 'did-not-anchored');
  assert.ok(unanchored.guidance.suggestions.some((line) => /Anchor this DID/.test(line)));
});

test('guidance reports the next threshold, factors needed and the app requirement', async () => {
  const agent = await makeAgent();
  const identity = await makeIdentity(agent);
  const first = await addLink(identity, { provider: 'github', subject: 'acct-1' });
  const second = await addLink(identity, { provider: 'google', subject: 'acct-2' });
  const resolution = await reduceEvents(identity.did, identity.events);

  const result = await evaluateTrust({
    did: identity.did,
    resolution,
    agent,
    attestations: [first.attestation, second.attestation],
    requiredRating: 2,
  });
  assert.equal(result.rating, 1);
  assert.equal(result.factorCount, 2);
  assert.equal(result.guidance.requiredRating, 2);
  assert.equal(result.guidance.requirementMet, false);
  assert.equal(result.guidance.nextRating, 2);
  assert.equal(result.guidance.nextThreshold, 4);
  assert.equal(result.guidance.factorsNeeded, 2);
  assert.equal(result.guidance.factorsNeededForRequirement, 2);
  assert.ok(result.guidance.suggestions.some((line) => /Add 2 more points to reach rating 2/.test(line)));
  assert.ok(result.guidance.suggestions.some((line) => /requires rating 2/.test(line)));
  assert.ok(result.guidance.suggestions.some((line) => /REV proof card/.test(line)));

  const met = await evaluateTrust({
    did: identity.did,
    resolution,
    agent,
    attestations: [first.attestation, second.attestation],
    requiredRating: 1,
  });
  assert.equal(met.guidance.requirementMet, true);
  assert.equal(met.guidance.factorsNeededForRequirement, 0);
});

test('factor value: new accounts wait, established active accounts are worth 2', async () => {
  const agent = await makeAgent();
  const identity = await makeIdentity(agent);
  const nowMs = Date.parse('2026-12-17T12:00:00.000Z');
  const fresh = await addLink(identity, {
    provider: 'github',
    subject: 'fresh',
    profile: { accountCreatedAt: '2026-12-01T00:00:00Z', publicRepos: 0, followers: 0 },
  });
  const veteran = await addLink(identity, {
    provider: 'github',
    subject: 'veteran',
    profile: { accountCreatedAt: '2012-03-14T08:00:00Z', publicRepos: 40, followers: 12 },
  });
  const quiet = await addLink(identity, {
    provider: 'github',
    subject: 'quiet',
    profile: { accountCreatedAt: '2015-06-01T00:00:00Z', publicRepos: 1, followers: 0 },
  });
  const google = await addLink(identity, { provider: 'google', subject: 'g' });
  const resolution = await reduceEvents(identity.did, identity.events);
  const attestations = [fresh, veteran, quiet, google].map((link) => link.attestation);

  const result = await evaluateTrust({ did: identity.did, resolution, agent, attestations, nowMs });
  assert.equal(result.factorCount, 3);
  assert.equal(result.factorValue, 4);
  assert.equal(result.rating, 2);
  const byHash = Object.fromEntries(result.factors.map((f) => [f.subjectHash, f]));
  assert.equal(byHash[veteran.subjectHash].value, 2);
  assert.equal(byHash[veteran.subjectHash].accountCreatedMonth, '2012-03');
  assert.equal(byHash[quiet.subjectHash].value, 1);
  assert.equal(byHash[google.subjectHash].value, 1);
  const waiting = result.ignored.find((entry) => entry.subjectHash === fresh.subjectHash);
  assert.equal(waiting.reason, 'account-too-new');
  assert.ok(result.guidance.suggestions.some((line) => /under 30 days old/.test(line)));
  assert.ok(result.guidance.options.some((option) => option.id === 'provider' && option.available));

  // The same attestation counts once the account is old enough.
  const later = await evaluateTrust({
    did: identity.did,
    resolution,
    agent,
    attestations,
    nowMs: Date.parse('2027-02-15T00:00:00.000Z'),
  });
  assert.equal(later.factorCount, 4);
  assert.equal(later.factorValue, 5);
});

test('factor value helpers keep signals coarse and age conservatively', async () => {
  const { accountSignals, minimumAgeDays, providerFactorValue } = await import('../src/factor-value.js');
  assert.deepEqual(
    accountSignals({ accountCreatedAt: '2012-03-14T08:00:00Z', publicRepos: 3, followers: 9 }),
    { accountCreatedMonth: '2012-03', accountActivity: 'active' },
  );
  assert.deepEqual(accountSignals({}), { accountCreatedMonth: null, accountActivity: null });
  assert.deepEqual(accountSignals({ publicRepos: 0, followers: 0 }).accountActivity, 'none');
  // Measured from the end of the creation month, so a December 2026 account is 0+ days old on Jan 1.
  assert.equal(minimumAgeDays('2026-12', Date.parse('2027-01-01T00:00:00Z')), 0);
  assert.equal(minimumAgeDays('bogus', Date.now()), null);
  assert.equal(providerFactorValue({}, Date.now()).value, 1);
  assert.equal(
    providerFactorValue({ accountCreatedMonth: '2010-01', accountActivity: 'some' }, Date.now()).value,
    1,
  );
});

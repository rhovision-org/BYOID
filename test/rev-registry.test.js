import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

import {
  installedUri,
  probeVerdict,
  publishCardDeploys,
  registryAccepted,
  publishProgram,
  readProgram,
  registryRefusal,
  registryUriFor,
} from '../public/rev-registry.js';

const URI = 'rho:id:abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqr';
const ADDRESS = '11112VYAt8rUGNRRZX3eJdgagaAhtWTK8Js7F7X5iqddMVqyDTtYau';
const CONTRACT = fs.readFileSync(new URL('../contracts/rev-proof-registry.rho', import.meta.url), 'utf8');
// The contract minus comments, so prose about v1 does not count as code.
const CODE = CONTRACT.split('\n').filter((line) => !line.trim().startsWith('//')).join('\n');

test('the v2 contract has no public listener and registers by URI', () => {
  assert.doesNotMatch(CODE, /@"byoid:rev:registry"/);
  assert.match(CODE, /insertArbitrary!\(\{"publish": bundle\+\{\*publishFacet\}, "read": bundle\+\{\*readFacet\}\}/);
  assert.match(CODE, /deployId!\(\["installed", "byoid-rev-registry", 2, uri\]\)/);
});

test('publish derives the caller from deployerId and compares it to the address', () => {
  assert.match(CODE, /contract publishFacet\(_id, @args, ret\)/);
  assert.match(CODE, /revAddr!\("fromDeployerId", \*_id, \*a\)/);
  assert.match(CODE, /match me == address/);
  // The state cell is consumed and restored, never written beside itself.
  assert.match(CODE, /for \(@store <- state\) \{\s*state!\(store\.set\(address, card\)\)/);
});

test('every contract answer is one the client recognises', () => {
  const errors = [...CODE.matchAll(/"error": "([^"]+)"/g)].map((match) => match[1]);
  assert.ok(errors.length >= 4);
  for (const error of errors) {
    assert.equal(registryRefusal([{ ExprString: { data: error } }]), error);
  }
  assert.equal(registryRefusal([{ ExprMap: { data: { ok: { ExprBool: { data: true } } } } }]), null);
});

test('publishProgram signs through deployerId, writes the direct name, answers on deployId', () => {
  const program = publishProgram(URI, ADDRESS, 'eyJ2IjoxfQ');
  assert.match(program, new RegExp(`^@"byoid:rev:${ADDRESS}"!\\("eyJ2IjoxfQ"\\)`));
  assert.match(program, /deployerId\(`rho:rchain:deployerId`\)/);
  assert.match(program, new RegExp(`lookup!\\(\`${URI}\`, \\*stored\\)`));
  assert.match(program, new RegExp(`@found!\\(\\*deployerId, \\["${ADDRESS}", "eyJ2IjoxfQ"\\], \\*ret\\)`));
  assert.match(program, /for \(@answer <- ret\) \{ deployId!\(answer\) \}/);
});

test('readProgram needs no deployer', () => {
  const program = readProgram(URI, ADDRESS);
  assert.doesNotMatch(program, /deployerId/);
  assert.match(program, new RegExp(`@found!\\(\\["${ADDRESS}"\\], \\*ret\\)`));
});

test('program builders refuse input that could escape the Rholang string', () => {
  assert.throws(() => publishProgram(URI, `${ADDRESS}") | evil!("`, 'eyJ2IjoxfQ'), /REV address/);
  assert.throws(() => publishProgram(URI, ADDRESS, 'abc") | evil!("x'), /base64url/);
  assert.throws(() => publishProgram('rho:id:x`) | evil', ADDRESS, 'abc'), /registry URI/);
  assert.throws(() => publishProgram(URI, ADDRESS, 'a'.repeat(19_001)), /too large/);
});

test('registry URIs are looked up per node and validated', () => {
  const uris = { 'https://playground.rhobot.net': URI, 'https://bad.example': 'rho:id:`x' };
  assert.equal(registryUriFor('https://playground.rhobot.net/', uris), URI);
  assert.equal(registryUriFor('https://bad.example', uris), null);
  assert.equal(registryUriFor('https://testnet.rhobot.net', uris), null);
});

test('installedUri finds the URI in an install deploy result', () => {
  const result = [{ ExprList: { data: [{ ExprString: { data: 'installed' } }, { ExprUri: { data: URI } }] } }];
  assert.equal(installedUri(result), URI);
  assert.equal(installedUri([]), null);
});

test('registryAccepted wants an ok: true answer, not the text "ok"', () => {
  assert.equal(registryAccepted([{ ExprMap: { data: { ok: { ExprBool: { data: true } }, card: {} } } }]), true);
  assert.equal(registryAccepted([{ ok: true, card: null }]), true);
  assert.equal(registryAccepted([{ ExprMap: { data: { ok: { ExprBool: { data: false } } } } }]), false);
  assert.equal(registryAccepted([{ ExprString: { data: 'ok' } }]), false);
  assert.equal(registryAccepted([{ ExprString: { data: 'looks ok to me' } }]), false);
  assert.equal(registryAccepted([]), false);
});

// ── publishCardDeploys: what is reported, and when a second write is sent ──

const VALUE = 'eyJ2IjoxfQ';
const OK = [{ ExprMap: { data: { ok: { ExprBool: { data: true } } } } }];
const REFUSED = [
  {
    ExprMap: {
      data: {
        ok: { ExprBool: { data: false } },
        error: { ExprString: { data: 'only the key that owns this REV address may publish its card' } },
      },
    },
  },
];

// A client that records what was submitted and answers each wait with the
// next scripted outcome.
function fakeClient(name, outcomes, { submitError = null } = {}) {
  const sent = [];
  return {
    name,
    sent,
    async submitDeploy(term) {
      if (submitError) throw submitError;
      sent.push(term);
      return { deployId: `${name}-${sent.length}`, term };
    },
    async waitForDeploy() {
      return outcomes.shift();
    },
  };
}

const block = { blockHash: 'b', blockNumber: 7 };
const success = (result) => ({ state: 'success', result, block });
const publishArgs = (owner, payer) => ({
  uri: URI,
  address: ADDRESS,
  value: VALUE,
  owner,
  payer,
  directTerm: `@"byoid:rev:${ADDRESS}"!("${VALUE}")`,
});

test('indexed only on an explicit {"ok": true} from the registry', async () => {
  const owner = fakeClient('owner', [success(OK)]);
  const payer = fakeClient('payer', []);
  const out = await publishCardDeploys(publishArgs(owner, payer));
  assert.equal(out.pending, false);
  assert.equal(out.registry.status, 'indexed');
  assert.equal(payer.sent.length, 0);
});

test('an empty or malformed result is unconfirmed, not indexed', async () => {
  for (const result of [[], undefined, [{ ExprString: { data: 'ok' } }], [{ ExprMap: { data: {} } }], 'garbage']) {
    const owner = fakeClient('owner', [success(result)]);
    const payer = fakeClient('payer', []);
    const out = await publishCardDeploys(publishArgs(owner, payer));
    assert.equal(out.registry.status, 'unconfirmed', JSON.stringify(result));
    assert.equal(out.pending, false);
    assert.equal(payer.sent.length, 0, 'the direct name was written by the owner deploy');
  }
});

test('a refusal is reported as refused, with the contract\'s reason', async () => {
  const owner = fakeClient('owner', [success(REFUSED)]);
  const payer = fakeClient('payer', []);
  const out = await publishCardDeploys(publishArgs(owner, payer));
  assert.equal(out.registry.status, 'refused');
  assert.match(out.registry.error, /only the key that owns/);
  assert.equal(payer.sent.length, 0);
});

test('an accepted but pending owner deploy does not trigger a second submission', async () => {
  for (const state of ['timeout', 'pending', 'unknown']) {
    const owner = fakeClient('owner', [{ state, error: 'deploy did not finish' }]);
    const payer = fakeClient('payer', [success([])]);
    const out = await publishCardDeploys(publishArgs(owner, payer));
    assert.equal(out.pending, true, state);
    assert.equal(out.registry.status, 'unconfirmed');
    assert.equal(out.registry.deployId, 'owner-1', 'the original deploy id is kept');
    assert.equal(owner.sent.length, 1);
    assert.equal(payer.sent.length, 0, `no fallback write after ${state}`);
  }
});

test('a submission that may have reached the node is pending, with its signature as the id', async () => {
  const error = Object.assign(new Error('cannot reach rholo'), { maybeSubmitted: true, deployId: 'sig-1' });
  const owner = fakeClient('owner', [], { submitError: error });
  const payer = fakeClient('payer', [success([])]);
  const out = await publishCardDeploys(publishArgs(owner, payer));
  assert.equal(out.pending, true);
  assert.equal(out.registry.deployId, 'sig-1');
  assert.equal(payer.sent.length, 0);
});

test('the payer writes the direct name only once the owner deploy is known not to have written', async () => {
  // Ran and failed.
  let owner = fakeClient('owner', [{ state: 'error', error: 'boom', block }]);
  let payer = fakeClient('payer', [success([])]);
  let out = await publishCardDeploys(publishArgs(owner, payer));
  assert.equal(out.registry.status, 'failed');
  assert.equal(payer.sent.length, 1);
  assert.equal(out.pending, false);
  // Refused before it was sent (an HTTP answer).
  owner = fakeClient('owner', [], { submitError: Object.assign(new Error('HTTP 400'), { code: 'http' }) });
  payer = fakeClient('payer', [success([])]);
  out = await publishCardDeploys(publishArgs(owner, payer));
  assert.equal(out.registry.status, 'failed');
  assert.equal(payer.sent.length, 1);
});

test('without a URI or the owner key, only the direct name is written', async () => {
  let payer = fakeClient('payer', [success([])]);
  let out = await publishCardDeploys({ ...publishArgs(null, payer), uri: null });
  assert.equal(out.registry.status, 'not-installed');
  assert.equal(payer.sent.length, 1);
  payer = fakeClient('payer', [success([])]);
  out = await publishCardDeploys(publishArgs(null, payer));
  assert.equal(out.registry.status, 'skipped');
  assert.equal(payer.sent.length, 1);
});

test('a pending direct-name write is reported as pending, not as a failure', async () => {
  const payer = fakeClient('payer', [{ state: 'timeout' }]);
  const out = await publishCardDeploys({ ...publishArgs(null, payer), uri: null });
  assert.equal(out.pending, true);
  assert.equal(payer.sent.length, 1);
});

test('probeVerdict: only an explicit "not installed" justifies a new install', () => {
  const missing = [{ ExprMap: { data: { ok: { ExprBool: { data: false } }, error: { ExprString: { data: `no BYOID registry at ${URI}` } } } } }];
  assert.equal(probeVerdict(success(OK)), 'ok');
  assert.equal(probeVerdict(success(missing)), 'missing');
  assert.equal(probeVerdict(success([])), 'unknown');
  assert.equal(probeVerdict(success([{ ExprString: { data: 'ok' } }])), 'unknown');
  assert.equal(probeVerdict(success(REFUSED)), 'unknown');
  assert.equal(probeVerdict({ state: 'timeout' }), 'unknown');
  assert.equal(probeVerdict({ state: 'error', error: 'x' }), 'unknown');
  assert.equal(probeVerdict(undefined), 'unknown');
});

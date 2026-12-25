#!/usr/bin/env node
// Check the v2 REV proof registry on a live network against the properties in
// #14, using fresh keys and the app's own program builders.
//
// Usage:
//   node scripts/check-rev-registry.js https://playground.rhobot.net [keys=6]
//
// It needs a faucet (one drip funds every key) and the network's URI in
// public/rev-registry-uris.js. It exits non-zero if any check fails.
//
// Properties:
//   owner      only the key that owns a REV address can change its entry
//   input      malformed calls are refused before state is touched
//   reads      a read never consumes state, even many at once
//   concurrent publishes for different addresses, in the same block, lose nothing
//   race       two publishes for one address in one deploy leave exactly one
//              card and a working state cell
//
// One validator means "concurrent" is several deploys in one block. Blocks
// from different validators merging is the multi-validator case; run this
// against such a network to cover it.

import { RholoClient } from '../src/rholo.js';
import { generateDeployer } from '../src/crypto.js';
import { publishProgram, readProgram, registryAccepted, registryRefusal } from '../public/rev-registry.js';
import { REV_REGISTRY_URIS } from '../public/rev-registry-uris.js';

const args = process.argv.slice(2);
const url = String(args[0] || process.env.RHOLO_URL || 'https://playground.rhobot.net').replace(/\/+$/, '');
const N = Math.max(2, Number(args[1] || 6));
const uri = REV_REGISTRY_URIS[url];
if (!uri) {
  console.error(`no registry URI for ${url} in public/rev-registry-uris.js`);
  process.exit(2);
}
const quiet = { warn() {}, info() {}, log() {} };
const client = (key, faucet) =>
  new RholoClient({ url, deployerKey: key, faucet, needsFaucet: faucet, deployWaitMs: 120_000, logger: quiet });
const card = (address, tag) => Buffer.from(JSON.stringify({ v: 1, revAddress: address, tag })).toString('base64url');
const cardsIn = (result) => [...JSON.stringify(result).matchAll(/eyJ[A-Za-z0-9_-]+/g)].map((m) => m[0]);
const okAnswers = (result) => (JSON.stringify(result).match(/"ok":\{"ExprBool":\{"data":true\}\}/g) || []).length;

let failures = 0;
function check(name, pass, detail = {}) {
  if (!pass) failures++;
  console.log(`${pass ? 'PASS' : 'FAIL'} ${name}${Object.keys(detail).length ? ` ${JSON.stringify(detail)}` : ''}`);
}
async function land(c, term) {
  const submitted = await c.submitDeploy(term);
  const executed = await c.waitForDeploy(submitted.deployId);
  if (executed.state !== 'success') {
    throw new Error(`deploy ${submitted.deployId.slice(0, 16)}… ${executed.state}: ${executed.error || ''}`);
  }
  return executed;
}
// Replace a program's single call and reply forward with several.
const CALL = /@found!\([^\n]*\*ret\) \|\n\s*for \(@answer <- ret\) \{ deployId!\(answer\) \}/;
function withCalls(program, calls) {
  const out = program.replace(CALL, calls);
  if (out === program) throw new Error('could not rewrite the call in the program');
  return out;
}

console.log(`[check] ${url} registry ${uri}, ${N} keys`);

// Fund: one faucet drip, then one transfer deploy pays every key.
const payer = client(generateDeployer(), true);
const keys = Array.from({ length: N }, () => generateDeployer());
const transfers = keys
  .map((k, i) => `new r${i} in { revVault!("transfer", *deployerId, "${k.address}", 3000000, *r${i}) }`)
  .join(' | ');
await land(payer, `new revVault(\`rho:rchain:revVault\`), deployerId(\`rho:rchain:deployerId\`) in { ${transfers} }`);
const owners = keys.map((k) => client(k, false));
const [A, B] = [keys[0], keys[1]];

// owner
const before = await land(owners[0], readProgram(uri, A.address));
check('owner: read before any publish answers ok with no card', registryAccepted(before.result) && cardsIn(before.result).length === 0);
const cardA = card(A.address, 'A');
const pubA = await land(owners[0], publishProgram(uri, A.address, cardA));
check('owner: the owner publishes', registryAccepted(pubA.result));
const forged = card(A.address, 'forged-by-B');
const pubB = await land(owners[1], publishProgram(uri, A.address, forged));
check('owner: another key is refused', /only the key that owns/.test(registryRefusal(pubB.result) || ''));
const afterB = await land(owners[0], readProgram(uri, A.address));
check('owner: the entry is unchanged after the refusal', cardsIn(afterB.result).includes(cardA) && !cardsIn(afterB.result).includes(forged));

// input
const good = publishProgram(uri, A.address, cardA);
const swap = (list) => good.replace(`["${A.address}", "${cardA}"]`, list);
for (const [label, list, reason] of [
  ['a short address', `["abc", "${cardA}"]`, /address must be/],
  ['a number for the card', `["${A.address}", 42]`, /must be strings/],
  ['a missing card', `["${A.address}"]`, /publish takes/],
]) {
  const r = await land(owners[0], swap(list));
  check(`input: ${label} is refused`, reason.test(registryRefusal(r.result) || ''));
}

// concurrent
const first = keys.map((k, i) => card(k.address, `concurrent-${i}`));
const pubs = await Promise.all(owners.map((c, i) => land(c, publishProgram(uri, keys[i].address, first[i]))));
const blocks = pubs.map((r) => r.block.blockNumber);
check('concurrent: every publish answers ok', pubs.every((r) => registryAccepted(r.result)), { blocks });
let lost = 0;
for (let i = 0; i < N; i++) {
  const r = await land(owners[0], readProgram(uri, keys[i].address));
  if (!cardsIn(r.result).includes(first[i])) lost++;
}
check('concurrent: no update is lost', lost === 0, { lost, of: N, sharedBlocks: N - new Set(blocks).size });

// reads
const reads = Array.from(
  { length: 8 },
  (_, j) => `new r${j} in { @found!(["${A.address}"], *r${j}) | for (@a <- r${j}) { deployId!(a) } }`,
).join(' | ');
const many = await land(owners[1], withCalls(readProgram(uri, A.address), reads));
check('reads: eight reads in one deploy all answer with the card', okAnswers(many.result) === 8 && cardsIn(many.result).filter((c) => c === first[0]).length === 8);
const later = await land(owners[1], readProgram(uri, A.address));
check('reads: the card is still there afterwards', cardsIn(later.result).includes(first[0]));

// race
const x = card(A.address, 'race-x');
const y = card(A.address, 'race-y');
const race = await land(
  owners[0],
  withCalls(
    publishProgram(uri, A.address, x),
    `new r1, r2 in { @found!(*deployerId, ["${A.address}", "${x}"], *r1) | @found!(*deployerId, ["${A.address}", "${y}"], *r2) | for (@p <- r1) { deployId!(p) } | for (@q <- r2) { deployId!(q) } }`,
  ),
);
check('race: both publishes answer ok', okAnswers(race.result) === 2);
const winner = cardsIn((await land(owners[0], readProgram(uri, A.address))).result);
check('race: exactly one of the two cards is stored', winner.includes(x) !== winner.includes(y));
const next = card(A.address, 'after-race');
await land(owners[0], publishProgram(uri, A.address, next));
check('race: the entry still updates afterwards', cardsIn((await land(owners[0], readProgram(uri, A.address))).result).includes(next));
check('race: other entries are untouched', cardsIn((await land(owners[0], readProgram(uri, B.address))).result).includes(first[1]));

console.log(failures ? `[check] ${failures} check(s) failed` : '[check] all checks passed');
process.exitCode = failures ? 1 : 0;

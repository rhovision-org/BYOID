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
// "Concurrent" here means several publishes executed in one block, which the
// script requires to happen (it fails if no two publishes share a block hash).
// Blocks from different validators merging is not covered: running this
// against a multi-validator network does not by itself establish it, and it
// needs its own qualification (#14).
//
// Negative calls (refusals) are sent without the public direct-name write
// that publishProgram adds, so they touch only the registry, and each is
// followed by a read of the exact stored entry.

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

// The registry's replies in a deploy result, decoded: one {ok, error, card}
// per ExprMap the program forwarded to deployId. A card of Nil is absent from
// the map and decodes as null; a card that is present but not a string
// decodes as {malformed}, which equals nothing.
function str(expr) {
  return typeof expr?.ExprString?.data === 'string' ? expr.ExprString.data : null;
}
function answers(result) {
  const list = Array.isArray(result) ? result : [];
  return list
    .filter((item) => item && typeof item.ExprMap?.data === 'object')
    .map(({ ExprMap: { data } }) => ({
      ok: data.ok?.ExprBool?.data === true ? true : data.ok?.ExprBool?.data === false ? false : null,
      error: str(data.error),
      // Absent means Nil (no card). Present but not a string is malformed,
      // and is kept as such so it can never pass for "no card".
      card: !('card' in data) ? null : (str(data.card) ?? { malformed: data.card }),
      keys: Object.keys(data).sort().join(','),
    }));
}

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
  return { ...executed, deployId: submitted.deployId };
}
// Replace a program's single call and reply forward with several.
const CALL = /@found!\([^\n]*\*ret\) \|\n\s*for \(@answer <- ret\) \{ deployId!\(answer\) \}/;
function withCalls(program, calls) {
  const out = program.replace(CALL, calls);
  if (out === program) throw new Error('could not rewrite the call in the program');
  return out;
}
// publishProgram without its public direct-name write: registry only.
function registryOnly(program) {
  const cut = program.indexOf(' |\n');
  if (!program.startsWith('@"byoid:rev:') || cut < 0) throw new Error('unexpected publish program shape');
  return program.slice(cut + 3);
}
// One read: exactly one reply, ok, with exactly this card (or null).
async function readExact(c, address, expected) {
  const got = answers((await land(c, readProgram(uri, address))).result);
  return { pass: got.length === 1 && got[0].ok === true && got[0].card === expected, got };
}
const one = (list) => (list.length === 1 ? list[0] : null);

console.log(`[check] ${url} registry ${uri}, ${N} keys`);

// Fund: one faucet drip, then one transfer deploy pays every key.
const payer = client(generateDeployer(), true);
const keys = Array.from({ length: N }, () => generateDeployer());
const transfers = keys
  .map((k, i) => `new r${i} in { revVault!("transfer", *deployerId, "${k.address}", 3000000, *r${i}) }`)
  .join(' | ');
await land(payer, `new revVault(\`rho:rchain:revVault\`), deployerId(\`rho:rchain:deployerId\`) in { ${transfers} }`);
const owners = keys.map((k) => client(k, false));
const [A] = keys;

// owner
let r = await readExact(owners[0], A.address, null);
check('owner: a read before any publish answers ok with no card', r.pass, { got: r.got });
const cardA = card(A.address, 'A');
let a = one(answers((await land(owners[0], publishProgram(uri, A.address, cardA))).result));
check('owner: the owner publishes', a?.ok === true && a.keys === 'ok', { got: a });
r = await readExact(owners[0], A.address, cardA);
check('owner: the read returns exactly that card', r.pass, { got: r.got });
const forged = card(A.address, 'forged-by-B');
a = one(answers((await land(owners[1], registryOnly(publishProgram(uri, A.address, forged)))).result));
check('owner: another key is refused', a?.ok === false && /only the key that owns/.test(a.error || ''), { got: a });
r = await readExact(owners[0], A.address, cardA);
check('owner: the entry is exactly the owner\'s card afterwards', r.pass, { got: r.got });

// input: registry-only calls, each followed by an exact read
const good = registryOnly(publishProgram(uri, A.address, cardA));
const swap = (list) => {
  const out = good.replace(`["${A.address}", "${cardA}"]`, list);
  if (out === good) throw new Error('could not rewrite the publish arguments');
  return out;
};
const readArgs = (list) => {
  const program = readProgram(uri, A.address);
  const out = program.replace(`["${A.address}"]`, list);
  if (out === program) throw new Error('could not rewrite the read arguments');
  return out;
};
for (const [label, term, reason] of [
  ['publish: a short address', swap(`["abc", "${cardA}"]`), /address must be/],
  ['publish: a 61-character address', swap(`["${'1'.repeat(61)}", "${cardA}"]`), /address must be/],
  ['publish: a number for the card', swap(`["${A.address}", 42]`), /must be strings/],
  ['publish: an empty card', swap(`["${A.address}", ""]`), /the card 1-19000/],
  ['publish: a card of 19,001 characters', swap(`["${A.address}", "${'a'.repeat(19_001)}"]`), /the card 1-19000/],
  ['publish: a missing card', swap(`["${A.address}"]`), /publish takes/],
  ['publish: an extra argument', swap(`["${A.address}", "${cardA}", "x"]`), /publish takes/],
  ['read: no address', readArgs('[]'), /read takes/],
  ['read: two addresses', readArgs(`["${A.address}", "${A.address}"]`), /read takes/],
]) {
  a = one(answers((await land(owners[0], term)).result));
  check(`input: ${label} is refused`, a?.ok === false && reason.test(a.error || ''), { got: a });
  r = await readExact(owners[0], A.address, cardA);
  check(`input: ${label}: the entry is exactly the owner's card afterwards`, r.pass, { got: r.got });
}

// concurrent: publishes for different addresses at once
const first = keys.map((k, i) => card(k.address, `concurrent-${i}`));
const pubs = await Promise.all(owners.map((c, i) => land(c, publishProgram(uri, keys[i].address, first[i]))));
const byBlock = new Map();
for (const p of pubs) byBlock.set(p.block.blockHash, [...(byBlock.get(p.block.blockHash) || []), p.deployId]);
const shared = [...byBlock.values()].filter((ids) => new Set(ids).size >= 2);
check(
  'concurrent: every publish answers exactly {"ok": true}',
  pubs.every((p) => {
    const x = one(answers(p.result));
    return x?.ok === true && x.keys === 'ok';
  }),
);
check('concurrent: at least two publishes executed in the same block (same-block case exercised)', shared.length > 0, {
  blocks: pubs.map((p) => `${p.block.blockNumber}:${p.block.blockHash.slice(0, 10)}`),
});
let wrong = [];
for (let i = 0; i < N; i++) {
  const x = await readExact(owners[0], keys[i].address, i === 0 ? first[0] : first[i]);
  if (!x.pass) wrong.push({ i, got: x.got });
}
check('concurrent: every entry reads back as exactly its own card', wrong.length === 0, { wrong });

// reads: many reads of one entry in one deploy consume nothing
const reads = Array.from(
  { length: 8 },
  (_, j) => `new r${j} in { @found!(["${A.address}"], *r${j}) | for (@a <- r${j}) { deployId!(a) } }`,
).join(' | ');
const many = answers((await land(owners[1], withCalls(readProgram(uri, A.address), reads))).result);
check('reads: eight reads in one deploy give eight exact replies', many.length === 8 && many.every((x) => x.ok === true && x.card === first[0]), {
  replies: many.length,
});
r = await readExact(owners[1], A.address, first[0]);
check('reads: the entry is unchanged afterwards', r.pass, { got: r.got });

// race: two publishes for one address in one deploy
const x = card(A.address, 'race-x');
const y = card(A.address, 'race-y');
const race = answers(
  (
    await land(
      owners[0],
      withCalls(
        publishProgram(uri, A.address, x),
        `new r1, r2 in { @found!(*deployerId, ["${A.address}", "${x}"], *r1) | @found!(*deployerId, ["${A.address}", "${y}"], *r2) | for (@p <- r1) { deployId!(p) } | for (@q <- r2) { deployId!(q) } }`,
      ),
    )
  ).result,
);
check('race: both publishes answer exactly {"ok": true}', race.length === 2 && race.every((v) => v.ok === true && v.keys === 'ok'));
const after = answers((await land(owners[0], readProgram(uri, A.address))).result);
const winner = one(after);
check('race: one read reply, holding exactly one of the two cards', winner?.ok === true && (winner.card === x || winner.card === y), {
  got: after.map((v) => ({ ok: v.ok, card: v.card === x ? 'x' : v.card === y ? 'y' : v.card })),
});
const next = card(A.address, 'after-race');
a = one(answers((await land(owners[0], publishProgram(uri, A.address, next))).result));
r = await readExact(owners[0], A.address, next);
check('race: the entry is replaced afterwards', a?.ok === true && r.pass, { got: r.got });
wrong = [];
for (let i = 1; i < N; i++) {
  const v = await readExact(owners[0], keys[i].address, first[i]);
  if (!v.pass) wrong.push({ i, got: v.got });
}
check(`race: all ${N - 1} other entries are exactly unchanged`, wrong.length === 0, { wrong });

console.log(failures ? `[check] ${failures} check(s) failed` : '[check] all checks passed');
process.exitCode = failures ? 1 : 0;

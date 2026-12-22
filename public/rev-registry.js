// Rholang programs for the BYOID REV proof registry, version 2
// (contracts/rev-proof-registry.rho).
//
// The registry is reached by its rho:registry URI, never a public string name,
// and a publish must be deployed by the key that owns the REV address: the
// contract derives the caller's address from rho:rchain:deployerId and refuses
// any other address. Answers go to a channel the program creates with `new`
// and are forwarded to the deploy's rho:rchain:deployId.

import { isRevAddress, revAnchorName } from './shared.js';
import { REV_REGISTRY_URIS } from './rev-registry-uris.js';

const URI_RE = /^rho:id:[a-z0-9]{20,80}$/;
const B64URL_RE = /^[A-Za-z0-9_-]+$/;
export const MAX_CARD_CHARS = 19_000;

/** The registry URI for a node URL, or null when none is installed there. */
export function registryUriFor(nodeUrl, uris = REV_REGISTRY_URIS) {
  const key = String(nodeUrl || '').trim().replace(/\/+$/, '');
  const uri = uris[key];
  return typeof uri === 'string' && URI_RE.test(uri) ? uri : null;
}

function checkUri(uri) {
  if (!URI_RE.test(String(uri || ''))) throw new Error('invalid registry URI');
  return uri;
}

function checkAddress(address) {
  if (!isRevAddress(address)) throw new Error('invalid REV address');
  return String(address).trim();
}

function checkCardValue(value) {
  const text = String(value || '');
  if (!B64URL_RE.test(text)) throw new Error('card value must be base64url');
  if (text.length > MAX_CARD_CHARS) throw new Error('proof card is too large');
  return text;
}

// rholo answers a lookup of an insertArbitrary value with the bare value; the
// Scala node wraps it in a tuple. Accept both (rgov-core measured this).
const unwrapLookup = 'match record { (_, c) => { capsCh!(c) } c => { capsCh!(c) } }';

function callProgram(uri, facet, call, { signed }) {
  const missing = `{"ok": false, "error": "no BYOID registry at ${uri}"}`;
  const names = signed
    ? 'lookup(`rho:registry:lookup`), deployerId(`rho:rchain:deployerId`), deployId(`rho:rchain:deployId`), stored, ret'
    : 'lookup(`rho:registry:lookup`), deployId(`rho:rchain:deployId`), stored, ret';
  return `new ${names} in {
  lookup!(\`${uri}\`, *stored) |
  for (@record <- stored) {
    new capsCh in {
      ${unwrapLookup} |
      for (@caps <- capsCh) {
        match caps {
          {"${facet}": found, ..._} => {
            ${call} |
            for (@answer <- ret) { deployId!(answer) }
          }
          _ => { deployId!(${missing}) }
        }
      }
    }
  }
}`;
}

/**
 * A publish deploy. It must be signed by the REV key for `address`. It also
 * writes the card to the direct name byoid:rev:<address>, which readers use
 * without a deploy; both go in one block.
 */
export function publishProgram(uri, address, value) {
  checkUri(uri);
  const addr = checkAddress(address);
  const card = checkCardValue(value);
  const publish = callProgram(
    uri,
    'publish',
    `@found!(*deployerId, ["${addr}", "${card}"], *ret)`,
    { signed: true },
  );
  return `@"${revAnchorName(addr)}"!("${card}") |\n${publish}`;
}

/** A read deploy for the stored card of `address`. */
export function readProgram(uri, address) {
  checkUri(uri);
  const addr = checkAddress(address);
  return callProgram(uri, 'read', `@found!(["${addr}"], *ret)`, { signed: false });
}

function strings(value, out = []) {
  if (typeof value === 'string') out.push(value);
  else if (Array.isArray(value)) value.forEach((item) => strings(item, out));
  else if (value && typeof value === 'object') Object.values(value).forEach((item) => strings(item, out));
  return out;
}

/** The registry URI an install deploy answered, or null. */
export function installedUri(deployResult) {
  for (const text of strings(deployResult)) {
    const match = text.match(/rho:id:[a-z0-9]{20,80}/);
    if (match) return match[0];
  }
  return null;
}

// The refusals the contract and the call programs can answer.
const REFUSALS = [
  'only the key that owns this REV address may publish its card',
  'address must be',
  'address and card must be strings',
  'publish takes',
  'read takes',
  'no BYOID registry at',
];

function isTrue(value) {
  return value === true || value?.ExprBool?.data === true;
}

/**
 * Whether a call's deploy result holds an answer {"ok": true, …}, in either the
 * node's RhoExpr encoding ({ExprMap: {data: {ok: {ExprBool: …}}}}) or plain JSON.
 */
export function registryAccepted(deployResult) {
  const seen = [deployResult];
  while (seen.length) {
    const value = seen.pop();
    if (Array.isArray(value)) seen.push(...value);
    else if (value && typeof value === 'object') {
      if (Object.prototype.hasOwnProperty.call(value, 'ok') && isTrue(value.ok)) return true;
      seen.push(...Object.values(value));
    }
  }
  return false;
}

/** The refusal in a call's deploy result, or null when it was accepted. */
export function registryRefusal(deployResult) {
  return strings(deployResult).find((text) => REFUSALS.some((prefix) => text.startsWith(prefix))) || null;
}

// A deploy whose outcome is not known yet: it was sent (or may have been) and
// has not been seen to succeed or fail. It may still land, so nothing may be
// sent in its place.
function settled(executed) {
  return executed?.state === 'success' || executed?.state === 'error';
}

/**
 * Publish a proof card: index it in the registry with a deploy signed by the
 * REV key (`owner`), or, when that is not possible, write the direct name alone
 * with the phlo payer (`payer`). Both are clients with submitDeploy and
 * waitForDeploy.
 *
 * The rules:
 * - "indexed" needs the registry's own {"ok": true}. A deploy that succeeded
 *   with no answer, or an answer this code cannot read, is "unconfirmed".
 * - The payer writes only when the owner's deploy is known not to have
 *   written: never sent, or sent and failed. An owner deploy that was sent
 *   but has not settled, or whose submission may have reached the node, is
 *   returned as pending with its deploy ID, and nothing else is sent.
 *
 * Answers {pending, submitted, executed, term, registry}. When pending is
 * true, executed is the last poll (or null) and the caller must not retry.
 */
export async function publishCardDeploys({ uri, address, value, owner, payer, directTerm }) {
  let registry = { status: uri ? 'pending' : 'not-installed', uri: uri || null, error: null, deployId: null };

  if (uri && owner) {
    const term = publishProgram(uri, address, value);
    let submitted = null;
    try {
      submitted = await owner.submitDeploy(term);
    } catch (error) {
      if (error?.maybeSubmitted) {
        return {
          pending: true,
          submitted: { deployId: error.deployId || null, term },
          executed: null,
          term,
          registry: { ...registry, status: 'unconfirmed', deployId: error.deployId || null, error: error.message },
        };
      }
      registry = { ...registry, status: 'failed', error: error?.message || String(error) };
    }
    if (submitted) {
      const executed = await owner.waitForDeploy(submitted.deployId);
      if (!settled(executed)) {
        return {
          pending: true,
          submitted,
          executed,
          term,
          registry: {
            ...registry,
            status: 'unconfirmed',
            deployId: submitted.deployId,
            error: `the deploy has not finished: ${executed?.error || executed?.state || 'no status'}`,
          },
        };
      }
      if (executed.state === 'success') {
        const refusal = registryRefusal(executed.result);
        const status = refusal ? 'refused' : registryAccepted(executed.result) ? 'indexed' : 'unconfirmed';
        return {
          pending: false,
          submitted,
          executed,
          term,
          registry: {
            ...registry,
            status,
            deployId: submitted.deployId,
            error: refusal || (status === 'unconfirmed' ? 'the registry did not answer {"ok": true}' : null),
          },
        };
      }
      // It ran and failed, so it wrote nothing: the fallback is safe.
      registry = {
        ...registry,
        status: 'failed',
        deployId: submitted.deployId,
        error: `the deploy did not execute: ${executed.error || executed.state}`,
      };
    }
  } else if (uri) {
    registry = { ...registry, status: 'skipped', error: 'the REV key for this address is not in this browser' };
  }

  let submitted;
  try {
    submitted = await payer.submitDeploy(directTerm);
  } catch (error) {
    if (error?.maybeSubmitted) {
      return {
        pending: true,
        submitted: { deployId: error.deployId || null, term: directTerm },
        executed: null,
        term: directTerm,
        registry,
      };
    }
    throw error;
  }
  const executed = await payer.waitForDeploy(submitted.deployId);
  return { pending: !settled(executed), submitted, executed, term: directTerm, registry };
}

const NOT_INSTALLED = 'no BYOID registry at';

/**
 * What a read probe of a recorded registry URI established:
 * - 'ok': the read deploy succeeded and the registry answered {"ok": true};
 * - 'missing': the read deploy succeeded and the URI resolved to nothing;
 * - 'unknown': anything else (a timeout, a failed deploy, no answer, an
 *   answer this code cannot read, or a refusal from something at that URI).
 * Only 'missing' justifies installing a new registry in place of the old one.
 */
export function probeVerdict(executed) {
  if (executed?.state !== 'success') return 'unknown';
  const refusal = registryRefusal(executed.result);
  if (refusal) return refusal.startsWith(NOT_INSTALLED) ? 'missing' : 'unknown';
  return registryAccepted(executed.result) ? 'ok' : 'unknown';
}

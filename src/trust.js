// BYOID trust rating: server-computed and authoritative.
//
// The rating is derived only from factors that are anchored in the canonical
// DID log and that verify against the current BYOID agent key:
//
//   * one factor for each distinct verified linked public-provider account,
//     distinct by (provider, subjectHash), worth 0, 1 or 2 by the account's
//     age and activity (src/factor-value.js);
//   * one factor for a valid REV proof card binding the DID to a REV address,
//     worth 1.
//
// Demo attestations (payload.demo === true) are reported as ignored and never
// count. The rating ladder applies to the total factor value:
// 2 / 4 / 8 / 16 -> ratings 1 / 2 / 3 / 4. The rules are in docs/factors.md.

import { jwsVerify, sha256B64url } from './crypto.js';
import { isRevAddress } from '../public/shared.js';
import { verifyProofCard } from '../public/rev-proof.js';
import { providerFactorValue } from './factor-value.js';

export const RATING_THRESHOLDS = Object.freeze([2, 4, 8, 16]);

export const RATING_LABELS = Object.freeze({
  0: 'Unrated',
  1: 'Starter',
  2: 'Established',
  3: 'Trusted',
  4: 'Highly trusted',
});

/** Map a total factor value onto the rating ladder: 0-1 -> 0, 2-3 -> 1, 4-7 -> 2, 8-15 -> 3, 16+ -> 4. */
export function ratingForFactors(factorCount) {
  const count = Number.isFinite(factorCount) ? Math.max(0, Math.floor(factorCount)) : 0;
  let rating = 0;
  for (const threshold of RATING_THRESHOLDS) {
    if (count >= threshold) rating += 1;
  }
  return rating;
}

/** The factor threshold needed for the next rating, or null at the top of the ladder. */
export function nextThreshold(rating) {
  if (!Number.isInteger(rating) || rating < 0 || rating >= RATING_THRESHOLDS.length) return null;
  return RATING_THRESHOLDS[rating];
}

/** Ladder metadata for display; the server sends this to the connect page. */
export function ratingLadder() {
  return [
    { rating: 0, minFactors: 0, maxFactors: 1, label: RATING_LABELS[0] },
    { rating: 1, minFactors: 2, maxFactors: 3, label: RATING_LABELS[1] },
    { rating: 2, minFactors: 4, maxFactors: 7, label: RATING_LABELS[2] },
    { rating: 3, minFactors: 8, maxFactors: 15, label: RATING_LABELS[3] },
    { rating: 4, minFactors: 16, maxFactors: null, label: RATING_LABELS[4] },
  ];
}

function factorThresholdForRating(rating) {
  if (!Number.isInteger(rating) || rating <= 0) return 0;
  return RATING_THRESHOLDS[Math.min(rating, RATING_THRESHOLDS.length) - 1];
}

/**
 * Every kind of factor a person can choose from next, with what it is worth.
 * People pick the factors that suit them; nothing on this list is mandatory.
 * Planned kinds are listed so the person can see where the ladder goes; they
 * are worth 0 until they ship.
 */
export function factorOptions({ revCounted = false, tooNew = 0 } = {}) {
  return [
    {
      id: 'provider',
      label: 'Link another account (Google, GitHub, Facebook or Apple)',
      value: '1 each; a GitHub account 2+ years old with public activity is worth 2',
      available: true,
      note: tooNew > 0
        ? 'Accounts under 30 days old are shown but count only once they are older.'
        : 'Each distinct account counts, including a second account on the same provider.',
    },
    {
      id: 'rev',
      label: 'Publish a REV proof card',
      value: '1',
      available: !revCounted,
      note: revCounted ? 'Already counted.' : 'Binds a REV address to this DID, signed by both keys.',
    },
    { id: 'passkey', label: 'Protect your key with a passkey', value: 'planned (#10)', available: false, note: 'Also helps you recover access.' },
    { id: 'peer', label: 'Get vouched for by people who know you', value: 'planned (#9)', available: false, note: 'Weighted by the vouchers\' own standing.' },
    { id: 'guardians', label: 'Name recovery guardians', value: 'planned (#3)', available: false, note: 'Lets people you trust restore your identity.' },
  ];
}

function buildGuidance({
  rating,
  factorValue,
  requiredRating,
  resolutionValid,
  deactivated,
  demoIgnored,
  revCounted,
  tooNew,
}) {
  const threshold = nextThreshold(rating);
  const nextRating = threshold === null ? null : rating + 1;
  const factorsNeeded = threshold === null ? 0 : Math.max(0, threshold - factorValue);
  const targetThreshold = factorThresholdForRating(requiredRating);
  const factorsNeededForRequirement = rating >= requiredRating ? 0 : Math.max(0, targetThreshold - factorValue);
  const requirementMet = rating >= requiredRating;
  const suggestions = [];

  if (deactivated) {
    suggestions.push('This DID is deactivated, so it cannot accrue trust.');
  } else if (!resolutionValid) {
    suggestions.push('Anchor this DID event log on rholo before any factor can count.');
  }

  if (rating === 4) {
    suggestions.push('Your rating is 4, the highest level on the ladder.');
  } else {
    suggestions.push(
      `Add ${factorsNeeded} more point${factorsNeeded === 1 ? '' : 's'} to reach rating ${nextRating} (${threshold} points). Choose any of the factors below.`,
    );
    suggestions.push(
      'Link another verified public-provider account (Google, GitHub, Facebook or Apple); each distinct account adds 1, and an established, active GitHub account adds 2.',
    );
    if (tooNew > 0) {
      suggestions.push(
        `${tooNew} linked account${tooNew === 1 ? ' is' : 's are'} under 30 days old and will count once older.`,
      );
    }
    if (!revCounted) {
      suggestions.push('Publish a REV proof card binding a REV address to this DID (1 factor).');
    }
    if (demoIgnored > 0) {
      suggestions.push(
        'Demo provider links are shown for context only and never count; connect a live provider account to add a factor.',
      );
    }
  }

  if (!requirementMet) {
    suggestions.push(
      `This app requires rating ${requiredRating}; your current rating is ${rating}.`,
    );
  }

  return {
    requiredRating,
    requirementMet,
    nextRating,
    nextThreshold: threshold,
    factorsNeeded,
    factorsNeededForRequirement,
    suggestions,
    options: factorOptions({ revCounted, tooNew }),
  };
}

async function verifyAttestationForLink({ agent, compact, did, link }) {
  let verified;
  if (typeof agent?.verifyAttestation === 'function') {
    verified = await agent.verifyAttestation(compact);
  } else {
    const result = await jwsVerify(agent?.publicJwk, compact);
    verified = result.ok && result.header?.alg === 'ES256' && result.header?.kid === agent?.kid
      ? result
      : { ok: false, error: 'invalid signature' };
  }
  if (!verified?.ok) return { ok: false, reason: 'attestation-invalid' };
  const payload = verified.payload || {};
  if (payload.sub !== did) return { ok: false, reason: 'attestation-mismatch' };
  if (payload.provider !== link.provider) return { ok: false, reason: 'attestation-mismatch' };
  if (payload.providerSubjectHash !== link.subjectHash) return { ok: false, reason: 'attestation-mismatch' };
  return { ok: true, payload };
}

/**
 * Evaluate the trust rating for one DID.
 *
 * @param {object} options
 * @param {string} options.did
 * @param {object|null} options.resolution  canonical resolution for `did` (anchors.resolve)
 * @param {object} options.agent            BYOID agent (publicJwk, kid, verifyAttestation, fingerprint)
 * @param {string[]} [options.attestations] compact JWS attestations supplied by the wallet
 * @param {string|null} [options.revAddress] REV address named by the wallet's proof card
 * @param {object[]} [options.revCards]      parsed proof cards read from byoid:rev:<address>
 * @param {string|null} [options.genesisHash] genesis of the chain the cards were read from; no card counts without it
 * @param {number} [options.requiredRating]  minimum rating requested by the relying app
 * @param {number} [options.nowMs]           clock used to age provider accounts
 */
export async function evaluateTrust({
  did,
  resolution = null,
  agent,
  attestations = [],
  revAddress = null,
  revCards = [],
  genesisHash = null,
  requiredRating = 0,
  nowMs = Date.now(),
} = {}) {
  const deactivated = Boolean(resolution?.status?.deactivated);
  const resolutionValid = Boolean(
    resolution?.status?.valid && resolution?.did === did && !deactivated,
  );

  const counted = [];
  const ignored = [];
  const countedKeys = new Set();

  const supplied = [];
  for (const compact of Array.isArray(attestations) ? attestations : []) {
    if (typeof compact !== 'string' || !compact) continue;
    supplied.push({ compact, hash: await sha256B64url(compact) });
  }

  if (resolutionValid) {
    for (const link of Array.isArray(resolution.links) ? resolution.links : []) {
      if (!link || typeof link.provider !== 'string' || typeof link.subjectHash !== 'string') continue;
      const key = `${link.provider}\u0000${link.subjectHash}`;
      const base = {
        type: 'provider',
        provider: link.provider,
        subjectHash: link.subjectHash,
        attestationHash: link.attestationHash || null,
        linkedAt: link.linkedAt || null,
        eventId: link.eventId || null,
      };
      const candidates = supplied.filter((item) => item.hash === link.attestationHash);
      let verified = null;
      let failure = null;
      for (const candidate of candidates) {
        const result = await verifyAttestationForLink({
          agent,
          compact: candidate.compact,
          did,
          link,
        });
        if (result.ok) {
          verified = result;
          break;
        }
        failure = failure || result.reason;
      }
      if (!verified) {
        const reason = candidates.length ? failure || 'attestation-invalid' : 'attestation-missing';
        ignored.push({
          ...base,
          reason,
          demo: false,
          label: reason === 'attestation-missing'
            ? 'attestation not supplied, not counted'
            : 'attestation did not verify, not counted',
        });
        continue;
      }
      if (verified.payload.demo === true) {
        ignored.push({ ...base, reason: 'demo', demo: true, label: 'demo, not counted' });
        continue;
      }
      if (countedKeys.has(key)) continue;
      countedKeys.add(key);
      const worth = providerFactorValue(verified.payload, nowMs);
      const valued = {
        ...base,
        value: worth.value,
        valueBasis: worth.basis,
        accountCreatedMonth: verified.payload.accountCreatedMonth ?? null,
        accountActivity: worth.activity,
      };
      if (worth.value === 0) {
        ignored.push({
          ...valued,
          reason: worth.reason,
          demo: false,
          label: 'account under 30 days old, not counted yet',
        });
        continue;
      }
      counted.push({ ...valued, label: `${link.provider} account` });
    }
  }

  const revTarget = typeof revAddress === 'string' && revAddress.trim() ? revAddress.trim() : null;
  const rev = { address: revTarget, counted: false, reason: null, cardsChecked: 0 };
  if (!revTarget) {
    rev.reason = 'not-supplied';
  } else if (!isRevAddress(revTarget)) {
    rev.reason = 'invalid-address';
  } else if (!resolutionValid) {
    rev.reason = deactivated ? 'did-deactivated' : 'did-not-anchored';
  } else {
    const cards = Array.isArray(revCards) ? revCards : [];
    rev.cardsChecked = cards.length;
    const matching = cards.filter((card) => card && typeof card === 'object' && card.did === did);
    let validCard = false;
    for (const card of matching) {
      const result = await verifyProofCard({
        card,
        address: revTarget,
        resolution,
        agent,
        genesisHash,
      });
      if (result.ok) {
        validCard = true;
        break;
      }
    }
    if (validCard) {
      rev.counted = true;
      counted.push({
        type: 'rev',
        address: revTarget,
        label: 'REV proof card',
        value: 1,
        valueBasis: 'REV proof card signed by the DID key and the REV key',
      });
    } else if (matching.length) {
      rev.reason = 'card-invalid';
    } else {
      rev.reason = cards.length ? 'card-did-mismatch' : 'card-missing';
    }
  }

  const factorCount = counted.length;
  const factorValue = counted.reduce((sum, factor) => sum + factor.value, 0);
  const rating = ratingForFactors(factorValue);
  const demoIgnored = ignored.filter((entry) => entry.reason === 'demo').length;
  const tooNew = ignored.filter((entry) => entry.reason === 'account-too-new').length;
  const guidance = buildGuidance({
    rating,
    factorValue,
    tooNew,
    requiredRating: Number.isInteger(requiredRating) ? requiredRating : 0,
    resolutionValid,
    deactivated,
    demoIgnored,
    revCounted: rev.counted,
  });

  return {
    did,
    didAnchored: resolutionValid,
    didDeactivated: deactivated,
    factorCount,
    factorValue,
    rating,
    ladder: ratingLadder(),
    factors: counted,
    ignored,
    revProof: rev,
    guidance,
  };
}

// BYOID trust rating: server-computed and authoritative.
//
// The rating is derived only from factors that are anchored in the canonical
// DID log and that verify against the current BYOID agent key:
//
//   * one factor for each distinct verified linked public-provider account,
//     distinct by (provider, subjectHash);
//   * one factor for a valid REV proof card binding the DID to a REV address.
//
// Demo attestations (payload.demo === true) are reported as ignored and never
// count. The rating ladder is 2 / 4 / 8 / 16 factors -> ratings 1 / 2 / 3 / 4.

import { jwsVerify, sha256B64url } from './crypto.js';
import { isRevAddress } from '../public/shared.js';
import { verifyProofCard } from '../public/rev-proof.js';

export const RATING_THRESHOLDS = Object.freeze([2, 4, 8, 16]);

export const RATING_LABELS = Object.freeze({
  0: 'Unrated',
  1: 'Starter',
  2: 'Established',
  3: 'Trusted',
  4: 'Highly trusted',
});

/** Map a factor count onto the rating ladder: 0-1 -> 0, 2-3 -> 1, 4-7 -> 2, 8-15 -> 3, 16+ -> 4. */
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

function buildGuidance({
  rating,
  factorCount,
  requiredRating,
  resolutionValid,
  deactivated,
  demoIgnored,
  revCounted,
}) {
  const threshold = nextThreshold(rating);
  const nextRating = threshold === null ? null : rating + 1;
  const factorsNeeded = threshold === null ? 0 : Math.max(0, threshold - factorCount);
  const targetThreshold = factorThresholdForRating(requiredRating);
  const factorsNeededForRequirement = rating >= requiredRating ? 0 : Math.max(0, targetThreshold - factorCount);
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
      `Add ${factorsNeeded} more factor${factorsNeeded === 1 ? '' : 's'} to reach rating ${nextRating} (${threshold} factors).`,
    );
    suggestions.push(
      'Link another verified public-provider account (Google, GitHub, Facebook or Apple); each distinct account adds 1 factor.',
    );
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
 * @param {number} [options.requiredRating]  minimum rating requested by the relying app
 */
export async function evaluateTrust({
  did,
  resolution = null,
  agent,
  attestations = [],
  revAddress = null,
  revCards = [],
  requiredRating = 0,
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
      counted.push({ ...base, label: `${link.provider} account` });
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
      });
      if (result.ok) {
        validCard = true;
        break;
      }
    }
    if (validCard) {
      rev.counted = true;
      counted.push({ type: 'rev', address: revTarget, label: 'REV proof card' });
    } else if (matching.length) {
      rev.reason = 'card-invalid';
    } else {
      rev.reason = cards.length ? 'card-did-mismatch' : 'card-missing';
    }
  }

  const factorCount = counted.length;
  const rating = ratingForFactors(factorCount);
  const demoIgnored = ignored.filter((entry) => entry.reason === 'demo').length;
  const guidance = buildGuidance({
    rating,
    factorCount,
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
    rating,
    ladder: ratingLadder(),
    factors: counted,
    ignored,
    revProof: rev,
    guidance,
  };
}

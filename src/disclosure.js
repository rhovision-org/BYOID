// What a person chooses to share when connecting an app.
//
// Each disclosure is one field (email, handle or name) of one linked account,
// so two email addresses from two verified logins are two separate choices.
// The wallet already holds, for each linked account, the agent's attestation
// (hashes of the provider's profile) and the raw profile values. A disclosure
// carries the value plus that attestation; the server checks the value
// against the attested hash and the link against the anchored DID log.

import { sha256B64url } from './crypto.js';
import { hashField } from '../public/shared.js';

export const DISCLOSABLE_FIELDS = Object.freeze(['email', 'handle', 'name']);
export const MAX_DISCLOSURES = 16;

// Which disclosures each OIDC scope asks for.
export const SCOPE_FIELDS = Object.freeze({
  email: ['email'],
  profile: ['handle', 'name'],
});

const HASH_KEY = { email: 'emailHash', handle: 'handleHash', name: 'nameHash' };

/** Fields an app requested through its scope string. */
export function requestedFields(scope = '') {
  const fields = new Set();
  for (const value of String(scope).split(/\s+/)) {
    for (const field of SCOPE_FIELDS[value] || []) fields.add(field);
  }
  return [...fields];
}

/** The part of a disclosure that the DID-key signature covers. */
export function shareEntry(disclosure) {
  return {
    provider: disclosure.provider,
    subjectHash: disclosure.subjectHash,
    field: disclosure.field,
    value: disclosure.value,
  };
}

/** Shape check, before any crypto. Returns an error message or null. */
export function disclosureShapeError(list) {
  if (!Array.isArray(list) || list.length > MAX_DISCLOSURES) {
    return `disclosures must be an array of at most ${MAX_DISCLOSURES} entries`;
  }
  for (const item of list) {
    if (
      !item ||
      typeof item !== 'object' ||
      typeof item.provider !== 'string' ||
      typeof item.subjectHash !== 'string' ||
      typeof item.attestation !== 'string' ||
      typeof item.attestationHash !== 'string' ||
      !DISCLOSABLE_FIELDS.includes(item.field) ||
      typeof item.value !== 'string' ||
      !item.value ||
      item.value.length > 320
    ) {
      return 'each disclosure needs provider, subjectHash, attestation, attestationHash, a field (email, handle or name) and a value';
    }
  }
  return null;
}

/**
 * Verify disclosures for `did` and group them into ID-token account entries.
 * Throws an Error with a plain message on the first one that fails.
 */
export async function verifyDisclosures({ did, disclosures, resolution, agent }) {
  const accounts = new Map();
  for (const item of disclosures) {
    const label = `the ${item.field} from your ${item.provider} account`;
    const verified = await agent.verifyAttestation(item.attestation);
    const payload = verified?.ok ? verified.payload : null;
    if (
      !payload ||
      payload.sub !== did ||
      payload.provider !== item.provider ||
      payload.providerSubjectHash !== item.subjectHash
    ) {
      throw new Error(`${label} is not backed by a valid BYOID attestation for this DID`);
    }
    if ((await sha256B64url(item.attestation)) !== item.attestationHash) {
      throw new Error(`${label} does not match its attestation hash`);
    }
    const anchored = (resolution.links || []).some(
      (link) =>
        link.provider === item.provider &&
        link.subjectHash === item.subjectHash &&
        link.attestationHash === item.attestationHash,
    );
    if (!anchored) {
      throw new Error(`${label} comes from a link that is not anchored in your DID log`);
    }
    if ((await hashField(item.field, item.value)) !== payload[HASH_KEY[item.field]]) {
      throw new Error(`${label} does not match what the provider reported when you linked it`);
    }

    const key = `${item.provider}\u0000${item.subjectHash}`;
    const entry = accounts.get(key) || { provider: item.provider };
    entry[item.field] = item.value;
    if (item.field === 'email') entry.email_verified = payload.emailVerified === true;
    if (payload.demo === true) entry.demo = true;
    accounts.set(key, entry);
  }
  return [...accounts.values()];
}

/**
 * Standard OIDC claims for the requested scopes, taken from what was shared:
 * the first verified email (else the first email), the first handle and name.
 */
export function standardClaims(scope, accounts) {
  const claims = {};
  const fields = requestedFields(scope);
  if (fields.includes('email')) {
    const withEmail = accounts.filter((account) => account.email);
    const chosen = withEmail.find((account) => account.email_verified) || withEmail[0];
    if (chosen) {
      claims.email = chosen.email;
      claims.email_verified = chosen.email_verified === true;
    }
  }
  if (fields.includes('handle')) {
    const chosen = accounts.find((account) => account.handle);
    if (chosen) claims.preferred_username = chosen.handle;
  }
  if (fields.includes('name')) {
    const chosen = accounts.find((account) => account.name);
    if (chosen) claims.name = chosen.name;
  }
  return claims;
}

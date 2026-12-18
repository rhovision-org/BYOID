// How much one factor is worth.
//
// A factor that is cheap to create should count for less than one that took
// years to build. Until the shared MrE scorer replaces these rules of thumb
// (#11), a verified provider account is worth:
//
//   * 0 while the provider says it is under NEW_ACCOUNT_DAYS old (it starts
//     counting on its own once it is old enough);
//   * 2 once it is at least ESTABLISHED_ACCOUNT_DAYS old *and* active;
//   * 1 otherwise, including when the provider does not tell us its age.
//
// Only GitHub reports an account's creation date and public activity today.
// Google, Facebook and Apple do not, so their accounts are worth 1.
//
// The agent attests coarse signals only: the creation month (not the day) and
// an activity bucket (not the counts). The attestation itself stays in the
// wallet; only its hash is anchored.

export const NEW_ACCOUNT_DAYS = 30;
export const ESTABLISHED_ACCOUNT_DAYS = 730;
export const ACTIVE_THRESHOLD = 10;

const DAY_MS = 24 * 60 * 60 * 1000;
const MONTH_RE = /^(\d{4})-(0[1-9]|1[0-2])$/;

/** Reduce a creation timestamp to its UTC month, `YYYY-MM`, or null. */
export function creationMonth(value) {
  if (typeof value !== 'string' || !value) return null;
  const ms = Date.parse(value);
  if (!Number.isFinite(ms)) return null;
  const date = new Date(ms);
  return `${date.getUTCFullYear()}-${String(date.getUTCMonth() + 1).padStart(2, '0')}`;
}

/** Bucket public activity: none (0), some (1-9) or active (10+). Null if unknown. */
export function activityBucket(count) {
  if (!Number.isFinite(count) || count < 0) return null;
  if (count === 0) return 'none';
  return count >= ACTIVE_THRESHOLD ? 'active' : 'some';
}

/** The coarse account signals the agent attests for a provider profile. */
export function accountSignals(profile = {}) {
  const repos = Number.isFinite(profile.publicRepos) ? profile.publicRepos : null;
  const followers = Number.isFinite(profile.followers) ? profile.followers : null;
  const activity = repos === null && followers === null ? null : (repos || 0) + (followers || 0);
  return {
    accountCreatedMonth: creationMonth(profile.accountCreatedAt),
    accountActivity: activity === null ? null : activityBucket(activity),
  };
}

/**
 * The youngest the account can be, in whole days, given only its creation
 * month: measured from the first day of the following month. Null if unknown.
 */
export function minimumAgeDays(month, nowMs) {
  const match = typeof month === 'string' ? MONTH_RE.exec(month) : null;
  if (!match || !Number.isFinite(nowMs)) return null;
  const year = Number(match[1]);
  const monthIndex = Number(match[2]); // 1-12; as a 0-based index this is the next month
  const endOfMonth = Date.UTC(year, monthIndex, 1);
  return Math.floor((nowMs - endOfMonth) / DAY_MS);
}

/**
 * Value one verified provider account from its attestation payload.
 * Returns { value, basis, reason? } where reason is set when value is 0.
 */
export function providerFactorValue(payload = {}, nowMs = Date.now()) {
  const ageDays = minimumAgeDays(payload.accountCreatedMonth, nowMs);
  const activity = payload.accountActivity ?? null;
  if (ageDays === null) {
    return { value: 1, basis: 'account age not reported by the provider', ageDays: null, activity };
  }
  if (ageDays < NEW_ACCOUNT_DAYS) {
    return {
      value: 0,
      basis: `account is under ${NEW_ACCOUNT_DAYS} days old; it counts once it is older`,
      reason: 'account-too-new',
      ageDays,
      activity,
    };
  }
  if (ageDays >= ESTABLISHED_ACCOUNT_DAYS && activity === 'active') {
    return { value: 2, basis: 'established account (2+ years) with public activity', ageDays, activity };
  }
  return {
    value: 1,
    basis: ageDays >= ESTABLISHED_ACCOUNT_DAYS
      ? 'established account (2+ years); public activity would make it worth 2'
      : 'account is under 2 years old',
    ageDays,
    activity,
  };
}

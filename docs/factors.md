# Factors, trust rating and recovery: the rules

This page is the rulebook for how a BYOID identity grows. It says which
factors exist, what each is worth, how the rating is computed, what the
"I am human" declaration means and how an identity is recovered. Every rule
says what enforces it today, or that it is planned. When a rule changes, this
page and [DECISIONS.md](../DECISIONS.md) change in the same pull request.

## The direction

1. **Start with nothing but a key.** Creating a `did:byoid` needs no account,
   email or payment. A new identity has rating 0 and can already sign.
2. **Add factors one at a time.** Each factor is a separate, small step that
   adds points. Nothing beyond the key is mandatory.
3. **Maximise choice.** Every factor kind counts toward the same ladder, so a
   person without a GitHub account can climb with Google, a REV card, a
   passkey or people who know them. No single provider, company or community
   is a gatekeeper.
4. **Guide every step.** Wherever a rating is shown, BYOID also shows the
   points needed for the next rating and every factor the person can choose,
   with what it is worth and why. Planned kinds are shown as planned.
5. **Make factors serve recovery too.** The factors that build trust are also
   the paths back in when a key is lost (see [Recovery](#recovery)).

## The ladder

| Rating | Points | Label |
| --- | --- | --- |
| 0 | 0–1 | Unrated |
| 1 | 2–3 | Starter |
| 2 | 4–7 | Established |
| 3 | 8–15 | Trusted |
| 4 | 16+ | Highly trusted |

Enforced by `ratingForFactors` in `src/trust.js`; the server computes the
rating and a relying app receives it as `byoid_trust` (with `byoid_points` and
`byoid_factors`) in an ID token signed by the BYOID agent. The doubling
thresholds are a rule of thumb until the shared MrE scorer replaces them
([#11](https://github.com/rhovision-org/BYOID/issues/11)).

## Factor catalogue

| Factor | Status | Points | What it shows | Helps recovery | Issue |
| --- | --- | --- | --- | --- | --- |
| Verified provider account (Google, GitHub, Facebook, Apple) | Live | 0, 1 or 2 (see [value](#what-a-factor-is-worth)) | Control of an account that a provider verified | Planned: re-prove accounts as one recovery path | PR #26 |
| REV proof card | Live | 1 | Control of a REV address, signed by the DID key and the REV key | No | [#14](https://github.com/rhovision-org/BYOID/issues/14) |
| Passkey or device key protecting the DID key | Planned | 1 | The key is held by a device the person unlocks | Yes: a synced passkey survives a lost browser | [#10](https://github.com/rhovision-org/BYOID/issues/10) |
| Recovery set up (guardians or a safe key) | Planned | 1 | The identity can outlive one device | Yes | [#3](https://github.com/rhovision-org/BYOID/issues/3), [#23](https://github.com/rhovision-org/BYOID/issues/23) |
| Vouched for by people who know you | Planned | Weighted by the vouchers' own standing, capped | Other people stake their standing on you | Vouchers can be guardians | [#9](https://github.com/rhovision-org/BYOID/issues/9) |
| Credential from an issuer (over 21, member of, employee of) | Planned | Set per issuer | A third party checked a fact | No | [#6](https://github.com/rhovision-org/BYOID/issues/6) |
| Certified email (separate certifier service) | Planned | 1, unless a counted login already provides that address | Control of a mailbox | Planned: a recovery contact | [#29](https://github.com/rhovision-org/BYOID/issues/29) |
| Domain or website ownership | Planned | 1 | Control of a DNS name | No | [#24](https://github.com/rhovision-org/BYOID/issues/24) |
| "I am human" declaration (optional) | Live (Connect) | 0 | A self-declared, signed statement, not a proof | No | PR #27 |

Demo provider links never count, and there is no conversion of demo evidence
into real evidence (enforced in `evaluateTrust`).

## What a factor is worth

A factor that took years to build is worth more than one created this
morning. Until MrE scoring lands, the rules of thumb are:

- **New accounts wait.** A provider account under 30 days old is worth 0. It
  is shown as "not counted yet" and starts counting on its own once it is old
  enough, with no new link needed.
- **Established, active accounts count double.** An account at least 2 years
  old with public activity (10 or more public repositories and followers
  combined) is worth 2.
- **Everything else is worth 1**, including accounts whose provider does not
  report an age. Today only GitHub reports one; Google, Facebook and Apple do
  not.
- **Distinct accounts count separately.** A second account on the same
  provider counts; re-linking the same account does not. Distinctness is by
  provider and a hash of the provider's subject id.
- **Age is never overstated.** Age is measured from the end of the account's
  creation month.

Enforced by `providerFactorValue` in `src/factor-value.js`. The BYOID agent
attests only coarse signals: the creation month (not the day) and an activity
bucket (none, some, active), never the counts. The attestation stays in the
person's wallet; only its hash is anchored on chain.

**Planned value rules:**

- *Age of the BYOID identity itself* and of each factor's link, so that a
  burst of new links on a new DID is worth less than links added over months.
- *A cap per provider* (for example 4 points), so that many accounts on one
  provider cannot alone reach a high rating.
- *Vouching weight* from the voucher's own rating, so that a ring of fresh
  identities vouching for each other adds little ([#9](https://github.com/rhovision-org/BYOID/issues/9), [#18](https://github.com/rhovision-org/BYOID/issues/18)).
- *Activity over time* (recent use, not only totals), once a provider or
  attestation exposes it without revealing the activity itself.
- *Stake*: the REV card is cheap today; later it should require more, such as
  a minimum balance held for a period.

## The "I am human" declaration

Connect with BYOID offers an **optional** checkbox: *I am a human being, I am
approving this myself, and this DID is mine.* Approve works without it.

- **What enforces it.** If the person ticks it, the page signs the consent
  together with the declaration and sends `declared: true`; the server verifies
  the DID-key signature over both (`HUMAN_DECLARATION` in `src/oauth.js`) and
  only then puts `byoid_self_declared_human: true` in the ID token. Without it,
  the claim is absent.
- **What it does not do.** It is not proof of personhood and is not verified.
  A script that holds the key can sign it too, so it adds **0 points**. The
  claim's name says "self-declared" so no app mistakes it for a check.
- **Why keep it.** It costs the person one click and gives an app a signed,
  attributable statement rather than nothing. Its real weight arrives with
  vouching and personhood ([#9](https://github.com/rhovision-org/BYOID/issues/9),
  [#21](https://github.com/rhovision-org/BYOID/issues/21)): a community that
  learns the DID is a script can point to the signature, and rhogov's web of
  trust can censure the REV key bound to it by its REV card. Until then it is a
  statement, nothing more.
- **Planned.** Record the declaration once in the DID log (rather than per
  connection), and let a person withdraw it.

Proof that one person holds one identity is a separate, harder problem:
vouching from trusted keys plus a personhood nullifier
([#18](https://github.com/rhovision-org/BYOID/issues/18),
[#21](https://github.com/rhovision-org/BYOID/issues/21)). As proposed in #21,
completing personhood can be rewarded with REV in steps, one for each
milestone reached.

## Email certification

Today an email reaches an app only as part of a provider login (Google,
GitHub and so on), and only if that provider marked it verified. People also
need to prove an address no provider vouches for, such as a work email. That
is planned as a **separate, pluggable email certifier**, not part of core
BYOID:

- **Its own small service**, with its own key and its own DID. Core BYOID gets
  no mail credentials, no outbound mail and no address book.
- **Flow.** The wallet sends `{ did, email }`; the certifier mails a one-time
  code; the wallet returns the code with a DID-key signature over
  `{ did, email, nonce }`; the certifier returns a signed attestation in the
  same shape as a provider link (provider `email`, hashes only,
  `emailVerified: true`). The wallet anchors it as a link, and from then on it
  is shared and checked exactly like a login's email: one checkbox per address.
- **Stateless.** The certifier keeps only what rate limiting needs (a hash of
  the address, briefly), never a log of addresses.
- **Anyone can run one.** Apps and BYOID's trust rating decide which
  certifier keys they accept. BYOID would run one default instance. Sending
  mail still means trusting a mail-delivery company with the address in
  transit; that is the trade-off, and it is why the certifier is separate.
- **Worth 1 point** for a certified address no counted login already
  provides, so the same address does not count twice.
- **Later:** a DKIM-based mail proof (as zkEmail does) needs no certifier at
  all, at the cost of a slower, harder flow; a possible extra factor.

Planned in [#29](https://github.com/rhovision-org/BYOID/issues/29).

## Recovery

Today a lost browser means a lost identity unless the person exported a
backup file. Recovery is built in layers, so each person can pick what suits
them, and setting one up is itself a factor.

| Layer | How it works | Status |
| --- | --- | --- |
| Backup file | Export the wallet and keep it safe | Live |
| Passkey-protected key | The DID key is wrapped by a passkey, which the platform syncs across the person's devices | Planned, [#10](https://github.com/rhovision-org/BYOID/issues/10) |
| Key rotation | A `rotate` event in the DID log installs a new key while keeping the DID, its links and its history | Planned, [#2](https://github.com/rhovision-org/BYOID/issues/2); every layer below needs it |
| Guardians | K of N people the person named approve a `recover` event, which installs a new key after a delay the current key can cancel | Planned, [#3](https://github.com/rhovision-org/BYOID/issues/3) |
| Safe key | The key is split into N Shamir shares held by trustees; any K rebuild it. No contract needed, works with any key | Planned, [#23](https://github.com/rhovision-org/BYOID/issues/23) |
| Re-proving factors | Signing in again to enough previously linked accounts can open a recovery, with the same delay and cancel window | Proposed; weaker than guardians because providers can be phished or taken over, so it should count as one guardian, not replace them |

Rules every recovery path must keep:

1. **A delay the real owner can cancel.** No path installs a new key
   instantly, and the current key can always cancel during the delay.
2. **The DID survives.** Recovery rotates the key; it does not create a new
   identity, so factors, vouches and history carry over.
3. **Recovery is visible.** A pending recovery is an event in the DID log and
   is shown to relying apps, which may hold the rating at its old value, or
   lower, until the delay ends.
4. **No custodian.** BYOID's own agent is never a guardian by default and
   never holds a share.

## Guidance rules

Wherever BYOID shows a rating (today: the Connect page; later: the wallet):

- show the current points, the next threshold and the points still needed;
- list every factor kind with its value, including planned ones marked as
  planned, and never imply that one kind is required;
- say why something does not count ("demo", "account under 30 days old",
  "attestation not supplied") and what would make it count;
- explain trade-offs in plain words rather than hiding them.

Enforced by `buildGuidance` and `factorOptions` in `src/trust.js`.

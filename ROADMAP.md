# BYOID Roadmap

Updated 2026-12-17. The issues and milestones on GitHub are the source of
truth; this page is the summary and the order.

The proof of concept already creates `did:byoid` identities in the browser,
anchors a signed event log on rholo, links OAuth accounts, issues credentials
with selective disclosure and publishes REV proof cards.

## Direction

**Add factors one at a time, with as much choice as possible, and guide every
step.** A new identity starts with nothing but a key. Each factor a person adds
(an account, a REV card, a passkey, people who vouch for them) earns points
toward a trust rating that apps can ask for. No factor is mandatory, and the
person is always shown every way to reach the next rating. The factors that
build trust also become the ways back in when a key is lost.

The rules (factor values, the ladder, the "I am human" declaration, recovery)
are in [docs/factors.md](docs/factors.md). The goals carry forward from the
FreeTrust and BYOID design work: own your identity, prove only what you choose,
recover it through people you trust, and check the important parts formally.

Phase 1 is deliberately narrow ([#24](https://github.com/rhovision-org/BYOID/issues/24)):
portable identity, linking several accounts, proofs, a shareable profile and
"Sign in with BYOID".

## In review

- PR [#26](https://github.com/rhovision-org/BYOID/pull/26) Connect with BYOID:
  OAuth/OIDC provider with a trust rating, factor values by account age and
  activity, an optional self-declared "I am human" statement and guided factor choice.
  First step of [#8](https://github.com/rhovision-org/BYOID/issues/8).
- PR [#25](https://github.com/rhovision-org/BYOID/pull/25) Harden the REV
  proof registry ([#14](https://github.com/rhovision-org/BYOID/issues/14)).

## Next: the factor ladder

In the order they unlock the most choice and recovery:

1. **Passkeys** protect the DID key and count as a factor
   ([#10](https://github.com/rhovision-org/BYOID/issues/10)).
2. **Key rotation** ([#2](https://github.com/rhovision-org/BYOID/issues/2)),
   which every recovery path needs.
3. **Recovery**: guardians with a delay the owner can cancel
   ([#3](https://github.com/rhovision-org/BYOID/issues/3)) and safe keys
   split among trustees ([#23](https://github.com/rhovision-org/BYOID/issues/23)).
   Setting one up counts as a factor.
4. **Vouching** by people, weighted by their own standing
   ([#9](https://github.com/rhovision-org/BYOID/issues/9)), and the key-to-DID
   trust lookup for QLF and rhogov
   ([#18](https://github.com/rhovision-org/BYOID/issues/18)).
5. **Certified claims** from pluggable certifiers through one interface and
   an on-chain certifier registry, email first, then phone and domain
   ([#29](https://github.com/rhovision-org/BYOID/issues/29)).
6. **Factor value rules** still planned in docs/factors.md: identity age, a
   cap per provider, activity over time, stake behind the REV card.
7. **Personhood and the REV grant**, given in steps as each milestone is
   reached ([#21](https://github.com/rhovision-org/BYOID/issues/21)).
8. **Move to production** once the rating reaches 2 (4 points): the person
   re-presents their evidence, a registered evaluator signs off on the
   rating, and a sponsor pays for recording the DID on the production network,
   so no one has to buy REV first. This is the gate for the REV grant
   ([#30](https://github.com/rhovision-org/BYOID/issues/30), with #21).
9. **MrE scoring** replaces the doubling ladder
   ([#11](https://github.com/rhovision-org/BYOID/issues/11)).

## [M1 Identity core](https://github.com/rhovision-org/BYOID/milestone/1)

Make an identity something a person can keep for years.

- [#1](https://github.com/rhovision-org/BYOID/issues/1) Write the did:byoid method specification
- [#2](https://github.com/rhovision-org/BYOID/issues/2) Add key rotation to the DID event log
- [#3](https://github.com/rhovision-org/BYOID/issues/3) Account recovery with trusted guardians (needs #2)
- [#4](https://github.com/rhovision-org/BYOID/issues/4) Support off-chain DIDs alongside did:byoid
- [#5](https://github.com/rhovision-org/BYOID/issues/5) License: Apache-2.0, see [LICENSE](LICENSE)
- [#23](https://github.com/rhovision-org/BYOID/issues/23) Safe keys: K-of-N key resurrection (Shamir)
- [#24](https://github.com/rhovision-org/BYOID/issues/24) Epic: Phase 1 wedge

## [M2 Standard credentials](https://github.com/rhovision-org/BYOID/milestone/2)

Make credentials readable by other wallets and verifiers.

- [#6](https://github.com/rhovision-org/BYOID/issues/6) Align credentials with W3C VC 2.0 and SD-JWT VC
- [#7](https://github.com/rhovision-org/BYOID/issues/7) In-person QR presentation: prove over 21 without revealing identity (needs #6)
- [#8](https://github.com/rhovision-org/BYOID/issues/8) OpenID4VP and OpenID Connect integration (needs #6; OIDC sign-in starts in PR #26)

## [M3 Trust and risk](https://github.com/rhovision-org/BYOID/milestone/3)

Build trust between people and measure how much a claim can be relied on.

- [#9](https://github.com/rhovision-org/BYOID/issues/9) Web-of-trust peer attestations
- [#10](https://github.com/rhovision-org/BYOID/issues/10) Passkeys and user-chosen authentication factors
- [#11](https://github.com/rhovision-org/BYOID/issues/11) MrE risk scoring prototype (shared MrE work: [QLF#221](https://github.com/rhovision-org/quantum-logical-framework/issues/221), [quantum-os#260](https://github.com/rhovision-org/quantum-os/issues/260))
- [#12](https://github.com/rhovision-org/BYOID/issues/12) Capability-based authorization for shared data
- [#18](https://github.com/rhovision-org/BYOID/issues/18) BYOID as the trust measure for key-counted redundancy
- [#21](https://github.com/rhovision-org/BYOID/issues/21) One-time REV grant for each verified identity
- [#29](https://github.com/rhovision-org/BYOID/issues/29) Certify claims about a DID with pluggable certifiers (email first)
- [#30](https://github.com/rhovision-org/BYOID/issues/30) Move an identity to production once its rating is high enough

## [M4 Assurance and usability](https://github.com/rhovision-org/BYOID/milestone/4)

Show that it is safe and that ordinary people can use it.

- [#13](https://github.com/rhovision-org/BYOID/issues/13) Formal model of the DID event log and recovery protocol (needs #2, #3)
- [#14](https://github.com/rhovision-org/BYOID/issues/14) Verify the REV proof registry contract (PR #25)
- [#15](https://github.com/rhovision-org/BYOID/issues/15) Privacy review of public anchors
- [#16](https://github.com/rhovision-org/BYOID/issues/16) Usability testing with first users
- [#22](https://github.com/rhovision-org/BYOID/issues/22) Notary receipt, finality and timestamp semantics (spec: [docs/notary.md](docs/notary.md))

Milestones are ordered by dependency, not by date. Work in M3 and M4 can start
early where it does not depend on M1. An item marked `needs #N` has a hard
dependency on issue #N; other issue relationships are described in the issue
itself.

# Decisions

Choices that shape BYOID, newest first. Decisions that span several
rhovision-org repos are recorded in
[FreeTrust DECISIONS.md](https://github.com/rhovision-org/FreeTrust/blob/master/DECISIONS.md); this file
records BYOID's own.

| Date | Decision | Why | Where |
| --- | --- | --- | --- |
| 2026-12-17 | When signing in with BYOID, the person ticks which credentials to share beyond the DID; nothing is shared by default, and the signature binds exactly what was ticked | The person, not the app, decides what an app learns, and a credential can't be swapped after approval | [docs/oauth-provider.md](docs/oauth-provider.md) |
| 2026-12-17 | License BYOID under Apache-2.0 | A permissive license with a patent grant lets outside contributors and adopters join | [LICENSE](LICENSE), [#5](https://github.com/rhovision-org/BYOID/issues/5) |
| 2026-12-17 | Factors are added one at a time, any kind counts toward one ladder, and every rating is shown with all the ways to reach the next | Maximise choice: no provider or community is a gatekeeper, and a person always knows their next step | [docs/factors.md](docs/factors.md) |
| 2026-12-17 | The ladder counts points: an account under 30 days old is worth 0 until it ages, an established active account is worth 2, others 1 | A factor that took years to build is harder to fake than one made today; a rule of thumb until MrE scoring | [src/factor-value.js](src/factor-value.js), [#11](https://github.com/rhovision-org/BYOID/issues/11) |
| 2026-12-17 | "I am human" is an optional, self-declared signed statement worth 0 points; Approve never depends on it and the token claim is named `byoid_self_declared_human` | A checkbox cannot tell a person from a script, and a required one would read as a check; a signed statement can still be held to account once vouching exists | [docs/factors.md](docs/factors.md#the-i-am-human-declaration) |
| 2026-12-17 | Notary receipts prove integrity, attribution of the anchoring and order; block timestamps are unverified metadata | A verifier must not claim authorship, truth or a certified time it cannot establish | [docs/notary.md](docs/notary.md), [#22](https://github.com/rhovision-org/BYOID/issues/22) |
| 2026-12-16 | Trust ratings are server-computed from anchored factors; demo links are displayed as ignored and never count; approval needs a DID-key signature over a server consent | A relying app needs one authoritative rating, demo evidence must not buy trust, and public evidence alone must not mint a token for another DID | [docs/oauth-provider.md](docs/oauth-provider.md), [src/trust.js](src/trust.js) |
| 2026-11-09 | Use the shared MrE work for risk scoring instead of building a scorer here | Rooms, governance and identity need the same update, and nodes must agree exactly | [#11](https://github.com/rhovision-org/BYOID/issues/11), [QLF#221](https://github.com/rhovision-org/quantum-logical-framework/issues/221) |
| 2026-11-09 | Contracts authenticate callers by `deployerId`, are found by registry URI, reply on caller-created channels, and keep state grow-only where possible | Public string names can be overwritten or intercepted, and caller-supplied names prove nothing | [docs/contracts.md](docs/contracts.md) |
| 2026-11-09 | Bind a secp256k1 controller key to each DID until rholo can verify P-256 | DID keys are P-256, and rholo verifies only secp256k1 and ed25519 | [#1](https://github.com/rhovision-org/BYOID/issues/1), [rholo#560](https://github.com/rhovision-org/rholo/issues/560) |
| 2026-11-09 | Milestones are ordered by dependency, not by date | Work in later milestones can start early where it doesn't depend on earlier ones | [ROADMAP.md](ROADMAP.md) |
| 2026-11-06 | Support both on-chain (`did:byoid`) and off-chain DIDs | People can start without a chain write and anchor later | [#4](https://github.com/rhovision-org/BYOID/issues/4) |
| Before 2026-11 | DID keys are P-256, generated in the browser and kept in IndexedDB | WebCrypto supports P-256, and the private key never leaves the browser | [README](README.md) |
| Before 2026-11 | The DID event log lives at a public rholo name, and every reader verifies signatures and hash links | A public name is a bulletin board; trust comes from the signed chain, not write access | [src/anchor.js](src/anchor.js), [docs/did-method.md](docs/did-method.md) |
| Before 2026-11 | OAuth link attestations carry only hashes | Linking an account should not publish the handle or email | [README](README.md), [docs/rev-proofs.md](docs/rev-proofs.md) |

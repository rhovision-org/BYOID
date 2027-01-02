# BYOID

**Bring Your Own Identity** — software for interoperable self-sovereign identity.

This repository is for the development of open-source software realizing the BYOID vision: users own and control their identities and personas across systems, with strong privacy, interoperability, and user agency.

## Vision

Users should be able to:
- Prove identity once and reuse it across services
- Aggregate multiple personas under a single self-sovereign identity
- Control exposure of personal information (reducing provider liability)
- Build trustworthy pseudo-anonymous identities and reputation in webs of trust
- Use standards-compliant mechanisms (DIDs, OpenID Connect, OAuth 2.0, UMA, etc.)

The original living design document is available here:  
[BYOID Cooperatives current state (Google Doc)](https://docs.google.com/document/d/1S2ZCBFH_r8Qb8c2GNM6NsI9-JZZYhjDzwWTAKssFNCc/edit)

## Part of the RhoVision collective intelligence

RhoVision's vision is collective intelligence: autonomous people, and the bots that speak for them,
thinking and deciding together with no central server, so that a group is smarter than any one of its
members. **Autonomy is the key.** You own your identity, your story, your room and your vote; the
collective is what forms between members who stay themselves. **Trust is built, not assumed:** members vouch for each other, and those ratings form trust networks that weigh what each one says. **There is anonymity in numbers:** groups are people, and what a group shares outward is counts, statistics and results, protecting each member's privacy; anonymous voting within groups is planned for QuantumOS and for public or private chains. EIES research found four things a collective intelligence needs: **privacy, anonymity, autonomy and messaging**. Success follows Einstein's formula, A = x + y + z: work hard (easily), play hard, and keep your mouth shut. Whatever we say in public is a commitment open to criticism, so we speak freely in groups we trust. Personal goals and habits stay private ([success frameworks](https://github.com/rhovision-org/quantum-os/blob/main/docs/success-frameworks.md)). Joining it takes five moves:
**make your bot**, **open your room**, **invite people**, **form groups**, and **query your groups**.
[MyBot.md](https://github.com/rhovision-org/quantum-logical-framework/blob/main/MyBot.md#the-path-into-the-collective) walks through all five, starting with the bot.

**Where BYOID fits:** autonomy starts with identity. BYOID is how each member stays themselves across the collective: one identity you own, carried into every room, group and app, so the group can tell its members apart and weigh what each one says.

| Repository | Live | Its part in the collective |
|---|---|---|
| [quantum-os](https://github.com/rhovision-org/quantum-os) | [rhovision-org.github.io/quantum-os](https://rhovision-org.github.io/quantum-os/) | **Your room.** Peer-to-peer rooms where you invite people, form groups, poll and decide, with AI agents as members. Your bot runs here |
| [quantum-logical-framework](https://github.com/rhovision-org/quantum-logical-framework) | [rhovision-org.github.io/quantum-logical-framework](https://rhovision-org.github.io/quantum-logical-framework/) | **The logic underneath**, machine-checked in Lean. Home of [MyBot.md](https://github.com/rhovision-org/quantum-logical-framework/blob/main/MyBot.md), the guide to making your bot |
| [rhogov](https://github.com/rhovision-org/rhogov) | [rhovision-org.github.io/rhogov](https://rhovision-org.github.io/rhogov/) | **Groups that outlast a room**: membership, liquid democracy, trust and councils on chain |
| [rholo](https://github.com/rhovision-org/rholo) | [rholo.org](https://rholo.org) | **The record**: the chain node that keeps what a group decides when it has to last. Opt-in; rooms work without it |
| **BYOID** (this repository) | [rhovision-org.github.io/BYOID](https://rhovision-org.github.io/BYOID/) | **Your identity**, owned by you and carried into every room, group and app |
| [rhobuilder](https://github.com/rhovision-org/rhobuilder) | [rhovision-org.github.io/rhobuilder](https://rhovision-org.github.io/rhobuilder/) | **Your group's apps**: design the new part of a rholo app and reuse what already exists |
| [rhobuilder-studio](https://github.com/rhovision-org/rhobuilder-studio) | [rhovision-org.github.io/rhobuilder-studio](https://rhovision-org.github.io/rhobuilder-studio/) | **See an app design** and its races before anything is deployed, with no wallet |
| [r-gen](https://github.com/rhovision-org/r-gen) | [rhovision-org.github.io/r-gen](https://rhovision-org.github.io/r-gen/) | **Work a community judges together**: claims, validations and provenance (CoEngineers and Ingenesist) |
| [rhovision-org.github.io](https://github.com/rhovision-org/rhovision-org.github.io) | [rhovision-org.github.io](https://rhovision-org.github.io/) | **Rholang documentation**, the language the collective's contracts are written in |
| [jimscarver.github.io](https://github.com/jimscarver/jimscarver.github.io) | [jimscarver.com](https://jimscarver.com/) | **Jim's site.** Talk to Jimbot, the first bot, at [jimscarver.com/talk](https://jimscarver.com/talk/) |

## Technical Direction

- **DIDs on rholo**: Use [rholo](https://github.com/rhovision-org/rholo) (the Rust implementation of RChain / Rholang) as the substrate for decentralized identifiers. Rholo provides concurrent process execution, unforgeable names, capability-based security, and a content-addressed registry well-suited to self-sovereign identity.
- Self-sovereign user agent components that give users (and groups) control over their identity resources rather than relying on third-party interfaces.
- Interoperability with existing identity platforms and standards while prioritizing open-source partner projects.
- Privacy by default, with selective disclosure and user-managed authorization.

Historical related work includes the earlier [DigitalLifeCollective/byoid](https://github.com/DigitalLifeCollective/byoid) repository (which contained a DID-OAuth2 server component).

## Project Goals

1. Define and implement a rholo-based DID method (or extension of an existing RChain-related method such as `did:life`).
2. Build user-agent tooling for identity aggregation, credential management, and selective disclosure.
3. Provide reference integrations (OpenID Connect provider/relying party, OAuth2, etc.) that respect user control.
4. Document the architecture and make the system easy for ordinary users and communities to adopt.

## Live demos

**[byoid.rhobot.net](https://byoid.rhobot.net/)** — full live-OAuth app on
`rhobot-2`. Provider client secrets remain server-side in
`/etc/byoid/byoid.env`; they are never sent to the browser or committed to Git.
Deployment and secret-handling details are in
[docs/deploy-rhobot.md](docs/deploy-rhobot.md).

**[rhovision-org.github.io/BYOID](https://rhovision-org.github.io/BYOID/)** —
zero-install GitHub Pages demo. The browser generates a local devnet phlo key,
requests test REV from the playground faucet, signs and submits its own deploys,
and reads the DID event log back from the public tuple-space name. DID keys,
credentials and selective disclosure remain browser-local. OAuth provider
sign-in is simulated in demo mode because client secrets cannot live in a
static site.

## Run the full POC locally

The Node app performs live anchor reads and writes against the rholo playground.

```bash
npm install
npm start          # http://127.0.0.1:3000
npm test           # 66 unit/HTTP tests
npm run oauth:check
npm run example:connect   # sample relying app on http://127.0.0.1:4321 (needs npm start)
```

No credentials are required. Google, GitHub, Facebook and Apple run in demo mode
until you configure live OAuth in `.env` (see `.env.example` and
[docs/oauth.md](docs/oauth.md)). The Pages build remains demo-only because live
OAuth needs a server to hold client secrets and sign attestations.

### What the POC demonstrates

1. A P-256 keypair and `did:byoid` identifier generated in the browser; the
   private key never leaves IndexedDB.
2. A signed, hash-linked DID event log anchored at a public rholo name.
3. Demo or live OAuth linking for Google, GitHub, Facebook and Apple, with the
   link agent signing hash-only attestations.
4. Credentials signed in the browser with selective disclosure of handle,
   email, verification status and date.
5. A verifier that resolves the issuer DID, checks the event chain, attestations,
   disclosed-field hashes and revocations using the same shared code as the
   server.
6. A **New identity** action that removes the current browser wallet and anchors
   a fresh DID, reusing the same local devnet phlo key.
7. An r-wallet-style **rnode picker**: Rholang Playground, Rhobot Testnet,
   History, localhost-0 … localhost-4, and custom nodes stored in the browser.
   The GitHub Pages build talks to the selected node directly; the Node server
   uses `RHOLO_URL`.
8. **Keybase-style proofs by REV address.** A browser-generated secp256k1 REV
   key and the DID key co-sign a public proof card. Cards are anchored at
   `byoid:rev:<address>` and indexed by the Rholang contract in
   [`contracts/rev-proof-registry.rho`](contracts/rev-proof-registry.rho). The
   Chain tab can publish a card and look up a REV address or DID. The person
   ticks which accounts a card shows, and another app can
   [ask for a card for its own REV address](docs/rev-proofs.md#a-card-for-another-apps-address).
9. A **Report a bug / request a feature** link in the help dialog that opens the
   community issue tracker.
10. **Connect with BYOID (first increment).** BYOID acts as an OAuth 2.0 /
    OpenID Connect provider for relying apps. An app requests a minimum trust
    rating (0–4 over the 2/4/8/16 factor ladder); BYOID shows the person's
    server-computed rating, counted factors and guidance, and approval requires
    a signature by the DID key kept in the browser. Demo provider links are
    shown as ignored ("demo, not counted") and never raise the rating. See
    [Connect with BYOID](docs/oauth-provider.md) and the sample app in
    [`examples/connect-demo/`](examples/connect-demo/).

Roadmap: [ROADMAP.md](ROADMAP.md) ·
Factor and trust rules: [docs/factors.md](docs/factors.md) ·
Decisions: [DECISIONS.md](DECISIONS.md) ·
Design notes: [architecture](docs/architecture.md) ·
[DID method draft](docs/did-method.md) ·
[Live OAuth setup](docs/oauth.md) ·
[Connect with BYOID (OAuth/OIDC provider)](docs/oauth-provider.md) ·
[REV proof cards](docs/rev-proofs.md) ·
[Rholang contract plan](docs/contracts.md) ·
[Notary receipts](docs/notary.md) ·
[Deploy on rhobot-2](docs/deploy-rhobot.md).

## Getting Started

The repository now contains the POC above plus the original design documents.
Contributions, issues, and discussions are welcome.

## License

BYOID is licensed under the [Apache License, Version 2.0](LICENSE).

---

*This project continues the long-running BYOID collaboration involving participants from RChain, Holochain, DivvyDAO, FreeTrust, and other communities focused on trustworthy, user-controlled identity.*


### Deploy signing identity

Browser and server deploys share a D-1 signing gate. For the reviewed public
Testnet and Playground endpoints, the client checks the pinned network, shard,
and genesis against fresh primary-shard topology and exactly one block at
height zero before automatic funding or signing. Local/custom running nodes
must likewise advertise a consistent D-1 genesis. An unavailable, ambiguous, or
changed identity is a refusal, not a request to sign legacy protobuf bytes.
Advisory status caching is not consulted for writes. Read-only chain browsing
remains independent of this signing gate. Public network resets require a new
reviewed identity pin before writes resume; no deployment or settlement result
is implied by the offline test matrix.

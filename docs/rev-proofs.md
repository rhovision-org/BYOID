# REV proof cards

BYOID's REV proof lookup is a Keybase-style proof directory keyed by a REV
address. It lets someone answer: **"which provider proofs are bound to this REV
address?"** without trusting the name they read from.

## Card format

A proof card is public JSON with these fields in the signed body:

```json
{
  "v": 2,
  "type": "byoid.rev.proofs",
  "revAddress": "1111…",
  "revPublicKey": "04…",
  "did": "did:byoid:…",
  "network": "playground",
  "shardId": "/playground",
  "genesisHash": "04627886…",
  "issuedAt": "2026-11-08T…",
  "agentFingerprint": "sha256:…",
  "proofs": [
    {
      "provider": "github",
      "handle": "octocat",
      "subjectHash": "…",
      "attestation": "<compact ES256 JWS>",
      "attestationHash": "…",
      "linkEventId": "…",
      "linkedAt": "…",
      "demo": false
    }
  ],
  "didSignature": "<base64url P-256 signature>",
  "revSignature": "<base64url DER secp256k1 signature>"
}
```

Both signatures cover `canonicalize(body)` where `body` is every field above
except `didSignature` and `revSignature`.

- `revSignature` uses BLAKE2b-256 over the canonical bytes, matching rholo's
  secp256k1 signing convention.
- `didSignature` is ES256 over the same canonical bytes.
- The reader derives the REV address from `revPublicKey` and compares it to the
  requested address.
- The reader compares `genesisHash` with the chain it is reading and refuses a
  card made for any other chain, including one the network ran before a restart.
  If the node does not identify its chain, no card verifies.
- The reader resolves `did` on the selected rnode and verifies that every
  provider proof matches an anchored link event.
- The agent attestation is verified against the current BYOID agent key, and
  the handle is checked against the attestation's `handleHash`.

`proofs` lists only the accounts the person ticked; nothing is ticked the first
time. Version 1 cards named no chain and are no longer accepted: publish the
card again.

## A card for another app's address

rhogov and quantum-os hold their own REV key. They can ask BYOID for a card
that names that address, without either private key leaving its app. The code is
in [`public/card-request.js`](../public/card-request.js) and
[`public/rev-proof.js`](../public/rev-proof.js).

1. **Ask.** The app makes a fresh random `state`, keeps it, and opens
   `<byoid>/#card-request=` followed by
   `encodeCardRequest({ revPublicKey, genesisHash, networkId, state, returnUrl })`.
   BYOID derives the address from the public key. `returnUrl` must be https (or
   http on this computer) with no fragment; without one, the person copies the
   card as text.
2. **Choose.** BYOID shows the address and the return site. The person confirms
   that the address is theirs, ticks the accounts to show, and the DID key signs.
   BYOID refuses if it is on a different chain from the one in the request. A
   request that arrives before the person has an identity or a linked account
   waits in that browser tab.
3. **Return.** BYOID opens `<returnUrl>#byoid-card=<response>`. The app reads it
   with `openCardResponse(text, { state, revPublicKey, genesisHash })`, which
   refuses an answer to any other request, key or chain.
4. **Sign and publish.** The app signs with
   `signCardWithRevKey(card, privateKey, { genesisHash })` and publishes with
   `publishProgram` in a deploy from the same key, so the registry accepts it.

Rules for an app that shows a card as a badge:

- Verify it with `verifyProofCard` against the DID resolved on the same chain.
- Pin the hosted BYOID server's agent key. **Never trust the key in the GitHub
  Pages build**: its private half is public, so anyone can sign an account proof
  with it, including one that says it is not a demo.
- Ignore any proof marked `demo`.

**What a card does not prove.** Anyone can send a request, and a person can be
talked into confirming an address that is not theirs; that is why BYOID asks.
The card shows that both keys agreed, not that one person holds only one
identity. There is no way yet to withdraw a card except to publish a newer one
for the same address or deactivate the DID.

## On-chain names

- Direct card name: `byoid:rev:<revAddress>`. The app writes the base64url JSON
  card here and reads all cards from this name. A public name is a bulletin
  board; readers verify signatures and ignore invalid values.
- Rholang index: the contract in
  [`contracts/rev-proof-registry.rho`](../contracts/rev-proof-registry.rho)
  (version 2) stores the latest card string per address for Rholang
  consumers. It is registered with `rho:registry:insertArbitrary`, and each
  network's URI is recorded in
  [`public/rev-registry-uris.js`](../public/rev-registry-uris.js).

The registry resolves to two facets. Program builders are in
[`public/rev-registry.js`](../public/rev-registry.js).

```rholang
// In a deploy signed by the REV key that owns <address>:
@publishFacet!(*deployerId, ["<address>", "<card>"], *ret)
// In any deploy:
@readFacet!(["<address>"], *ret)
```

- **Only the owner publishes.** The contract derives the caller's REV address
  from `rho:rchain:deployerId` with `rho:rev:address` and refuses any other
  address. A forged deployer id derives `Nil`, which matches nothing.
- **No public listener.** Version 1 listened on `@"byoid:rev:registry"`, where
  anyone could add a second listener and take calls. Version 2 is reached only
  through its URI.
- **Private answers.** Replies go to a `ret` the caller creates with `new`:
  `{"ok": true}`, `{"ok": true, "card": …}` or `{"ok": false, "error": …}`.
  The programs forward the answer to `rho:rchain:deployId`.
- **Fail closed.** Non-string arguments, an address outside 45–60 characters,
  or a card over 19,000 characters are refused before state is touched.

The static app (GitHub Pages) signs the publish deploy with the REV key in the
browser, funded by the network's faucet, and writes the direct name in the same
deploy. The hosted server deploys with its own key, so it writes the direct
name only. Without a registry URI for the network, the app writes the direct
name only.

What the app reports after a publish (`publishCardDeploys` in
[`public/rev-registry.js`](../public/rev-registry.js)):

- **Indexed** only when the registry answered `{"ok": true}`. A deploy that
  succeeded with no answer, or with one the app cannot read, is reported as
  **unconfirmed**: the direct name was written, the index may or may not hold
  the card.
- **Refused** with the contract's reason when it refused.
- **Sent, not yet confirmed** when the deploy was sent (or may have reached the
  node) but has not been seen to succeed or fail. It may still land, so the app
  keeps its deploy ID, sends nothing in its place and asks you to look the
  address up before publishing again.
- The phlo-payer key writes the direct name instead only when the REV-key
  deploy is known not to have written: it was refused before it was sent, or it
  ran and failed.

Lookups, in the browser and on the hosted server, still read the direct name,
which anyone can write; they verify each card's signatures. The registry
protects its own entry, not that lookup path.

The direct name `byoid:rev:<address>` is not owner-only: any deploy can send to
it, and a publish refused by the registry still writes it. Readers therefore
verify every card's signatures, and only the registry entry is tied to the
owning key.

The v1 contract is still listening on `@"byoid:rev:registry"` on the
playground. Nothing in BYOID calls it any more; its entries are not migrated,
because each card is re-indexed the next time its owner publishes.

**What a publish hands the registry.** A publish sends the deploy's
`rho:rchain:deployerId` to the registry. On rholo that name also authorizes
spending from the deployer's REV vault, so a publish trusts whatever code sits
at the URI it calls. The registry passes the id only to `rho:rev:address`
`fromDeployerId`, and the code at a registry URI cannot change. What keeps this
safe is therefore the URI in
[`public/rev-registry-uris.js`](../public/rev-registry-uris.js): change it only
by running `scripts/deploy-rev-registry.js`, and review any edit to that file
as you would a change to the contract. Because a publish is signed by the REV
key, it is also sensible to keep only small balances on an address used for
proof cards.

## Deploying the registry

```bash
# Playground / testnet
node scripts/deploy-rev-registry.js https://playground.rhobot.net
node scripts/deploy-rev-registry.js https://testnet.rhobot.net
# After a chain reset
node scripts/deploy-rev-registry.js https://playground.rhobot.net --reinstall
```

Deployment metadata is recorded in
[`contracts/deployments.json`](../contracts/deployments.json). History is a
read-only snapshot, so the contract cannot be deployed there; the direct
`byoid:rev:<address>` cards are still readable if they were written on that
chain.

The script probes the recorded URI first and acts on what the probe
establishes:

- **The registry answers** `{"ok": true}`: nothing to do.
- **The URI resolves to nothing**, there is no URI yet, or the chain's genesis
  has changed since the URI was recorded (a reset; `--reinstall` says so by
  hand): it installs a new registry.
- **Anything else** (a probe that times out, a failed probe deploy, an answer it
  cannot read): it keeps the recorded URI, records the status as `unknown` and
  exits non-zero. A transient failure never replaces a working registry with a
  fresh, empty one.

An install deploy that is sent but does not settle is recorded as `unknown`
with its deploy ID, and is not sent again. The script keeps
`public/rev-registry-uris.js` and `contracts/deployments.json` in agreement:
both carry the same URI, or neither does. Commit both so the app uses them.

### Checking a deployed registry

`node scripts/check-rev-registry.js <url>` checks a live registry with fresh
faucet-funded keys and decodes each registry reply exactly:

- only the owner changes its entry, and a refused key leaves it exactly as it
  was;
- malformed publishes (address too short or too long, non-string, empty or 19,001-character
  card, wrong arity) and malformed reads are refused, and after each one the entry reads back
  unchanged;
- eight reads in one deploy each return the exact card and consume nothing;
- concurrent publishes for different addresses lose nothing, and the script
  requires at least two of them to execute in the same block;
- two publishes for one address in one deploy leave exactly one of the two
  cards, the entry can be replaced afterwards, and every other entry is
  unchanged.

Refusal checks are sent without the public direct-name write that a normal
publish includes, so they exercise the registry alone; the direct name stays
writable by anyone, as described above. The script exits non-zero on any
failure. It does not establish merging of blocks from different validators,
even against a multi-validator network; that needs its own qualification.

## Privacy and threat model

Publishing a card deliberately reveals the provider handles you include. The
agent attestations contain only hashes; the card adds the handle so a verifier
can hash it and compare. Do not publish a card unless you want those handles
publicly associated with the REV address and DID.

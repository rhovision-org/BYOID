# Notary receipts: format, finality and time

Status: **draft specification** for [#22](https://github.com/rhovision-org/BYOID/issues/22).
No notary contract is deployed yet. This page fixes what a receipt contains and
what a verifier can and cannot conclude from it, before any code is written.
The contract follows the rules in [contracts.md](contracts.md).

## What a notary receipt proves, and what it does not

A valid, finalized receipt establishes exactly three things:

1. **Integrity.** Some bytes hashed under the stated rules to the stated
   digest. Anyone holding the same bytes gets the same digest.
2. **Attribution of the anchoring.** The holder of a stated secp256k1 key
   submitted that digest to the notary contract on a stated network, and, if
   the receipt names a DID, the DID's log bound that key as its controller at
   the time.
3. **Order.** The anchoring is in a stated block that the network finalized,
   so it happened before every later finalized block.

It does **not** establish:

- that the anchoring party wrote, owns or first created the content;
- that any claim in the content is true, or that a proof in it is correct;
- a civil date and time (see [Time](#time));
- that the content was secret before anchoring, or is still available.

Verifier tools and user-facing copy must not claim more than this list.

## Receipt format, version 1

```json
{
  "v": 1,
  "type": "byoid.notary.receipt",
  "content": {
    "rule": "bytes",
    "hashAlg": "blake2b-256",
    "digest": "<64 hex chars>",
    "mediaType": "application/pdf"
  },
  "anchor": {
    "keyAlg": "secp256k1",
    "publicKey": "<uncompressed SEC1 public key, hex>",
    "did": "did:byoid:z…"
  },
  "network": {
    "chain": "rholo",
    "shardId": "<shard id>",
    "genesisBlockHash": "<hex>"
  },
  "contract": "rho:id:…",
  "deploy": {
    "signature": "<deploy signature, hex>"
  },
  "inclusion": {
    "blockHash": "<hex>",
    "blockNumber": 123456,
    "proposerTimestamp": 1767225600000
  }
}
```

| Field | Rule |
| --- | --- |
| `v`, `type` | Exactly `1` and `byoid.notary.receipt`. A verifier refuses other values rather than guessing. |
| `content.rule` | `bytes`: the digest is over the exact bytes, with no normalisation. `byoid-json-v1`: the digest is over `canonicalize(value)` from `public/shared.js`, UTF-8 encoded; test vectors pin its output. No other rules in v1. |
| `content.hashAlg` | `blake2b-256`, matching `rho:crypto:blake2b256Hash`, so a contract can recompute it for small inputs. |
| `content.digest` | Lowercase hex, 32 bytes. |
| `content.mediaType` | Optional and informational. Not covered by the anchoring. |
| `anchor.publicKey` | The deployer key. The contract records it from `rho:rchain:deployerId:ops`, never from an argument. |
| `anchor.did` | Optional. If present, the verifier checks the DID binding below. |
| `network` | Identifies the chain, so a receipt from a test network is never accepted as one from another network. |
| `contract` | The notary's registry URI. Never a public string name, which anyone can write. |
| `deploy.signature` | Identifies the deploy, so the verifier can ask a node for its outcome. |
| `inclusion` | Filled in once the deploy is in a block. Absent in a pending receipt. `proposerTimestamp` is copied for display only. |

A receipt is not signed as a whole. Every field it relies on is checked
against the chain, so a forged field fails verification rather than needing a
signature to catch it.

## Who asserts what

| Assertion | Made by | Authenticated by |
| --- | --- | --- |
| "I anchor digest D" | The anchoring key | The deploy signature, and `deployerId` inside the contract |
| "Key K is this DID's controller" | The DID, in its own log | The DID log's signed event binding the secp256k1 controller key (decision of 2026-11-09 in [DECISIONS.md](../DECISIONS.md)) |
| "The deploy ran in block B" | The block's proposer | The block, validated by the network |
| "Block B is final" | The network's finalization | Finality status from a node the verifier chooses, per [rholo#513](https://github.com/rhovision-org/rholo/pull/513) |
| "B was proposed at time T" | The proposer alone | **Nothing.** Unverified, see below |

The contract replies on a channel the caller creates, so no other deploy can
intercept or fake the reply.

## Outcomes

A notarisation moves through these states. A verifier reports the state it
reached and the evidence for it, never a stronger one.

| State | Meaning | Evidence | What to do |
| --- | --- | --- | --- |
| `submitted` | Sent to a node; no outcome yet | The deploy signature | Wait. Do not re-sign with a new deploy, which could anchor twice. |
| `unknown` | The node did not say whether it was carried | None | Keep the signature and keep asking for its outcome. Do not sign a new deploy while it may still land. |
| `failed` | It ran and failed, or the contract refused it (for example bad input) | Deploy outcome with an error | Fix the input and anchor again. The fee was charged. |
| `included` | It ran successfully in block B, which is not yet finalized | Deploy outcome plus the block | Treat as provisional. B could still be orphaned. |
| `finalized` | B is finalized | Finality status of B | The receipt is valid. |
| `orphaned` | B was included once but is not on the finalized chain | Finality status | Anchor again. |

Execution success and finalized settlement are separate states on purpose,
following the split in [rholo#513](https://github.com/rhovision-org/rholo/pull/513).

## Time

The block timestamp is the proposer's wall clock. rholo documents it as
informational and unverified ([rholo#529](https://github.com/rhovision-org/rholo/pull/529)).
A receipt therefore labels it `proposerTimestamp`, and a verifier shows it as
"the block proposer's clock said", never as a certified time.

What a receipt does give is **order**: block numbers on the finalized chain.
Two stronger statements are possible, and each is a separate, optional
evidence item, not part of v1:

- **Not before.** If the content includes a recent finalized block hash, it
  was written after that block.
- **Not after.** A third-party timestamp (for example an RFC 3161 token over
  the digest, or a later receipt on a different chain) bounds when the digest
  existed, with that party's guarantees, not the chain's.

## Contract interface (planned)

```
notary!("anchor", digestBytes, hashAlg, *return)
  // deployerId authenticates the caller; records (digest, hashAlg,
  // deployer public key, block number). Grow-only: a digest can be anchored
  // by many keys and by the same key more than once; each is a new entry.
  // Replies {ok: true, entry} or {ok: false, reason} on the caller's channel.

notary!("lookup", digestBytes, *return)
  // Replies with every entry for the digest.
```

Input is refused (fail-closed) unless the digest is exactly 32 bytes and
`hashAlg` is `blake2b-256`.

## Verification

Given a receipt and, optionally, the content:

1. Check `v` and `type`. If content is supplied, recompute the digest under
   `content.rule` and compare.
2. Check `network` against the node the verifier trusts (genesis hash and
   shard id).
3. Look up the deploy by `deploy.signature` and require a successful outcome
   in `inclusion.blockHash` at `inclusion.blockNumber`.
4. Call `lookup` at that block, or read the contract's entry for the deploy,
   and require an entry with this digest, algorithm and `anchor.publicKey`.
5. If `anchor.did` is present, resolve the DID log and require that it bound
   `anchor.publicKey` as controller and was not deactivated before the block.
6. Require that the block is finalized. Otherwise report `included`.
7. Report the state, the block number, and the proposer timestamp labelled as
   unverified.

## Acceptance tests (to implement with the contract)

Replayable on an isolated node, as [contracts.md](contracts.md) requires
before any playground or testnet deployment:

- **Positive:** a finalized receipt verifies, with and without content and
  with and without a DID.
- **Altered bytes:** one changed byte of content fails step 1.
- **Wrong key:** a receipt naming another public key fails step 4.
- **Wrong network:** a receipt with another genesis hash fails step 2.
- **Mismatched receipt:** a digest, block or deploy signature from another
  receipt fails step 3 or 4.
- **Unsuccessful deploy:** bad input (31-byte digest, unknown algorithm) is
  refused by the contract and reported `failed`.
- **Not finalized:** an included but unfinalized block is reported
  `included`, never valid.
- **Absent inclusion:** a pending receipt with no `inclusion` is reported
  `submitted` or `unknown`.
- **DID binding:** a key the DID never bound, or bound only after the block,
  fails step 5.

When these pass, link the interface and the test evidence from
[FreeTrust capability 12](https://github.com/rhovision-org/FreeTrust/blob/master/CAPABILITIES.md).

# njd-node

A NotJustDex node's HUS custody duty, as one of three operators of a job.
This is step 6 of [decentralised custody](../docs/decentralised-custody.md).

Each operator is its own process, holding only its own two of the three
shares of every value. The operators talk only over authenticated,
encrypted links:

- **Handshake:** SIGMA-style, with fresh X25519 keys, Ed25519 signatures from
  the committee list, and HKDF traffic keys per direction.
- **Frames:** ChaCha20-Poly1305.

The MPC is the SDK's engine in operator mode (`Engine::party`). The circuits
are the same ones the simulation runs.

```text
njd-node keygen <key.json>                                   Ed25519 node key (file mode 0600)
njd-node dkg <committee.json> <me> <key.json> <out>          the registry key, generated on shares
njd-node seal-demo <pk.bin> <out> [fingers]                  synthetic records, as a phone makes them
njd-node match <committee.json> <me> <key.json> <share.bin> <pk.bin> <stored.rec> <new.rec> [fingers]
njd-node seal-store <pk.bin> <out> [fingers]                 record-store records: identity ‖ record
njd-node enroll <committee.json> <me> <key.json> <share.bin> <chain.json> <slot> [fingers]
```

`committee.json` lists the three members:

```json
{"job": "...", "members": [{"index": 0, "addr": "host:port", "key": "<Ed25519 public key, hex>"}, ...]}
```

In a deployment this list is the node registry's current committee.

## What a job does

1. **Connect:** each pair opens one link. The lower index connects; the
   higher accepts and checks the other's signature.
2. **PRF keys:** operator `i` draws key `i` and sends it to operator `i − 1`,
   which in replicated sharing also holds it.
3. **`dkg`:** each operator draws its part of the Saber secret and sends it
   to the previous operator. `Aᵀ s` is rounded on shares, and only the public
   key is opened. Each operator keeps its share file; no file holds the key.
4. **`match`:**
   - a commit–reveal coin toss supplies the verification randomness;
   - both records (capsule ‖ nonce ‖ LowMC body) are decrypted into shares;
   - iris counts at every shift, MCC strong-cylinder counts and fusion run
     on shares;
   - every AND gate is verified;
   - only then is the "same person" bit opened.
5. **`enroll`:** the committee's job for one record-store slot.
   - Each operator reads the chain itself: the slot, every enrolled record
     (the store's records whose commitment the registry holds) and the
     registry's next index. It checks the slot's commitment,
     `SHA-256("HUS-RECORD-v2" ‖ registry ‖ record)`, against the record.
   - The new record is matched against each enrolled one, as in `match`.
     The coin for candidate `k` is `SHA-256(coin ‖ k)`.
   - On any match, the job stops with `refused: already registered`. Nothing
     is signed or written, and only the operators learn which slot matched.
   - Otherwise every operator signs the registry's enrolment message
     (`HUS-REGISTRY-v1/enroll ‖ registry ‖ index ‖ identity ‖ commitment`).
     The operators exchange signatures and check all three. Operator 0
     submits the identity, the commitment and two signatures, and the
     registry checks them against its committee keys at threshold 2 of 3.

## Results: three processes on one machine (localhost)

The matching templates have both irises and 2 fingers. Each match counts as
one candidate, with verification included.

| Run | Result, all three operators | Time | AND gates | Rounds | Sent per operator |
|---|---|---|---|---|---|
| `dkg` | same public key | 0.4 s | 89 K | 7 | 15 KB |
| stored vs returning | `same_person: true` | 43 s | 23.5 M | 283 | 9.5 MB |
| stored vs lenses (patterned lenses over the irises) | `same_person: true` | 42 s | 23.5 M | 283 | 9.5 MB |
| stored vs stranger | `same_person: false` | 44 s | 23.5 M | 283 | 9.5 MB |

The time is CPU on one laptop running all three operators. The network part
is small at localhost latency.

## Results: across node1 and node2 (2026-12-01)

Operators 0 and 1 ran on node1 (nice 15, under the miners), operator 2 on
node2. Links went over WireGuard (`10.88.0.1` to `10.88.0.2:9102`, the only
port opened, for node1 only). Each operator generated its key on its own
server; secret shares never left their server.

| Run | Result, all three operators | Time | AND gates | Rounds | Sent per operator |
|---|---|---|---|---|---|
| `dkg` | same public key (`be30ffd4…`) | 2.4 s | 89 K | 7 | 15 KB |
| 2 fingers: returning / lenses / stranger | same / same / not | 32–35 s | 23.5 M | 283 | 9.5 MB |
| 4 fingers: returning / stranger | same / not | 115–121 s | 77.3 M | 286 | 31 MB |

The first cross-server run found a bug: an operator that finished first
exited before its writer thread sent the last message, and operator 2 then
saw the link close. Links now drain their queues before the process exits.

## Results: enrolment on chain (node1, 2026-12-01)

All three operators ran on node1 (nice 15) against a local AVM stand on
SDK 0.6.6. The stand held:

- a HUS registry (scope 77);
- a record store, both with the three operators' keys at threshold 2 of 3.

`scripts/enrol_run.sh` runs the whole demo: the DKG, sealing, setup, and
an append and an `enroll` job per record. `scripts/enrol_demo.py` deploys
the two contracts, and `append` posts each record as a phone would.
`cargo test -p njd-node` checks the node's reading of both contracts' state,
and its enrolment message, against the contracts' own cores. Templates have both irises and 4 fingers; records
are 8,684 bytes.

| Slot | Record | Outcome, all three operators | Registry count | Time | Sent per operator |
|---|---|---|---|---|---|
| 0 | stored | `new: signed`, submitted | 1 | 4.2 s | 428 B |
| 1 | returning (same person) | `refused: already registered` (slot 0) | 1 | 60 s | |
| 2 | behind patterned lenses | `refused: already registered` (slot 0) | 1 | 59 s | |
| 3 | stranger | `new: signed`, submitted | 2 | 59 s | 31 MB |

Slot 0 had no enrolled record to compare with, so its job was only the
signing.

The stand lets one process at a time hold its state, so operators that
share one wait their turn. On a network each operator reads through its own
RPC endpoint.

## Speed (2026-12-01)

A profile showed the matching circuit itself took about 1.4 s; checking its
AND gates took 46 s, 97% of the job. Three fixes, with no change to the
protocol or what it proves:

1. **Optimised builds of the dependencies and the node.** The dev profile
   optimised only the SDK. SHA-256 and ChaCha ran unoptimised, and so did
   ChaCha20-Poly1305, which is compiled into the crate that uses it: a link
   moved 2.2 MB in 1.3 s, now in 0.037 s. There's still no LTO, so builds
   stay quick.
2. **Verification works on whole words.**
   - Triples are shuffled as packed lanes (all their shares in one `u16`),
     not by an index permutation followed by nine bit gathers.
   - Each bucket slot is a contiguous run, so there are no strided gathers.
   - Openings and their view hashes use 64-bit words, not one `bool` per
     lane.
3. **A cache-friendly shuffle (Rao–Sandelius).** Each lane goes into one of
   256 random bins, then each bin gets a Fisher–Yates shuffle. It's still a
   uniformly random permutation.

| Comparison | Before | After |
|---|---|---|
| 2 fingers, three operators on a 4-core laptop | 48 s | 6 s (verification 4.8 s) |
| 4 fingers, `enroll` on node1 (nice 15) | 59–60 s | 10–12 s |

Outcomes are unchanged, and the cheating tests (flipped gates, bad triples,
inconsistent openings) still abort. `HUS_MPC_TRACE=1` prints the time and
gates of each phase.

## Not yet

- **Reading from a network:** an RPC backend for `chain.rs`, the committee
  from the node registry rather than `committee.json`, and submission
  through a forwarder, since external calls on AVM must be signed by the
  account's owner. Today it's the local stand only.
- **Stored records' shares kept between jobs**, and screening many
  candidates at once: today each comparison decrypts both records, so a
  job's time grows with each enrolled record.
- **Cheaper verification:** checking the gates with triples needs three
  triples per AND and about 13× the traffic. Distributed zero-knowledge
  proofs (Boneh et al. 2019) check them all with traffic that grows only
  logarithmically.

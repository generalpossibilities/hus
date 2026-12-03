# stark-verify

A **zero-knowledge, hash-based STARK verified inside an AVM contract**: the
candidate replacement for the Halo2/KZG membership proof, which needs a
trusted setup (audit finding 01) and isn't post-quantum.

- Plonky3 (`=0.9.0-rc.2`): `p3-uni-stark` with the hiding FRI commitment
  (`HidingFriPcs`, `MerkleTreeHidingMmcs`), so the proof reveals nothing about
  the witness;
- KoalaBear field, degree-4 extension for challenges;
- Keccak-256 Merkle commitments and Fiat–Shamir;
- blowup 16, 28 queries, 16 bits of grinding: about 128 **conjectured** bits
  (Plonky3's formula; proven bounds are lower);
- no trusted setup: the only assumption is the hash, which is also why it is
  plausibly post-quantum.

The proof is of 128 Poseidon2 permutations (width 16), the shape of a HUS
membership proof: identity, nullifier and 20 tree levels are 22
permutations, and zero knowledge needs the trace padded to 128 rows (at 32
rows Plonky3 refuses: `HidingBudgetExceeded`). It is a measurement, not yet
the membership circuit: the linking constraints (sibling order, the root,
the nullifier, the signal) still have to be written. They add a few columns
and don't change the verifier's shape.

## Methods

- `zk.verify(proof)`: a postcard-encoded proof from the message.
- `zk.embedded(offset u32 ‖ mask u8)`: verifies the proof embedded in the
  code with byte `offset` XORed with `mask`. The local stand's CLI takes
  call arguments inline, and an 86 KB proof is longer than one command-line
  argument may be (128 KiB of hex).
- `zk.noop(bytes)`: prices a large message on its own.

`prover/` makes the proof natively: `cargo run --release -- 128 4 28`
(permutations, log₂ blowup, queries).

## Results (SDK 0.6.8 local stand, node1, 3 Dec 2026)

| | Halo2/KZG (`halo2-verify`, k = 13) | ZK STARK (this) |
|---|---|---|
| Trusted setup | yes (a test setup today) | **none** |
| Post-quantum | no (pairings) | plausibly (hashes only) |
| FUEL of one verification | 265–266 M | **88–89 M** |
| Proof | 5,088 bytes | 86,057 bytes |
| Proving (laptop, release) | about 9 s | **0.1–0.3 s** |
| Native verification | | 2.5 ms |
| Contract WASM | about 290 KB | 182 KB (268 KB with the proof embedded) |

- the valid proof verifies; the same proof with one byte changed (at 100,
  43,028 and 86,017) fails with `invalid_proof` (2001);
- a call carrying 60 KB costs under 1 M FUEL, so the proof travelling in the
  message adds almost nothing;
- deploy memory check passes (peak 704 KiB of 32 MiB).

Other parameters (natively, 128 rows):

| log₂ blowup, queries | Conjectured bits | Proof |
|---|---|---|
| 2, 56 | 128 | 116,830 bytes |
| 3, 38 | 130 | 97,207 bytes |
| **4, 28** | **128** | **84–86 KB** |
| 5, 23 | 131 | 82,575 bytes |

## Not yet

- **The membership circuit itself.** It needs the registry's tree hash
  switched from Poseidon over BN254 to Poseidon2 over KoalaBear, so the
  contract's tree and the proof agree; that means a new registry, which the
  migration needs anyway.
- **Cheaper hashing.** Keccak in plain WASM is most of the cost; the
  runtime's SHA-256 precompile, or Poseidon2 itself, may be cheaper.
- **Library maturity.** Plonky3 0.9 is a release candidate and its hiding
  mode is recent; neither is audited.
- Winterfell 0.13 was the other candidate: it has no zero-knowledge mode, so
  its proofs would reveal parts of the secret and the Merkle path.

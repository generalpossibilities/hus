# hus-membership

The HUS membership proof: a **zero-knowledge STARK** showing that the prover
holds the secret behind one of a registry's identity commitments, and giving
the nullifier for the registry's scope, without saying which commitment is
theirs. It replaces the Halo2/KZG proof (audit finding 01: a test setup
anyone could forge against). There is **no trusted setup**: the only
assumptions are the hashes, which is also why it is plausibly post-quantum.

The registry contract verifies it on chain (`registry/core::verify_proof`).
The phone makes it (`sdk/src/membership.rs`). The registry's tree and the
node's revoke paths hash with the same code.

## Hashes

KoalaBear field (p = 2³¹ − 2²⁴ + 1). The permutation `P` is Plonky3's
standard width-16 Poseidon2 with the published constants. A digest is 8
elements (248 bits), stored as 8 × u32 little-endian, each below p. That is
32 bytes.

```text
identity  = P(secret ‖ 2 ‖ 0⁷)[..8]            the registry enrols this
nullifier = P(secret ‖ 1 ‖ scope₇)[..8]         one per person and scope
node(l,r) = P(l ‖ r)[..8]                       the tree: depth 20, empty leaf 0⁸
scope₇    = P(pack(scope) ‖ 3 ‖ 0⁶)[..7]        the registry's 32-byte scope
```

`pack` reads 32 bytes as 9 elements of 30 bits each, which is one-to-one.
The signal is packed the same way.

## The proof

The public values are the root (8 elements), scope₇ (7), the nullifier (8)
and the signal (9). The signal appears in no constraint: Fiat–Shamir binds
it, so a proof made for one signal fails for any other.

The AIR proves one Poseidon2 permutation per row, plus a direction bit and
six flag columns:

| Row | Permutation | Linked to |
|---|---|---|
| 0 | the nullifier: P(secret ‖ 1 ‖ scope₇) | output = nullifier; row 1 has the same secret |
| 1 | the identity: P(secret ‖ 2 ‖ 0⁷) | its output is the leaf |
| 2–21 | the 20 tree levels | the input is (previous output ‖ sibling), swapped when the row's bit is 1 |
| 21 | | output = root |
| 22–127 | padding | none |

The flag columns mark the rows: a counter running down from 21, an is-zero
gadget and three first-row and transition constraints. The prover can't
choose them. They replace Plonky3's periodic columns: with periodic columns,
the verifier measures each constraint's degree by walking its whole
expression tree. The Poseidon2 expressions are deep, so that took 16 ms
natively, against 0.6 ms without them.

**Why 128 rows:** zero knowledge needs the height. The hiding commitment
adds random rows, and the queries must not see past them. At 32 rows
Plonky3 refuses with `HidingBudgetExceeded`.

**Parameters:**
- Plonky3 `=0.9.0-rc.2`: `p3-uni-stark` with `HidingFriPcs` and
  `MerkleTreeHidingMmcs`;
- Keccak-256 for the Merkle commitments and for Fiat–Shamir;
- degree-4 extension for challenges;
- blowup 64, 19 queries, 16 bits of grinding, FRI folding by up to 16,
  final polynomial of 8 coefficients.

That gives about 130 **conjectured** bits, by Plonky3's estimate
`queries · log₂ blowup + grinding`; proven bounds are lower. These
parameters keep the proof under about 60 KB. Above that, the local stand's
CLI can't carry a sign-up, because Linux caps one command-line argument at
128 KiB of hex.

## Results (natively, laptop, release)

| | |
|---|---|
| Proof | 59.3 KB |
| Proving | 0.3–0.45 s |
| Verifying | 2.3 ms |

The tests (`cargo test --release`) cover the following:
- the AIR's permutation equals the native one;
- a member proves, and changing any public value or one proof byte fails;
- another scope gives another nullifier, while another signal keeps it;
- **cheating provers** fail: they write their own trace in which every
  permutation row is genuine and only the rules between rows are broken:
  - a nullifier from a secret other than the enrolled one;
  - a 19-level path with the flags moved to match;
  - a path that continues from a node of the prover's choosing;
  - an identity row hashed with the nullifier's tag.

## On AVM (SDK 0.6.8 stand, node1, 3 Dec 2026)

Through the registry contract (`../registry/scripts/stand.py`), a sign-up
costs **67–68M FUEL**, against 265–266M for the Halo2 proof it replaces.
The 59 KB proof travels in the wallet's internal message. The registry's
Poseidon2 tree also cut enrolment from 27–28M to 4–5M and revocation from
53–54M to 4–5M.

## Not yet

- **Library maturity:** Plonky3 0.9 is a release candidate, and its hiding
  mode is recent. Neither is audited.
- **The AIR copies Plonky3's Poseidon2 round constraints**
  (`p3-poseidon2-air`, which keeps them private). A Plonky3 upgrade must
  re-check them against the original, and the permutation test above does
  that check.

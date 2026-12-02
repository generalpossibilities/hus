# Matching on shares (MPC)

The operators decide whether a new person is already in an app's registry
without any of them seeing the biometric data. This document covers the
fingerprint comparison inside MPC, which is built and tested (`sdk/src/mpc`),
and what's still needed around it.

## Why minutiae, and why MCC

The fixed-length fingerprint code is cheap to compare, but it misses fingers
of a returning person. On hard synthetic second impressions it matched 3 or
4 of 4 fingers for most people and only 2 for some. A minutiae comparison is
far more accurate, but the usual matcher (find the best alignment by least
squares, then pair minutiae greedily) is a poor fit for MPC.

**Minutia Cylinder-Code** (MCC: Cappelli, Ferrara and Maltoni, 2010) fits.
Each minutia gets a fixed-size bit "cylinder" describing where its
neighbours lie and in which direction, relative to the minutia itself. Two
fingers are compared without aligning them, using only:

- inner products of bit vectors and bit counts;
- a linear test per cylinder pair, `200·dot > τ·(|a| + |b|)` (Dice similarity
  above τ/100);
- OR along rows and columns, and two counts compared with a constant.

`sdk/src/fingerprint/mcc.rs` is the plain version: the reference, and what
calibration runs on. Each finger has 32 cylinders of 8 × 8 × 6 = 384 bits,
which is 1,536 bytes. Two fingers match when at least 6 cylinders of each
have a strong partner (τ = 50).

**Calibration (synthetic, 16 fingers, hard second impression with rotation,
displacement, distortion, noise and dry skin):** every genuine pair had at
least 10 strong cylinders (median 20), and no impostor pair had more than 2.
That's a wide gap where the fixed-length code had overlap. Real scans must
recalibrate it.

## The MPC

`sdk/src/mpc/rss.rs` implements **replicated boolean secret sharing among
three operators** (Araki et al. 2016, the family behind Worldcoin's
open-source iris-mpc):

- a bit is `x₀ ⊕ x₁ ⊕ x₂`, and operator `i` holds `xᵢ` and `xᵢ₊₁`;
- XOR and NOT are free;
- an AND costs each operator one bit sent to a neighbour, plus one round;
- everything is bit-sliced, so one gate call covers thousands of lanes;
- the gadgets on top are ripple-carry adders, constant multiples, adder-tree
  bit counts and comparisons.

`sdk/src/mpc/mcc.rs` builds the MCC comparison from these gadgets. It
returns one shared bit per finger pair, and nothing is opened.

**Tested:** on shares, the strong-cylinder counts and the decision are
exactly those of the plain comparison.

**Cost** (the engine counts what a networked deployment would send):

| | AND gates | Rounds | Sent, all operators |
|---|---|---|---|
| per finger pair | 1.1 M | 54 for the whole batch | ≈ 400 KiB |
| one enrolment, 8 candidates × 16 finger pairs | 140 M | 54 | ≈ 50 MiB |

The number of rounds doesn't grow with the number of pairs, because they all
share the same gate calls.

## Trust: this changes who must collude

Today's shares (`sdk/src/record.rs`) are k-of-k XOR shares: every operator
must collude to see a template. Replicated sharing among three gives each
operator two of the three shares, so **any two operators together could
reconstruct**. The security assumption becomes an honest majority, which
is what Worldcoin's MPC uses.

| Option | Who must collude to see data | Cost |
|---|---|---|
| 3 operators, replicated (built) | 2 of 3 | as above |
| 5 operators, Shamir t = 2 (BGW-style) | 3 of 5 | a few times more |
| k-of-k, dishonest majority (GMW with OT, or SPDZ) | all k | roughly 100× more traffic, plus preprocessing |

To move to replicated sharing, the phone sends operator `i` both shares `i`
and `i + 1` of a 3-way XOR sharing. Nothing else in the record format
changes.

## Two stages, because not every stored person can get a minutiae comparison

At 1.3 M AND gates per finger pair, comparing a new person with every stored
person by minutiae is too expensive (a million people × 16 finger pairs). So:

1. **Screen everyone** with the cheap codes: iris codes and fixed-length
   finger codes, as Hamming distances on shares. Iris decisions can be made
   here. Fingers are only screened, with a looser threshold, so that genuine
   fingers aren't missed.
2. **Pick the K closest stored people obliviously** (K fixed, for example 8,
   padded with dummies), without revealing who they are.
3. **Run the minutiae comparison** for those K people against the new
   record's fingers.
4. **Combine all the evidence in shares and open one bit**: duplicate or not.

Only that final bit is ever opened. Operators don't learn which stored
people were candidates.

## Evidence fusion (built)

`sdk/src/fusion.rs` turns everything measured between two records into one
decision. `sdk/src/mpc/fusion.rs` makes the same decision on shares, bit for
bit, with nothing opened but the final bit.

- **Iris pairs** (`sdk/src/mpc/iris.rs`): masked Hamming counts at all 17
  shifts, computed on shares and checked against the plain counts. The
  normalized distance `0.5 − (0.5 − d/n)·√(n/r) ≤ e` becomes the integer test
  `n ≥ 300 ∧ n > 2d ∧ (n − 2d)²·10⁴ ≥ n·K_e`, so no square root is needed.
  Five distance bands give 45 to 120 decibans (tenths of log10 of the
  false-match odds, counted conservatively).
- **Finger pairs**: the MCC strong-cylinder counts, in three bands (25, 40
  and 50 decibans).
- **Pairing**: the irises count in the better of two pairings, straight or
  eyes swapped. Each finger counts once, at its best partner, and the smaller
  of the two directions is taken.
- **Only agreement counts.** A disagreeing part adds 0 and never subtracts,
  so faking one modality can't cancel another.
- **Threshold**: `10·(⌈log10 N⌉ + 4)` decibans for a registry of N people
  (100 at a million), so an honest newcomer is wrongly refused about once in
  10,000 enrolments.
- **No minimum or maximum on shares.** "Some iris pairing plus each finger
  count reaches the threshold" is exactly "total ≥ threshold".

**Tested on synthetic data:**
- A returning person scores over 200 from the irises alone; strangers score
  0.
- A returning person behind patterned lenses is caught by three fingers
  (150), and the shared decision equals the plain one.

**Cost**, 2 candidates (4 iris pairs × 17 shifts plus 9 finger pairs each):
21.9 M AND gates, 7.8 MiB, **208 rounds**. Of those, 48 are the iris counts,
54 the MCC comparison and 106 the fusion. The iris and MCC stages are
independent and can run at the same time, so the critical path is about
**160 rounds**: under a second between operators in one region, about 8
seconds across continents at 50 ms per round.

## Measured: no cheap finger screen (2026-12-02)

A two-stage screen needs a cheap first stage that never misses a genuine
finger. Without one, an attacker behind patterned lenses (irises hidden)
gets through stage 1. Two candidates were measured on synthetic prints
(120 fingers, a clean press against a hard one, 14,280 stranger pairs;
tests in `sdk/src/fingerprint/code.rs`, `screening`):

| Screen | Genuine pairs | Stranger pairs | Verdict |
|---|---|---|---|
| Fixed-length spectral code, threshold 0.42 | 94.2% pass | 0.36% pass | misses 6% of genuine fingers |
| Same code, 0.44 | 99.2% pass | 4.6% pass | too many strangers |
| Same code, 0.46 | 100% pass | 30% pass | useless as a filter |
| Bag of MCC cylinders (cosine of summed cylinders) | 0.845–0.98 | median 0.83, max 0.93 | no separation |

Only the full MCC comparison separates fingers reliably. A cheap first
stage can therefore be iris-only, which is what Worldcoin does with its
Orb's presentation-attack detection. Lens attacks must then be caught at
capture time, or fingers compared in full.

## Two-stage screen (in progress, 2026-12-02)

The plan:

1. **Epoch shuffle.** Once per epoch the operators reorder every stored
   record by a permutation none of them knows. Built, step 2 below.
2. **Iris screen** of the new person against every shuffled position. Only
   which anonymous positions are close is revealed, never which registry
   entries.
3. **Full comparison** (iris and fingers) for the close positions, then one
   bit, as now.
4. **Flagged captures**, where the agent station's liveness and lens checks
   look odd, get the full finger comparison against everyone.
5. **Groups:** the registry can be split into groups that are screened in
   parallel (by cores, later by committees), with results combined in
   shares.

**Step 1 (built): kept shares need no MACs.** They are only ever second
operands of products, so the new record's MACs cover them
(`arith::stored`). About 0.5 MB per enrolled person per operator.

**Step 2 (built): the shuffle** (`sdk/src/mpc/shuffle.rs`):

- Three steps, one per pair of operators. In each, the pair permutes by
  `πⱼ`, drawn from the key only it holds, and reshares (one element per
  value from each of the pair). The third operator sends and learns
  nothing, and each operator sits out one step, so none knows the
  composite permutation.
- Values carry MACs under a fresh key through every step. Dropping,
  duplicating, swapping or altering a record, or applying a different
  permutation, makes the check fail (12 cheats in simulation, 2 over the
  network, all caught).
- Columns are independent, so a large store goes a block at a time with
  one check at the end.
- Cost: about 40 bytes per stored value per operator, or about 2.3 MB per
  4-finger record per operator per epoch. At a million people that is
  2.3 TB per operator per epoch, or about 23 GB for a group of 10,000.

**Step 3 (built): the two stages** (`screen_epoch` in
`sdk/src/mpc/job.rs`):

- **Stage 1 test:** at least 300 bits compared and `3n − 8d − 1 ≥ 0` (raw
  distance below 3/8) for some eye pairing at some shift. Fusion counts
  iris evidence only up to a normalised 0.34, which with at most 2,048
  bits is a raw distance of 0.3525, so nothing fusion could count is
  dropped. The test is linear on the ring, and only two signs per lane go
  back to bits.
- **Before opening the close positions,** the MACs are checked without
  revealing `α` (`check_macs`: a random authenticated mask made before the
  coin), and the AND gates are proved. The new record's shares stay usable
  for stage 2.
- **Measured:** about 4 KB, 15,600 AND gates and 10 ms per stored person
  per operator. The full comparison is about 0.5 MB.
- **Tests:** a returning person is found through exactly one close
  position; a stranger has none; someone enrolled since the shuffle is
  caught in the recent pool; lenses pass the two-stage screen and are
  caught by the full one. The same held on node1 (`node/README.md`).

**Step 5 (built): irises screen, fingers on the full path.** The epoch
holds irises only (about 0.33 MB per person per operator to reshuffle,
instead of 2.3 MB), and close positions are decided on both irises alone
(`fusion::fuse_iris_only`). Fingers are compared on the full path: flagged
captures (`screening.rs`), committee audits, and people enrolled since the
shuffle. See `node/README.md`.

**Step 4 (built): concurrent groups.** Stage 1's positions are split
across forked engines (`Engine::fork`: per-group PRF keys, logs, proofs
and coins; the job's MAC key is shared and stays secret), each on its own
channel. Groups overlap both CPU and round trips, the latter being what
would dominate between servers. Since the shuffle is global, groups are
slices of anonymous positions and open their own close positions. On
node1, 320 positions took 9.2 s with 1 group and 4.6 s with 2.

## How the rounds came down

| Step | MCC rounds | Whole decision |
|---|---|---|
| Ripple-carry adders, one addition at a time | 285 | 3,532 |
| Kogge–Stone adders (log₂ width rounds) and carry-save (Wallace) trees for bit counts, sums and products | 124 | 455 |
| Batching independent steps into the same gate calls (five iris bands, rows and columns, both iris pairings, all comparisons of one stage); `200·dot > 50·s` reduced to `4·dot > s` | **54** | **208** |

Traffic fell slightly as well, because carry-save trees need fewer AND gates
than chains of additions.

## Sums of products on the ring (built, with MACs)

Most of the comparison is dot products. The iris Hamming distance with
masks is `count = M·N` and `diff = A·N + M·B − 2·A·B` (with `A = a ∧ mₐ`,
`M = mₐ`, and `B`, `N` for the rotated stored code). The MCC cylinder score
is `4·dot − |a| − |b|`. On bit shares, every bit of every dot product is
an AND gate, followed by a bit-count tree.

`sdk/src/mpc/arith.rs` adds replicated sharing over Z/2⁶⁴. There a whole
dot product costs each operator one ring element: it sums its local cross
terms over all positions first, and only the total is reshared.

- **Conversions:**
  - bits to ring: operator 0 inputs `x₀ ⊕ x₁`, and `x₂` is already a ring
    sharing; two elements per bit, two rounds in all;
  - ring to bits: the three ring shares are three bit-shared integers for
    free, so one carry-save layer and one adder give the low bits.
- **What goes back to bits:** for MCC only the sign of
  `4·dot − |a| − |b| − 1`, 12 bits. For the iris, the counts, which go to
  the fusion circuit.
- **Equal results:** the ring circuits give the same counts as the bit
  circuits, at every shift and for every cylinder pair, and the same
  decisions (`mpc::iris`, `mpc::mcc` and `mpc::job` tests).

One comparison, 2 fingers, both records decrypted, totals for all three
operators:

| Phase | Bit layer | Ring layer |
|---|---|---|
| Iris counts | 564 K ANDs | 12 K ANDs, 7 KiB |
| MCC | 4.4 M ANDs | 328 K ANDs, 216 KiB |
| Fusion | 502 K ANDs | the same (bits) |
| Conversion to the ring (both records) | none | 8 K ANDs, 3.0 MiB |
| Verification of the AND gates | 17.6 M ANDs | 3.8 M ANDs, 5.4 MiB |
| **Whole job** | **23.5 M ANDs, 27.9 MiB** | **5.1 M ANDs, 9.2 MiB** |

The conversion is per record, so it belongs at enrolment, with the ring
shares kept between jobs. Without it, a comparison is about 6 MiB, and most
of that is verifying the fusion and MCC gates.

**Secure against a cheating operator: MACs.** These follow Abspoel,
Dalskov, Escudero and Nof (ACNS 2021), who carry Chida et al.'s compiler to
Z/2ᵏ with SPDZ2k-style MACs.

- Every ring value carries `α·x`, where `α` is a random shared key.
- A dot product computes `Σ x·y` and `Σ (α·x)·y` in the same round: two
  elements per lane.
- Converting bits: the three bit shares are ring sharings already. Their
  MACs and `x₀·x₁` are computed in one round, then the MAC of `x₀·x₁`, then
  `y·x₂` with its MAC: 3 rounds and 7 elements per bit.
- At the end (`verify_macs`), a coin tossed then gives each value a random
  coefficient. `α` is opened, then `Σ r·(α·z) − α·Σ r·z`, which must be 0
  for all three operators.
- With values in the low 16 bits of Z/2⁶⁴, a changed product passes with
  probability about 2⁻⁴².

Tests change every ring reshare, by every operator, by 1, 2¹⁵ or 2⁴⁰, in
simulation and over the network: each one aborts. The AND gates keep their
own check (`verify`).

With MACs, one 2-finger job (both records decrypted and converted) is
5.1 M ANDs and 17.0 MiB for all three operators, against 23.5 M ANDs and
27.9 MiB on bits. The conversion is 10.5 MiB of that. It happens once per
record, so it belongs at enrolment, with the ring shares kept between jobs.

## Beyond three operators

[decentralised-custody.md](decentralised-custody.md) designs the move to records stored
encrypted on the NotJustDex nodes (with their commitments on Acki Nacki), per-registry threshold keys that no one holds, and
large rotating committees of NotJustDex nodes.

## Still to build

- Running the iris and MCC stages concurrently over the network (saves
  about 50 rounds).
- Stage 1 on shares: screening every stored person with the cheap codes.
- Oblivious top-K selection.
- MCC cylinders in the template (version 3, about 15 KiB more per person for
  ten fingers).
- Networking between operators, and the pairwise PRF keys agreed at setup.
- Security against an operator who deviates is built for the bit layer.
  Every AND gate is proved correct with distributed zero-knowledge proofs
  (`sdk/src/mpc/dzk.rs`) before any result is opened, at about a kilobyte
  per proof. The checked triples (`malicious::verify`) remain for
  comparison.
- Ring shares are kept between jobs (built: `screen` in
  `sdk/src/mpc/job.rs`, about 3.7 MB per enrolled person per operator). Still
  to build: handing them over and refreshing them with the key.
- More of the fusion on the ring: `(n − 2d)²`, the band products and the
  weighted sums are ring products and linear combinations.

//! The fusion decision of [`crate::fusion`] on shares.
//!
//! Inputs, all shared: iris counts per eye pair and shift
//! ([`super::iris::iris_shift_counts`]) and MCC strong-cylinder counts per
//! finger pair ([`super::mcc::mcc_match`]), for a batch of stored
//! candidates. Output: one shared bit per candidate, "same person". The
//! iris bins become integer comparisons with no square root, evidence is a
//! sum of public weights times shared bits, and the final test needs no
//! minimum or maximum: some iris pairing plus each finger count reaches the
//! threshold.

use alloc::vec::Vec;

use super::iris::IrisCounts;
use super::mcc::{or_groups, MccOutcome};
use super::rss::{
    add, at_least, at_least_lanes, greater, mul, mul_const_lanes, sub, weighted_sum, Bits, Engine,
    Int,
};
use crate::fusion::{iris_edge_constant, FINGER_BINS, IRIS_BINS};
use crate::iris::MIN_COMPARED_BITS;

/// Shared parts of each candidate's score (see [`crate::fusion::Score`]),
/// one lane per candidate, and the decision.
pub struct SharedScore {
    pub iris_straight: Int,
    pub iris_crossed: Int,
    pub finger_rows: Int,
    pub finger_cols: Int,
    pub duplicate: Bits,
}

/// Width of score sums: enough for 2 irises and 10 fingers at full weight.
const SCORE_WIDTH: usize = 13;

fn deltas(weights: impl Iterator<Item = u32>) -> Vec<u64> {
    let mut prev = 0;
    weights
        .map(|w| {
            let d = (w - prev) as u64;
            prev = w;
            d
        })
        .collect()
}

/// Decide for `candidates` stored people at once. `iris` lanes are
/// `(candidate, i·2 + j, shift)`; `fingers` lanes are
/// `(candidate, new finger i, stored finger j)` with `n_new × n_stored` pairs.
/// Independent steps share rounds: lanes of different comparisons are laid
/// side by side and go through the same gate calls.
#[allow(clippy::too_many_arguments)]
pub fn fuse(
    e: &mut Engine,
    candidates: usize,
    iris: &IrisCounts,
    iris_reference: f32,
    fingers: &MccOutcome,
    n_new: usize,
    n_stored: usize,
    threshold: u32,
) -> SharedScore {
    let (n, d) = (&iris.count, &iris.diff);
    let lanes = n.lanes();
    let bins = IRIS_BINS.len();

    // One subtraction for three things: n − 300 (enough bits), 2d − n
    // (below half) and n − 2d (the value to square).
    let wide = 14;
    let twice_d = d.shifted(1);
    let min = Int::constant(lanes, MIN_COMPARED_BITS as u64, wide);
    let x = Int::concat(&[&n.resized(wide), &twice_d.resized(wide), &n.resized(wide)]);
    let y = Int::concat(&[&min, &n.resized(wide), &twice_d.resized(wide)]);
    let diffs = sub(e, &x, &y, wide);
    let enough = diffs.planes[wide - 1].slice(0, lanes).not();
    let below_half = diffs.planes[wide - 1].slice(lanes, lanes);
    let v = diffs.slice(2 * lanes, lanes).resized(12);

    // (n − 2d)² · 10⁴ against n · K_e for every band, in one tree.
    let sq = mul(e, &v, &v, 24);
    let w = 39;
    let mut parts: Vec<&Int> = alloc::vec![&sq];
    let n13 = n.resized(13);
    for _ in 0..bins {
        parts.push(&n13);
    }
    let resized: Vec<Int> = parts.iter().map(|p| p.resized(24)).collect();
    let stacked = Int::concat(&resized.iter().collect::<Vec<_>>());
    let mut consts = alloc::vec![10_000u64; lanes];
    for &(edge, _) in &IRIS_BINS {
        consts.extend(std::iter::repeat_n(
            iris_edge_constant(edge, iris_reference),
            lanes,
        ));
    }
    let scaled = mul_const_lanes(e, &stacked, &consts, w);
    let lhs = scaled.slice(0, lanes);
    let lhs_all = Int::concat(&(0..bins).map(|_| &lhs).collect::<Vec<_>>());
    let rhs_all = scaled.slice(lanes, bins * lanes);
    let within = greater(e, &rhs_all, &lhs_all, w).not(); // lanes (bin, candidate, pair, shift)
    let valid = e.and(&enough, &below_half);
    let valid_all = Bits::concat(&(0..bins).map(|_| &valid).collect::<Vec<_>>());
    let within = e.and(&within, &valid_all);
    let any_shift = or_groups(e, &within, iris.shifts); // lanes (bin, candidate, pair)

    // Iris evidence per (candidate, pair), then both pairings in one add.
    let per = candidates * 4;
    let band: Vec<Bits> = (0..bins).map(|b| any_shift.slice(b * per, per)).collect();
    let iris_w = weighted_sum(
        e,
        &band,
        &deltas(IRIS_BINS.iter().map(|b| b.1)),
        SCORE_WIDTH,
    );
    let pick = |pair: usize| (0..candidates).map(|c| c * 4 + pair).collect::<Vec<_>>();
    let left = Int::concat(&[&iris_w.gather(&pick(0)), &iris_w.gather(&pick(1))]);
    let right = Int::concat(&[&iris_w.gather(&pick(3)), &iris_w.gather(&pick(2))]);
    let pairings = add(e, &left, &right, SCORE_WIDTH, false, false);
    let (iris_straight, iris_crossed) = (
        pairings.slice(0, candidates),
        pairings.slice(candidates, candidates),
    );

    // Fingers: rows ≥ k and cols ≥ k for every band, in one comparison.
    let fl = fingers.rows.lanes();
    let fbins = FINGER_BINS.len();
    let wc = 8;
    let mut stack: Vec<&Int> = Vec::new();
    let mut ks = Vec::new();
    for &(k, _) in &FINGER_BINS {
        stack.push(&fingers.rows);
        ks.extend(std::iter::repeat_n(k as u64, fl));
    }
    for &(k, _) in &FINGER_BINS {
        stack.push(&fingers.cols);
        ks.extend(std::iter::repeat_n(k as u64, fl));
    }
    let stacked: Vec<Int> = stack.iter().map(|i| i.resized(wc)).collect();
    let ge = at_least_lanes(
        e,
        &Int::concat(&stacked.iter().collect::<Vec<_>>()),
        &ks,
        wc,
    );
    let all = e.and(&ge.slice(0, fbins * fl), &ge.slice(fbins * fl, fbins * fl)); // lanes (bin, c, i, j)
    let per_bin = candidates * n_new * n_stored;
    let by_col: Vec<usize> = (0..all.lanes)
        .map(|l| {
            let (b, r) = (l / per_bin, l % per_bin);
            let (c, r) = (r / (n_new * n_stored), r % (n_new * n_stored));
            let (j, i) = (r / n_new, r % n_new);
            b * per_bin + c * n_new * n_stored + i * n_stored + j
        })
        .collect();
    let (row_hit, col_hit) = if n_new == n_stored {
        let h = or_groups(e, &Bits::concat(&[&all, &all.gather(&by_col)]), n_stored);
        let half = h.lanes / 2;
        (h.slice(0, half), h.slice(half, half))
    } else {
        (
            or_groups(e, &all, n_stored),
            or_groups(e, &all.gather(&by_col), n_new),
        )
    };
    // Rows in the first `candidates` lanes, columns in the next.
    let finger_deltas = deltas(FINGER_BINS.iter().map(|b| b.1));
    let zero = Bits::zero(candidates);
    let (mut bits, mut weights) = (Vec::new(), Vec::new());
    for (b, &dw) in finger_deltas.iter().enumerate() {
        for k in 0..n_new {
            let h = row_hit.gather(
                &(0..candidates)
                    .map(|c| b * candidates * n_new + c * n_new + k)
                    .collect::<Vec<_>>(),
            );
            bits.push(Bits::concat(&[&h, &zero]));
            weights.push(dw);
        }
        for k in 0..n_stored {
            let h = col_hit.gather(
                &(0..candidates)
                    .map(|c| b * candidates * n_stored + c * n_stored + k)
                    .collect::<Vec<_>>(),
            );
            bits.push(Bits::concat(&[&zero, &h]));
            weights.push(dw);
        }
    }
    let finger_sums = weighted_sum(e, &bits, &weights, SCORE_WIDTH);
    let (finger_rows, finger_cols) = (
        finger_sums.slice(0, candidates),
        finger_sums.slice(candidates, candidates),
    );

    // Some iris pairing reaches the threshold with both finger counts: four
    // sums and four comparisons in one go.
    let sw = SCORE_WIDTH + 1;
    let i4 = Int::concat(&[&iris_straight, &iris_straight, &iris_crossed, &iris_crossed]);
    let f4 = Int::concat(&[&finger_rows, &finger_cols, &finger_rows, &finger_cols]);
    let totals = add(e, &i4, &f4, sw, false, false);
    let ok = at_least(e, &totals, threshold as u64, sw + 1);
    let c = candidates;
    let pairs_ok = e.and(
        &Bits::concat(&[&ok.slice(0, c), &ok.slice(2 * c, c)]),
        &Bits::concat(&[&ok.slice(c, c), &ok.slice(3 * c, c)]),
    );
    let duplicate = e.or(&pairs_ok.slice(0, c), &pairs_ok.slice(c, c));
    SharedScore {
        iris_straight,
        iris_crossed,
        finger_rows,
        finger_cols,
        duplicate,
    }
}

/// The decision on irises alone, for stage 2 of the two-stage screen
/// ([`super::job::screen_epoch`]): [`fuse`] with no finger evidence, so
/// some pairing of both eyes must reach the threshold by itself. One
/// shared bit per candidate.
pub fn fuse_iris_only(
    e: &mut Engine,
    candidates: usize,
    iris: &IrisCounts,
    iris_reference: f32,
    threshold: u32,
) -> Bits {
    let none = MccOutcome {
        is_match: Bits::zero(candidates),
        rows: Int::constant(candidates, 0, 8),
        cols: Int::constant(candidates, 0, 8),
    };
    fuse(e, candidates, iris, iris_reference, &none, 1, 1, threshold).duplicate
}

#[cfg(test)]
mod tests {
    use super::super::iris::{iris_shift_counts, share_iris, SharedIris};
    use super::super::mcc::{mcc_match, share_finger, SharedFinger};
    use super::*;
    use crate::fingerprint::mcc::{mcc_template, MccMatchParams, MccParams, MccTemplate};
    use crate::fingerprint::synth::{impression, master, Press, IMP_H, IMP_W};
    use crate::fingerprint::{fingerprint_template, FingerImage};
    use crate::fusion::{
        score, threshold as fusion_threshold, Evidence, DEFAULT_FALSE_REFUSAL_EXP,
    };
    use crate::iris::{IrisCode, DEFAULT_MAX_SHIFT};
    use crate::person::tests::{body, capture_iris};
    use crate::person::{Eye, PersonCodes, Slot};
    use rand::SeedableRng;

    fn mcc(seed: u64, press: &Press) -> MccTemplate {
        let px = impression(&master(seed), press);
        let t = fingerprint_template(&FingerImage::new(IMP_W, IMP_H, &px).unwrap()).unwrap();
        mcc_template(t.minutiae(), &MccParams::default())
    }

    struct Rec {
        codes: PersonCodes,
        irises: [IrisCode; 2],
        fingers: Vec<MccTemplate>,
    }

    fn rec(id: u64, visit: u64, eyes_of: u64, n_fingers: u64) -> Rec {
        let b = body(eyes_of);
        let irises = [
            capture_iris(&b, Eye::Left, visit),
            capture_iris(&b, Eye::Right, visit),
        ];
        let codes = PersonCodes {
            irises: [Slot::Code(irises[0].clone()), Slot::Code(irises[1].clone())],
            fingers: core::array::from_fn(|_| Slot::Skipped),
        };
        let fingers = (0..n_fingers)
            .map(|k| {
                let seed = 9500 + 4 * id + k;
                let press = if visit == 0 {
                    Press {
                        seed,
                        ..Press::clean()
                    }
                } else {
                    Press {
                        rotation: 0.15,
                        dx: 10.0,
                        dy: -8.0,
                        distortion: 2.0,
                        noise: 9.0,
                        dry: 0.2,
                        seed: 60 + seed,
                    }
                };
                mcc(seed, &press)
            })
            .collect();
        Rec {
            codes,
            irises,
            fingers,
        }
    }

    #[test]
    fn the_shared_decision_equals_the_plain_one() {
        let (p, mp) = (MccParams::default(), MccMatchParams::default());
        let t = fusion_threshold(1_000_000, DEFAULT_FALSE_REFUSAL_EXP);
        let nf = 3; // fingers per record, to keep the test quick
                    // New: person 70 returning behind patterned lenses (eyes of 79).
        let new = rec(70, 1, 79, nf);
        // Candidates: person 70 enrolled, and a stranger.
        let stored = [rec(70, 0, 70, nf), rec(71, 0, 71, nf)];
        let plain: Vec<_> = stored
            .iter()
            .map(|s| {
                score(&Evidence::gather(
                    &new.codes,
                    &s.codes,
                    &new.fingers,
                    &s.fingers,
                    &mp,
                ))
            })
            .collect();

        let mut rng = rand::rngs::StdRng::seed_from_u64(12);
        let s_new_i: Vec<SharedIris> = new.irises.iter().map(|c| share_iris(c, &mut rng)).collect();
        let s_new_f: Vec<SharedFinger> = new
            .fingers
            .iter()
            .map(|f| share_finger(f, &p, &mut rng))
            .collect();
        let s_st_i: Vec<Vec<SharedIris>> = stored
            .iter()
            .map(|s| s.irises.iter().map(|c| share_iris(c, &mut rng)).collect())
            .collect();
        let s_st_f: Vec<Vec<SharedFinger>> = stored
            .iter()
            .map(|s| {
                s.fingers
                    .iter()
                    .map(|f| share_finger(f, &p, &mut rng))
                    .collect()
            })
            .collect();

        let mut e = Engine::new([5; 32]);
        let mut iris_pairs = Vec::new();
        let mut finger_pairs = Vec::new();
        for c in 0..stored.len() {
            for i in 0..2 {
                for j in 0..2 {
                    iris_pairs.push((&s_new_i[i], &s_st_i[c][j]));
                }
            }
            for i in 0..nf as usize {
                for j in 0..nf as usize {
                    finger_pairs.push((&s_new_f[i], &s_st_f[c][j]));
                }
            }
        }
        let counts = iris_shift_counts(&mut e, &iris_pairs, DEFAULT_MAX_SHIFT, 2);
        let r_iris = e.rounds;
        let fingers = mcc_match(&mut e, &finger_pairs, &mp);
        let r_mcc = e.rounds - r_iris;
        let reference = new.irises[0].reference_bits();
        let out = fuse(
            &mut e,
            stored.len(),
            &counts,
            reference,
            &fingers,
            nf as usize,
            nf as usize,
            t,
        );
        let (gates, rounds, sent) = (e.and_gates, e.rounds, e.sent_bits);
        std::println!(
            "rounds: iris counts {r_iris}, MCC {r_mcc} (independent: they can overlap), fusion {}",
            rounds - r_iris - r_mcc
        );

        let dup = out.duplicate.reveal(&mut e);
        let parts = [
            &out.iris_straight,
            &out.iris_crossed,
            &out.finger_rows,
            &out.finger_cols,
        ]
        .map(|v| v.reveal(&mut e));
        for (c, s) in plain.iter().enumerate() {
            assert_eq!(
                [parts[0][c], parts[1][c], parts[2][c], parts[3][c]].map(|v| v as u32),
                [
                    s.iris_straight,
                    s.iris_crossed,
                    s.finger_rows,
                    s.finger_cols
                ],
                "candidate {c}"
            );
            assert_eq!(dup[c], s.is_duplicate(t), "candidate {c}: {s:?}");
        }
        assert_eq!(
            dup,
            [true, false],
            "caught by fingers behind lenses; stranger not"
        );
        std::println!(
            "2 candidates × (4 iris pairs × 17 shifts + {} finger pairs): {gates} AND gates, {rounds} rounds, {} KiB",
            nf * nf,
            sent / 8 / 1024
        );
    }
}

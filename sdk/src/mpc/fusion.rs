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
use super::mcc::MccOutcome;
use super::rss::{add, and_all, at_least, greater, mul, mul_const, sub, weighted_sum, Bits, Engine, Int};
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

/// OR over groups of `m` consecutive lanes.
fn or_groups(e: &mut Engine, bits: &Bits, m: usize) -> Bits {
    let groups = bits.lanes / m;
    let mut cur = bits.clone();
    let mut m = m;
    while m > 1 {
        let (half, next) = (m / 2, m / 2 + m % 2);
        let padded = Bits::concat(&[&cur, &Bits::zero(1)]);
        let zero = cur.lanes;
        let (mut l, mut r) = (Vec::new(), Vec::new());
        for g in 0..groups {
            for k in 0..next {
                l.push(if k < half { g * m + k } else { g * m + m - 1 });
                r.push(if k < half { g * m + half + k } else { zero });
            }
        }
        cur = e.or(&padded.gather(&l), &padded.gather(&r));
        m = next;
    }
    cur
}

/// Decide for `candidates` stored people at once. `iris` lanes are
/// `(candidate, i·2 + j, shift)`; `fingers` lanes are
/// `(candidate, new finger i, stored finger j)` with `n_new × n_stored` pairs.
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
    // Iris: one bit per (bin, candidate, pair, shift), then OR over shifts.
    let (n, d) = (&iris.count, &iris.diff);
    let wide = 14;
    let enough = at_least(e, n, MIN_COMPARED_BITS as u64, wide);
    let twice_d = d.shifted(1);
    let below_half = greater(e, n, &twice_d, wide);
    let v = sub(e, n, &twice_d, 12);
    let sq = mul(e, &v, &v, 24);
    let w = 39;
    let lhs = mul_const(e, &sq, 10_000, w);
    let mut within = Vec::new();
    for &(edge, _) in &IRIS_BINS {
        let rhs = mul_const(e, &n.resized(13), iris_edge_constant(edge, iris_reference), w);
        within.push(greater(e, &rhs, &lhs, w).not());
    }
    let valid = e.and(&enough, &below_half);
    let valid_all: Vec<Bits> = (0..IRIS_BINS.len()).map(|_| valid.clone()).collect();
    let within = and_all(e, &within, &valid_all);
    let any_shift = or_groups(e, &Bits::concat(&within.iter().collect::<Vec<_>>()), iris.shifts);
    // any_shift lanes: (bin, candidate, pair).
    let per_pair = candidates * 4;
    let bin_bits = |pair: usize| -> Vec<Bits> {
        (0..IRIS_BINS.len())
            .map(|b| any_shift.gather(&(0..candidates).map(|c| b * per_pair + c * 4 + pair).collect::<Vec<_>>()))
            .collect()
    };
    let iris_deltas = deltas(IRIS_BINS.iter().map(|b| b.1));
    let mut iris_w: Vec<Int> = Vec::new();
    for pair in 0..4 {
        iris_w.push(weighted_sum(e, &bin_bits(pair), &iris_deltas, SCORE_WIDTH));
    }
    let iris_straight = add(e, &iris_w[0], &iris_w[3], SCORE_WIDTH, false, false);
    let iris_crossed = add(e, &iris_w[1], &iris_w[2], SCORE_WIDTH, false, false);

    // Fingers: one bit per (bin, candidate, i, j).
    let wc = 8;
    let mut finger_bits = Vec::new();
    for &(k, _) in &FINGER_BINS {
        let r = at_least(e, &fingers.rows, k as u64, wc);
        let c = at_least(e, &fingers.cols, k as u64, wc);
        finger_bits.push((r, c));
    }
    let (rs, cs): (Vec<Bits>, Vec<Bits>) = finger_bits.into_iter().unzip();
    let both = and_all(e, &rs, &cs);
    let all = Bits::concat(&both.iter().collect::<Vec<_>>());
    let per_bin = candidates * n_new * n_stored;
    // Rows: OR over j (already innermost). Columns: regroup with i innermost.
    let by_col: Vec<usize> = (0..all.lanes)
        .map(|l| {
            let (b, r) = (l / per_bin, l % per_bin);
            let (c, r) = (r / (n_new * n_stored), r % (n_new * n_stored));
            let (j, i) = (r / n_new, r % n_new);
            b * per_bin + c * n_new * n_stored + i * n_stored + j
        })
        .collect();
    let row_hit = or_groups(e, &all, n_stored); // lanes (bin, c, i)
    let col_hit = or_groups(e, &all.gather(&by_col), n_new); // lanes (bin, c, j)
    let finger_deltas = deltas(FINGER_BINS.iter().map(|b| b.1));
    let sum_hits = |e: &mut Engine, hits: &Bits, per: usize| -> Int {
        let mut bits = Vec::new();
        let mut weights = Vec::new();
        for (b, &dw) in finger_deltas.iter().enumerate() {
            for k in 0..per {
                bits.push(hits.gather(&(0..candidates).map(|c| b * candidates * per + c * per + k).collect::<Vec<_>>()));
                weights.push(dw);
            }
        }
        weighted_sum(e, &bits, &weights, SCORE_WIDTH)
    };
    let finger_rows = sum_hits(e, &row_hit, n_new);
    let finger_cols = sum_hits(e, &col_hit, n_stored);

    // Some iris pairing reaches the threshold with both finger counts.
    let sw = SCORE_WIDTH + 1;
    let mut verdicts = Vec::new();
    for i in [&iris_straight, &iris_crossed] {
        let with_rows = add(e, i, &finger_rows, sw, false, false);
        let with_cols = add(e, i, &finger_cols, sw, false, false);
        let a = at_least(e, &with_rows, threshold as u64, sw + 1);
        let b = at_least(e, &with_cols, threshold as u64, sw + 1);
        verdicts.push(e.and(&a, &b));
    }
    let duplicate = e.or(&verdicts[0], &verdicts[1]);
    SharedScore { iris_straight, iris_crossed, finger_rows, finger_cols, duplicate }
}

#[cfg(test)]
mod tests {
    use super::super::iris::{iris_shift_counts, share_iris, SharedIris};
    use super::super::mcc::{mcc_match, share_finger, SharedFinger};
    use super::*;
    use crate::fingerprint::mcc::{mcc_template, MccMatchParams, MccParams, MccTemplate};
    use crate::fingerprint::synth::{impression, master, Press, IMP_H, IMP_W};
    use crate::fingerprint::{fingerprint_template, FingerImage};
    use crate::fusion::{score, threshold as fusion_threshold, Evidence, DEFAULT_FALSE_REFUSAL_EXP};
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
        let irises = [capture_iris(&b, Eye::Left, visit), capture_iris(&b, Eye::Right, visit)];
        let codes = PersonCodes {
            irises: [Slot::Code(irises[0].clone()), Slot::Code(irises[1].clone())],
            fingers: core::array::from_fn(|_| Slot::Skipped),
        };
        let fingers = (0..n_fingers)
            .map(|k| {
                let seed = 9500 + 4 * id + k;
                let press = if visit == 0 {
                    Press { seed, ..Press::clean() }
                } else {
                    Press { rotation: 0.15, dx: 10.0, dy: -8.0, distortion: 2.0, noise: 9.0, dry: 0.2, seed: 60 + seed }
                };
                mcc(seed, &press)
            })
            .collect();
        Rec { codes, irises, fingers }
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
            .map(|s| score(&Evidence::gather(&new.codes, &s.codes, &new.fingers, &s.fingers, &mp)))
            .collect();

        let mut rng = rand::rngs::StdRng::seed_from_u64(12);
        let s_new_i: Vec<SharedIris> = new.irises.iter().map(|c| share_iris(c, &mut rng)).collect();
        let s_new_f: Vec<SharedFinger> = new.fingers.iter().map(|f| share_finger(f, &p, &mut rng)).collect();
        let s_st_i: Vec<Vec<SharedIris>> = stored.iter().map(|s| s.irises.iter().map(|c| share_iris(c, &mut rng)).collect()).collect();
        let s_st_f: Vec<Vec<SharedFinger>> =
            stored.iter().map(|s| s.fingers.iter().map(|f| share_finger(f, &p, &mut rng)).collect()).collect();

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
        let fingers = mcc_match(&mut e, &finger_pairs, &mp);
        let reference = new.irises[0].reference_bits();
        let out = fuse(&mut e, stored.len(), &counts, reference, &fingers, nf as usize, nf as usize, t);
        let (gates, rounds, sent) = (e.and_gates, e.rounds, e.sent_bits);

        let dup = out.duplicate.reveal(&mut e);
        let parts = [&out.iris_straight, &out.iris_crossed, &out.finger_rows, &out.finger_cols].map(|v| v.reveal(&mut e));
        for (c, s) in plain.iter().enumerate() {
            assert_eq!(
                [parts[0][c], parts[1][c], parts[2][c], parts[3][c]].map(|v| v as u32),
                [s.iris_straight, s.iris_crossed, s.finger_rows, s.finger_cols],
                "candidate {c}"
            );
            assert_eq!(dup[c], s.is_duplicate(t), "candidate {c}: {s:?}");
        }
        assert_eq!(dup, [true, false], "caught by fingers behind lenses; stranger not");
        std::println!(
            "2 candidates × (4 iris pairs × 17 shifts + {} finger pairs): {gates} AND gates, {rounds} rounds, {} KiB",
            nf * nf,
            sent / 8 / 1024
        );
    }
}

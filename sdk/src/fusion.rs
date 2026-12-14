//! Evidence fusion: one decision from every part of two records.
//!
//! Each compared part adds evidence in proportion to how rarely two
//! *different* people agree that closely: about `log10(1 / false-match odds)`,
//! counted here in tenths ("decibans"). Parts of different people are
//! independent, so their odds multiply and their evidence adds. Two records
//! are the same person when the total reaches a threshold set by the
//! registry's size ([`threshold`]): an enrolment is compared with everyone
//! in the registry, so a larger registry needs stronger evidence for the same
//! small chance of refusing an honest newcomer.
//!
//! **Only agreement counts; disagreement never subtracts.** In an honest
//! test a mismatch would be evidence against, but here the person presenting
//! may be trying to look new: patterned lenses make the irises disagree,
//! worn or covered fingers make fingers disagree. Letting that cancel the
//! parts that do agree would let anyone defeat the check by faking a single
//! modality. So a returning person is caught by whatever they can't hide,
//! and combining modalities makes the decision stronger, never easier to
//! dodge.
//!
//! Inputs: per iris pair, the differing and compared bits at every shift;
//! per finger pair, the MCC strong-cylinder counts. [`crate::mpc::fusion`]
//! computes the same decision on shares, bit for bit.

use alloc::vec::Vec;

use crate::fingerprint::mcc::{mcc_compare, MccMatchParams, MccTemplate};
use crate::iris::{IrisCode, DEFAULT_MAX_SHIFT, MIN_COMPARED_BITS};
use crate::person::PersonCodes;

/// Iris evidence: (normalized distance edge, decibans) for distances at or
/// below the edge. Conservative: below both the binomial model of iris codes
/// (249 degrees of freedom: 0.32 → about 1 in 250 million) and Daugman's
/// published odds. Recalibrate on real scans.
pub const IRIS_BINS: [(f32, u32); 5] =
    [(0.34, 45), (0.32, 65), (0.30, 80), (0.28, 100), (0.26, 120)];

/// Finger evidence: (strong cylinders in both directions, decibans).
/// Conservative placeholders (synthetic impostors never exceeded 2).
pub const FINGER_BINS: [(u32, u32); 3] = [(6, 25), (10, 40), (16, 50)];

/// Default chance of refusing an honest newcomer, as a power of ten: 4 → 1
/// in 10,000 enrolments.
pub const DEFAULT_FALSE_REFUSAL_EXP: u32 = 4;

/// Decibans needed in a registry of `registry_size` people for a false
/// refusal chance of `10^-false_refusal_exp` per enrolment:
/// `10 · (⌈log10 N⌉ + exp)`.
pub fn threshold(registry_size: u64, false_refusal_exp: u32) -> u32 {
    let mut digits = 0;
    let mut n = registry_size.saturating_sub(1);
    while n > 0 {
        digits += 1;
        n /= 10;
    }
    10 * (digits.max(1) + false_refusal_exp)
}

/// The public constant of the integer test for one iris edge `e`, given the
/// reference bit count `r`: `K = round(((1 − 2e)·100)² · r)`.
pub fn iris_edge_constant(edge: f32, reference: f32) -> u64 {
    let c = (1.0 - 2.0 * edge) * 100.0;
    libm::roundf(c * c * reference) as u64
}

/// Whether a shift with `diff` of `count` bits differing is within an edge:
/// the normalized distance `0.5 − (0.5 − d/n)·√(n/r) ≤ e`, as the integer
/// test `n ≥ MIN_COMPARED_BITS ∧ n > 2d ∧ (n − 2d)²·10⁴ ≥ n·K`.
pub fn iris_within(diff: u32, count: u32, k: u64) -> bool {
    if count < MIN_COMPARED_BITS || count <= 2 * diff {
        return false;
    }
    let v = (count - 2 * diff) as u64;
    v * v * 10_000 >= count as u64 * k
}

/// Evidence from one iris pair: the strongest bin any shift reaches.
pub fn iris_weight(shifts: &[(u32, u32)], reference: f32) -> u32 {
    IRIS_BINS
        .iter()
        .filter(|(edge, _)| {
            let k = iris_edge_constant(*edge, reference);
            shifts.iter().any(|&(d, n)| iris_within(d, n, k))
        })
        .map(|&(_, w)| w)
        .max()
        .unwrap_or(0)
}

/// Evidence from one finger pair.
pub fn finger_weight(rows: u32, cols: u32) -> u32 {
    FINGER_BINS
        .iter()
        .filter(|&&(k, _)| rows >= k && cols >= k)
        .map(|&(_, w)| w)
        .max()
        .unwrap_or(0)
}

/// What fusion compares: everything measurable between two records.
#[derive(Debug, Clone, PartialEq)]
pub struct Evidence {
    /// `iris[i][j]`: new eye i against stored eye j, per shift (empty if
    /// either is missing).
    pub iris: [[Vec<(u32, u32)>; 2]; 2],
    /// Reference bit count of the iris codes.
    pub iris_reference: f32,
    /// `fingers[i][j]`: (rows, cols) of new finger i against stored finger j.
    pub fingers: Vec<Vec<(u32, u32)>>,
}

impl Evidence {
    /// Gather the evidence between two records. `new_mcc` and `stored_mcc`
    /// are the cylinders of each record's present fingers.
    pub fn gather(
        new: &PersonCodes,
        stored: &PersonCodes,
        new_mcc: &[MccTemplate],
        stored_mcc: &[MccTemplate],
        mp: &MccMatchParams,
    ) -> Self {
        let mut iris: [[Vec<(u32, u32)>; 2]; 2] = Default::default();
        let mut reference = 0.0;
        for (i, a) in new.irises.iter().enumerate() {
            for (j, b) in stored.irises.iter().enumerate() {
                if let (Some(a), Some(b)) = (a.code(), b.code()) {
                    iris[i][j] = a.shift_counts(b, DEFAULT_MAX_SHIFT).unwrap_or_default();
                    reference = a.reference_bits();
                }
            }
        }
        let fingers = new_mcc
            .iter()
            .map(|a| {
                stored_mcc
                    .iter()
                    .map(|b| {
                        let m = mcc_compare(a, b, mp);
                        (m.rows, m.cols)
                    })
                    .collect()
            })
            .collect();
        Evidence {
            iris,
            iris_reference: reference,
            fingers,
        }
    }
}

/// The parts of the score, as the MPC computes them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Score {
    /// Iris evidence pairing left–left and right–right.
    pub iris_straight: u32,
    /// Iris evidence pairing left–right and right–left (eyes swapped).
    pub iris_crossed: u32,
    /// Finger evidence counted from the new record's fingers (each its best
    /// partner) and from the stored record's.
    pub finger_rows: u32,
    pub finger_cols: u32,
}

impl Score {
    /// The total evidence: the better iris pairing plus the smaller of the
    /// two finger counts (each finger can't be credited twice).
    pub fn total(&self) -> u32 {
        self.iris_straight.max(self.iris_crossed) + self.finger_rows.min(self.finger_cols)
    }

    /// Same person: some iris pairing reaches the threshold together with
    /// both finger counts (this equals `total() >= threshold`).
    pub fn is_duplicate(&self, threshold: u32) -> bool {
        [self.iris_straight, self.iris_crossed]
            .iter()
            .any(|&i| i + self.finger_rows >= threshold && i + self.finger_cols >= threshold)
    }
}

pub fn score(ev: &Evidence) -> Score {
    let w = |i: usize, j: usize| iris_weight(&ev.iris[i][j], ev.iris_reference);
    let fw: Vec<Vec<u32>> = ev
        .fingers
        .iter()
        .map(|r| r.iter().map(|&(a, b)| finger_weight(a, b)).collect())
        .collect();
    let finger_rows = fw
        .iter()
        .map(|r| r.iter().copied().max().unwrap_or(0))
        .sum();
    let n_stored = fw.first().map_or(0, |r| r.len());
    let finger_cols = (0..n_stored)
        .map(|j| fw.iter().map(|r| r[j]).max().unwrap_or(0))
        .sum();
    Score {
        iris_straight: w(0, 0) + w(1, 1),
        iris_crossed: w(0, 1) + w(1, 0),
        finger_rows,
        finger_cols,
    }
}

/// Iris codes compared for evidence with the default shifts.
pub fn iris_shifts(a: &IrisCode, b: &IrisCode) -> Vec<(u32, u32)> {
    a.shift_counts(b, DEFAULT_MAX_SHIFT).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fingerprint::mcc::{mcc_template, MccParams};
    use crate::fingerprint::synth::{impression, master, Press, IMP_H, IMP_W};
    use crate::fingerprint::{fingerprint_template, FingerImage};
    use crate::person::tests::{body, capture_iris};
    use crate::person::{Eye, Slot};

    fn mcc(seed: u64, press: &Press) -> MccTemplate {
        let px = impression(&master(seed), press);
        let t = fingerprint_template(&FingerImage::new(IMP_W, IMP_H, &px).unwrap()).unwrap();
        mcc_template(t.minutiae(), &MccParams::default())
    }

    fn hard(seed: u64) -> Press {
        Press {
            rotation: 0.15,
            dx: 10.0,
            dy: -8.0,
            distortion: 2.0,
            noise: 9.0,
            dry: 0.2,
            seed: 60 + seed,
        }
    }

    /// Irises of body `id` (visit), and MCC cylinders of its 4 standard
    /// fingers (masters 9000 + 4·id + k).
    fn person(id: u64, visit: u64) -> (PersonCodes, Vec<MccTemplate>) {
        let b = body(id);
        let codes = PersonCodes {
            irises: [
                Slot::Code(capture_iris(&b, Eye::Left, visit)),
                Slot::Code(capture_iris(&b, Eye::Right, visit)),
            ],
            fingers: core::array::from_fn(|_| Slot::Skipped),
        };
        let fingers = (0..4)
            .map(|k| {
                let seed = 9000 + 4 * id + k;
                if visit == 0 {
                    mcc(
                        seed,
                        &Press {
                            seed,
                            ..Press::clean()
                        },
                    )
                } else {
                    mcc(seed, &hard(seed))
                }
            })
            .collect();
        (codes, fingers)
    }

    fn evidence(
        new: &(PersonCodes, Vec<MccTemplate>),
        stored: &(PersonCodes, Vec<MccTemplate>),
    ) -> Evidence {
        Evidence::gather(
            &new.0,
            &stored.0,
            &new.1,
            &stored.1,
            &MccMatchParams::default(),
        )
    }

    #[test]
    fn thresholds_grow_with_the_registry() {
        assert_eq!(threshold(1, 4), 50);
        assert_eq!(threshold(10_000, 4), 80);
        assert_eq!(threshold(1_000_000, 4), 100);
        assert_eq!(threshold(1_000_001, 4), 110);
        assert_eq!(threshold(1_000_000_000, 4), 130);
    }

    #[test]
    fn the_integer_iris_test_is_the_normalized_distance() {
        let r = 0.85 * 2048.0;
        for &(edge, _) in &IRIS_BINS {
            let k = iris_edge_constant(edge, r);
            for n in [300u32, 700, 1200, 1741, 2048] {
                for d in (0..n / 2).step_by(7) {
                    let hd_norm = 0.5 - (0.5 - d as f32 / n as f32) * libm::sqrtf(n as f32 / r);
                    // Equal away from the edge (rounding of K aside).
                    if (hd_norm - edge).abs() > 1e-3 {
                        assert_eq!(
                            iris_within(d, n, k),
                            hd_norm <= edge,
                            "e {edge} d {d} n {n} hd {hd_norm}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn a_returning_person_is_caught_and_strangers_are_not() {
        let t = threshold(1_000_000, DEFAULT_FALSE_REFUSAL_EXP);
        let stored = person(50, 0);
        let s = score(&evidence(&person(50, 1), &stored));
        assert!(s.is_duplicate(t) && s.total() >= t, "{s:?}");
        assert!(s.iris_straight >= 2 * 100, "{s:?}");

        for other in 51..55 {
            let s = score(&evidence(&person(other, 0), &stored));
            assert_eq!(s.total(), 0, "stranger {other}: {s:?}");
            assert!(!s.is_duplicate(t));
        }
    }

    #[test]
    fn hiding_the_irises_does_not_help() {
        let t = threshold(1_000_000, DEFAULT_FALSE_REFUSAL_EXP);
        let stored = person(56, 0);
        // Patterned lenses: the irises seen belong to nobody enrolled.
        let mut back = person(56, 1);
        let lens = body(57);
        back.0.irises = [
            Slot::Code(capture_iris(&lens, Eye::Left, 1)),
            Slot::Code(capture_iris(&lens, Eye::Right, 1)),
        ];
        let s = score(&evidence(&back, &stored));
        assert_eq!(s.iris_straight.max(s.iris_crossed), 0, "{s:?}");
        assert!(s.is_duplicate(t), "fingers alone: {s:?}");
        // Swapped eyes count through the crossed pairing.
        let mut swapped = person(56, 1);
        swapped.0.irises.swap(0, 1);
        let s = score(&evidence(&swapped, &stored));
        assert!(
            s.iris_crossed > s.iris_straight && s.is_duplicate(t),
            "{s:?}"
        );
    }

    #[test]
    fn is_duplicate_equals_total_at_threshold() {
        for (a, b, r, c) in [
            (0, 0, 0, 0),
            (120, 80, 40, 25),
            (65, 0, 50, 50),
            (0, 45, 100, 25),
            (200, 120, 0, 0),
        ] {
            let s = Score {
                iris_straight: a,
                iris_crossed: b,
                finger_rows: r,
                finger_cols: c,
            };
            for t in [50, 80, 100, 110, 130, 200] {
                assert_eq!(s.is_duplicate(t), s.total() >= t, "{s:?} at {t}");
            }
        }
    }
}

//! Iris codes compared on shares: masked Hamming distances at every shift.
//!
//! For each pair and shift the operators compute, in shares,
//! `diff = |(a ⊕ b′) ∧ m_a ∧ m_b′|` and `count = |m_a ∧ m_b′|`, where `b′` is
//! the stored code rotated by the shift (a rotation is a local
//! rearrangement of shares). Exactly what
//! [`crate::bitcode::BitCode::shift_counts`] computes in the clear.

use alloc::vec::Vec;

use super::rss::{and_all, popcount, Bits, Engine, Int};
use crate::iris::IrisCode;

/// An iris code and its mask, shared; lane `r · row_bits + p` is bit `p`
/// of row `r`.
#[derive(Debug, Clone)]
pub struct SharedIris {
    pub rows: usize,
    pub row_bits: usize,
    pub code: Bits,
    pub mask: Bits,
}

/// Share an iris code (done on the phone).
pub fn share_iris(c: &IrisCode, rng: &mut impl rand::RngCore) -> SharedIris {
    let b = c.bits();
    let (rows, row_bits) = (b.rows(), b.row_bits());
    let mut code = Vec::with_capacity(rows * row_bits);
    let mut mask = Vec::with_capacity(rows * row_bits);
    for r in 0..rows {
        for p in 0..row_bits {
            let v = b.bit(r, p);
            code.push(v == Some(true));
            mask.push(v.is_some());
        }
    }
    SharedIris { rows, row_bits, code: Bits::share(&code, rng), mask: Bits::share(&mask, rng) }
}

/// Shared counts; lane `p · shifts + s` is pair `p` at shift `s − max_shift`.
pub struct IrisCounts {
    pub shifts: usize,
    pub diff: Int,
    pub count: Int,
}

/// Masked Hamming counts of every pair `(new, stored)` at shifts
/// `-max_shift..=max_shift`, `step` bits per shift (2 for iris codes).
pub fn iris_shift_counts(e: &mut Engine, pairs: &[(&SharedIris, &SharedIris)], max_shift: usize, step: usize) -> IrisCounts {
    let (rows, row_bits) = (pairs[0].0.rows, pairs[0].0.row_bits);
    let n = rows * row_bits;
    let ms = max_shift.min(row_bits / step / 2);
    let shifts = 2 * ms + 1;
    let lanes = pairs.len() * shifts;
    let a = Bits::concat(&pairs.iter().map(|p| &p.0.code).collect::<Vec<_>>());
    let ma = Bits::concat(&pairs.iter().map(|p| &p.0.mask).collect::<Vec<_>>());
    let b = Bits::concat(&pairs.iter().map(|p| &p.1.code).collect::<Vec<_>>());
    let mb = Bits::concat(&pairs.iter().map(|p| &p.1.mask).collect::<Vec<_>>());
    let (mut pa, mut pma, mut pb, mut pmb) = (Vec::with_capacity(n), Vec::with_capacity(n), Vec::with_capacity(n), Vec::with_capacity(n));
    for t in 0..n {
        let (r, p) = (t / row_bits, t % row_bits);
        let ia: Vec<usize> = (0..lanes).map(|l| (l / shifts) * n + t).collect();
        let ib: Vec<usize> = (0..lanes)
            .map(|l| {
                let s = (l % shifts) as i64 - ms as i64;
                let rot = (s * step as i64).rem_euclid(row_bits as i64) as usize;
                (l / shifts) * n + r * row_bits + (p + row_bits - rot) % row_bits
            })
            .collect();
        pa.push(a.gather(&ia));
        pma.push(ma.gather(&ia));
        pb.push(b.gather(&ib));
        pmb.push(mb.gather(&ib));
    }
    let both = and_all(e, &pma, &pmb);
    let x: Vec<Bits> = pa.iter().zip(&pb).map(|(u, v)| u.xor(v)).collect();
    let differ = and_all(e, &x, &both);
    IrisCounts { shifts, diff: popcount(e, &differ), count: popcount(e, &both) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::iris::DEFAULT_MAX_SHIFT;
    use crate::person::tests::{body, capture_iris};
    use crate::person::Eye;
    use rand::SeedableRng;

    #[test]
    fn shared_counts_equal_the_plain_counts() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(11);
        let (b1, b2) = (body(60), body(61));
        let enrolled = capture_iris(&b1, Eye::Left, 0);
        let again = capture_iris(&b1, Eye::Left, 1);
        let other = capture_iris(&b2, Eye::Left, 0);
        let (sa, se, so) = (share_iris(&again, &mut rng), share_iris(&enrolled, &mut rng), share_iris(&other, &mut rng));
        let mut e = Engine::new([4; 32]);
        let out = iris_shift_counts(&mut e, &[(&sa, &se), (&sa, &so)], DEFAULT_MAX_SHIFT, 2);
        let (diff, count) = (out.diff.reveal(&mut e), out.count.reveal(&mut e));
        for (k, stored) in [&enrolled, &other].iter().enumerate() {
            let plain = again.shift_counts(stored, DEFAULT_MAX_SHIFT).unwrap();
            assert_eq!(plain.len(), out.shifts);
            for (s, &(d, n)) in plain.iter().enumerate() {
                let l = k * out.shifts + s;
                assert_eq!((diff[l] as u32, count[l] as u32), (d, n), "pair {k} shift {s}");
            }
        }
    }
}

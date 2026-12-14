//! Iris codes compared on shares: masked Hamming distances at every shift.
//!
//! For each pair and shift the operators compute, in shares,
//! `diff = |(a ⊕ b′) ∧ m_a ∧ m_b′|` and `count = |m_a ∧ m_b′|`, where `b′` is
//! the stored code rotated by the shift (a rotation is a local
//! rearrangement of shares). Exactly what
//! [`crate::bitcode::BitCode::shift_counts`] computes in the clear.

use alloc::vec::Vec;

use super::arith::{auth_dot_local, auth_from_bits, to_int, Auth, Macs};
use super::rss::{and_all, bits_for, popcount, Bits, Engine, Int};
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
    SharedIris {
        rows,
        row_bits,
        code: Bits::share(&code, rng),
        mask: Bits::share(&mask, rng),
    }
}

/// Shared counts; lane `p · shifts + s` is pair `p` at shift `s − max_shift`.
pub struct IrisCounts {
    pub shifts: usize,
    pub diff: Int,
    pub count: Int,
}

/// Masked Hamming counts of every pair `(new, stored)` at shifts
/// `-max_shift..=max_shift`, `step` bits per shift (2 for iris codes).
pub fn iris_shift_counts(
    e: &mut Engine,
    pairs: &[(&SharedIris, &SharedIris)],
    max_shift: usize,
    step: usize,
) -> IrisCounts {
    let (rows, row_bits) = (pairs[0].0.rows, pairs[0].0.row_bits);
    let n = rows * row_bits;
    let ms = max_shift.min(row_bits / step / 2);
    let shifts = 2 * ms + 1;
    let lanes = pairs.len() * shifts;
    let a = Bits::concat(&pairs.iter().map(|p| &p.0.code).collect::<Vec<_>>());
    let ma = Bits::concat(&pairs.iter().map(|p| &p.0.mask).collect::<Vec<_>>());
    let b = Bits::concat(&pairs.iter().map(|p| &p.1.code).collect::<Vec<_>>());
    let mb = Bits::concat(&pairs.iter().map(|p| &p.1.mask).collect::<Vec<_>>());
    let (mut pa, mut pma, mut pb, mut pmb) = (
        Vec::with_capacity(n),
        Vec::with_capacity(n),
        Vec::with_capacity(n),
        Vec::with_capacity(n),
    );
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
    IrisCounts {
        shifts,
        diff: popcount(e, &differ),
        count: popcount(e, &both),
    }
}

/// An iris code on the ring: `masked = code ∧ mask` and `mask`, as
/// authenticated 0/1 values.
#[derive(Debug, Clone)]
pub struct RingIris {
    pub rows: usize,
    pub row_bits: usize,
    pub masked: Auth,
    pub mask: Auth,
}

/// Convert shared irises to the ring: one AND round for the masked codes,
/// then the conversion rounds, for all of them at once.
pub fn to_ring_irises(e: &mut Engine, macs: &mut Macs, irises: &[&SharedIris]) -> Vec<RingIris> {
    let code = Bits::concat(&irises.iter().map(|i| &i.code).collect::<Vec<_>>());
    let mask = Bits::concat(&irises.iter().map(|i| &i.mask).collect::<Vec<_>>());
    let masked = e.and(&code, &mask);
    let ring = auth_from_bits(e, macs, &[&masked, &mask]);
    let mut at = 0;
    irises
        .iter()
        .map(|i| {
            let n = i.code.lanes;
            let r = RingIris {
                rows: i.rows,
                row_bits: i.row_bits,
                masked: ring[0].slice(at, n),
                mask: ring[1].slice(at, n),
            };
            at += n;
            r
        })
        .collect()
}

/// [`iris_shift_counts`] with dot products on the ring. With `A = a ∧ mₐ`,
/// `M = mₐ` (new) and `B = b′ ∧ m_b′`, `N = m_b′` (stored, rotated):
/// `count = M·N` and `diff = A·N + M·B − 2·A·B`, one ring element per pair
/// and shift each, then back to bits for the fusion.
pub fn iris_shift_counts_ring(
    e: &mut Engine,
    macs: &mut Macs,
    pairs: &[(&RingIris, &RingIris)],
    max_shift: usize,
    step: usize,
) -> IrisCounts {
    let n = pairs[0].0.rows * pairs[0].0.row_bits;
    let (both, shifts) = iris_counts_auth(e, macs, pairs, max_shift, step);
    let lanes = both.lanes() / 2;
    let int = to_int(e, &both.v, bits_for(n as u64) + 1);
    IrisCounts {
        shifts,
        diff: int.slice(0, lanes),
        count: int.slice(lanes, lanes),
    }
}

/// The counts of [`iris_shift_counts_ring`] still on the ring,
/// authenticated: lanes `(pair, shift)` of `diff`, then the same of
/// `count`; and the number of shifts. The second iris of each pair may be
/// stored shares without MACs ([`super::arith::stored`]).
pub fn iris_counts_auth(
    e: &mut Engine,
    macs: &mut Macs,
    pairs: &[(&RingIris, &RingIris)],
    max_shift: usize,
    step: usize,
) -> (Auth, usize) {
    let (rows, row_bits) = (pairs[0].0.rows, pairs[0].0.row_bits);
    let n = rows * row_bits;
    let ms = max_shift.min(row_bits / step / 2);
    let shifts = 2 * ms + 1;
    let lanes = pairs.len() * shifts;
    // In place, lane (pair, shift): diff lanes first, then count lanes.
    let rot_of =
        |sft: usize| ((sft as i64 - ms as i64) * step as i64).rem_euclid(row_bits as i64) as usize;
    let local = |i: usize, mac: bool| -> Vec<u64> {
        let j = (i + 1) % 3;
        let mut z = alloc::vec![0u64; 2 * lanes];
        for (k, (nw, st)) in pairs.iter().enumerate() {
            let (a, mm) = if mac {
                (&nw.masked.m, &nw.mask.m)
            } else {
                (&nw.masked.v, &nw.mask.v)
            };
            let (b, nn) = (&st.masked.v, &st.mask.v);
            let (ai, aj, mi, mj) = (&a.parts[i], &a.parts[j], &mm.parts[i], &mm.parts[j]);
            let (bi, bj, ni, nj) = (&b.parts[i], &b.parts[j], &nn.parts[i], &nn.parts[j]);
            for sft in 0..shifts {
                let rot = rot_of(sft);
                let (mut diff, mut count) = (0u64, 0u64);
                for r in 0..rows {
                    for p in 0..row_bits {
                        let t = r * row_bits + p;
                        let u = r * row_bits + (p + row_bits - rot) % row_bits;
                        let (bs, ns) = (bi[u].wrapping_add(bj[u]), ni[u].wrapping_add(nj[u]));
                        // cross terms of x·y: xᵢ(yᵢ + yⱼ) + xⱼyᵢ
                        let an = ai[t]
                            .wrapping_mul(ns)
                            .wrapping_add(aj[t].wrapping_mul(ni[u]));
                        let mb = mi[t]
                            .wrapping_mul(bs)
                            .wrapping_add(mj[t].wrapping_mul(bi[u]));
                        let ab = ai[t]
                            .wrapping_mul(bs)
                            .wrapping_add(aj[t].wrapping_mul(bi[u]));
                        let mn = mi[t]
                            .wrapping_mul(ns)
                            .wrapping_add(mj[t].wrapping_mul(ni[u]));
                        diff = diff
                            .wrapping_add(an)
                            .wrapping_add(mb)
                            .wrapping_sub(ab.wrapping_mul(2));
                        count = count.wrapping_add(mn);
                    }
                }
                z[k * shifts + sft] = diff;
                z[lanes + k * shifts + sft] = count;
            }
        }
        z
    };
    let _ = n;
    (auth_dot_local(e, macs, 2 * lanes, &local), shifts)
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
        let (sa, se, so) = (
            share_iris(&again, &mut rng),
            share_iris(&enrolled, &mut rng),
            share_iris(&other, &mut rng),
        );
        let mut e = Engine::new([4; 32]);
        let out = iris_shift_counts(&mut e, &[(&sa, &se), (&sa, &so)], DEFAULT_MAX_SHIFT, 2);
        let (diff, count) = (out.diff.reveal(&mut e), out.count.reveal(&mut e));
        for (k, stored) in [&enrolled, &other].iter().enumerate() {
            let plain = again.shift_counts(stored, DEFAULT_MAX_SHIFT).unwrap();
            assert_eq!(plain.len(), out.shifts);
            for (s, &(d, n)) in plain.iter().enumerate() {
                let l = k * out.shifts + s;
                assert_eq!(
                    (diff[l] as u32, count[l] as u32),
                    (d, n),
                    "pair {k} shift {s}"
                );
            }
        }

        // The ring version gives the same counts.
        let mut macs = Macs::new(&mut e);
        let ring = to_ring_irises(&mut e, &mut macs, &[&sa, &se, &so]);
        let out = iris_shift_counts_ring(
            &mut e,
            &mut macs,
            &[(&ring[0], &ring[1]), (&ring[0], &ring[2])],
            DEFAULT_MAX_SHIFT,
            2,
        );
        super::super::malicious::verify_macs(&mut e, &mut macs, [5; 32]).unwrap();
        assert_eq!(out.diff.reveal(&mut e), diff);
        assert_eq!(out.count.reveal(&mut e), count);
    }
}

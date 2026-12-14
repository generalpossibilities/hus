//! The fingerprint comparison of [`crate::fingerprint::mcc`] on shares.
//!
//! For each finger pair, with `m` cylinders per finger and `b` bits per
//! cylinder, the operators compute, all in shares:
//!
//! ```text
//! dot[i][j]    = |a_i ∧ b_j|                  m² · b ANDs, then bit counts
//! |a_i|, |b_j|                                bit counts
//! strong[i][j] = 200·dot > τ·(|a_i| + |b_j|)  constant multiples, one comparison
//! rows = #i with some strong[i][j]            OR trees, bit count
//! cols = #j with some strong[i][j]
//! match = rows ≥ min_pairs ∧ cols ≥ min_pairs
//! ```
//!
//! Every finger pair of a batch goes into the same gate calls, so the number
//! of rounds doesn't grow with the number of pairs. The result is one shared
//! bit per pair; nothing is opened here.

use alloc::vec::Vec;

use super::arith::{auth_dot, auth_dot_local, auth_from_bits, to_int, Auth, Macs};
use super::rss::{
    add, and_all, at_least, bits_for, greater, mul_const_lanes, popcount, Bits, Engine, Int,
};
use crate::fingerprint::mcc::{MccMatchParams, MccParams, MccTemplate};

/// One finger's cylinders, shared: plane `t` holds bit `t` of every
/// cylinder, one lane per cylinder.
#[derive(Debug, Clone)]
pub struct SharedFinger {
    pub planes: Vec<Bits>,
}

impl SharedFinger {
    pub fn cylinders(&self) -> usize {
        self.planes[0].lanes
    }
}

/// Share a finger's cylinders (done on the phone).
pub fn share_finger(t: &MccTemplate, p: &MccParams, rng: &mut impl rand::RngCore) -> SharedFinger {
    let planes = (0..p.bits())
        .map(|bit| {
            let values: Vec<bool> = t
                .cylinders
                .iter()
                .map(|c| c[bit / 64] >> (bit % 64) & 1 == 1)
                .collect();
            Bits::share(&values, rng)
        })
        .collect();
    SharedFinger { planes }
}

/// Shared results, one lane per finger pair.
pub struct MccOutcome {
    pub is_match: Bits,
    pub rows: Int,
    pub cols: Int,
}

fn gcd(a: u64, b: u64) -> u64 {
    if b == 0 {
        a.max(1)
    } else {
        gcd(b, a % b)
    }
}

/// OR over groups of `m` consecutive lanes; returns one lane per group.
pub(crate) fn or_groups(e: &mut Engine, bits: &Bits, mut m: usize) -> Bits {
    let groups = bits.lanes / m;
    let mut cur = bits.clone();
    while m > 1 {
        let half = m / 2;
        let next = half + m % 2;
        // A zero lane at the end stands in for a missing partner.
        let padded = Bits::concat(&[&cur, &Bits::zero(1)]);
        let zero = cur.lanes;
        let (mut left, mut right) = (Vec::new(), Vec::new());
        for g in 0..groups {
            for k in 0..next {
                left.push(if k < half { g * m + k } else { g * m + m - 1 });
                right.push(if k < half { g * m + half + k } else { zero });
            }
        }
        cur = e.or(&padded.gather(&left), &padded.gather(&right));
        m = next;
    }
    cur
}

/// Compare every pair `(new, stored)` in one batch.
pub fn mcc_match(
    e: &mut Engine,
    pairs: &[(&SharedFinger, &SharedFinger)],
    mp: &MccMatchParams,
) -> MccOutcome {
    let n_pairs = pairs.len();
    let m = pairs[0].0.cylinders();
    let nbits = pairs[0].0.planes.len();
    assert!(pairs
        .iter()
        .all(|(a, b)| a.cylinders() == m && b.cylinders() == m && a.planes.len() == nbits));
    let lanes = n_pairs * m * m;

    // Lane (p, i, j) = p·m² + i·m + j takes cylinder i of a_p and j of b_p.
    let idx_a: Vec<usize> = (0..lanes)
        .map(|l| (l / (m * m)) * m + (l % (m * m)) / m)
        .collect();
    let idx_b: Vec<usize> = (0..lanes).map(|l| (l / (m * m)) * m + l % m).collect();
    let plane_a =
        |t: usize| Bits::concat(&pairs.iter().map(|(a, _)| &a.planes[t]).collect::<Vec<_>>());
    let plane_b =
        |t: usize| Bits::concat(&pairs.iter().map(|(_, b)| &b.planes[t]).collect::<Vec<_>>());

    // All m² · b products in one round; the dot products and the cylinder
    // sizes counted in one carry-save tree.
    let all_a: Vec<Bits> = (0..nbits).map(|t| plane_a(t).gather(&idx_a)).collect();
    let all_b: Vec<Bits> = (0..nbits).map(|t| plane_b(t).gather(&idx_b)).collect();
    let prod = and_all(e, &all_a, &all_b);
    let sizes_lanes = n_pairs * m;
    let planes: Vec<Bits> = (0..nbits)
        .map(|t| Bits::concat(&[&prod[t], &plane_a(t), &plane_b(t)]))
        .collect();
    let counts = popcount(e, &planes);
    let dot = counts.slice(0, lanes);
    let sizes_a = counts.slice(lanes, sizes_lanes);
    let sizes_b = counts.slice(lanes + sizes_lanes, sizes_lanes);
    let size_bits = bits_for(2 * nbits as u64);
    let sum = add(
        e,
        &sizes_a.gather(&idx_a),
        &sizes_b.gather(&idx_b),
        size_bits,
        false,
        false,
    );

    // strong = 200·dot > τ·(|a| + |b|), with both constants divided by
    // their common factor (τ = 50: 4·dot > |a| + |b|, shifts only).
    let g = gcd(200, mp.tau as u64);
    let (kd, ks) = (200 / g, mp.tau as u64 / g);
    let max = (kd * nbits as u64).max(ks * 2 * nbits as u64);
    let w = bits_for(max) + 1;
    let both = Int::concat(&[&dot.resized(w), &sum.resized(w)]);
    let consts: Vec<u64> = (0..2 * lanes)
        .map(|l| if l < lanes { kd } else { ks })
        .collect();
    let scaled = mul_const_lanes(e, &both, &consts, w);
    let strong = greater(e, &scaled.slice(0, lanes), &scaled.slice(lanes, lanes), w);

    finish(e, &strong, n_pairs, m, mp)
}

/// From the strong-cylinder bits (lane `(p, i, j)`) to the outcome: rows
/// and columns with a strong cylinder, counted, against `min_pairs`.
fn finish(
    e: &mut Engine,
    strong: &Bits,
    n_pairs: usize,
    m: usize,
    mp: &MccMatchParams,
) -> MccOutcome {
    let lanes = n_pairs * m * m;
    // Rows: OR over j (lanes grouped by (p, i)); columns: regrouped by
    // (p, j). Both in the same rounds.
    let by_col: Vec<usize> = (0..lanes)
        .map(|l| {
            let (p, r) = (l / (m * m), l % (m * m));
            let (j, i) = (r / m, r % m);
            p * m * m + i * m + j
        })
        .collect();
    let hits = or_groups(e, &Bits::concat(&[strong, &strong.gather(&by_col)]), m);

    // Counts per pair, rows then columns: plane k holds hit k of each.
    let half = n_pairs * m;
    let per_pair: Vec<Bits> = (0..m)
        .map(|k| {
            let idx: Vec<usize> = (0..2 * n_pairs)
                .map(|q| (q / n_pairs) * half + (q % n_pairs) * m + k)
                .collect();
            hits.gather(&idx)
        })
        .collect();
    let counts = popcount(e, &per_pair);
    let wc = bits_for(m as u64) + 2;
    let ok = at_least(e, &counts, mp.min_pairs as u64, wc);
    let is_match = e.and(&ok.slice(0, n_pairs), &ok.slice(n_pairs, n_pairs));
    let (rows, cols) = (counts.slice(0, n_pairs), counts.slice(n_pairs, n_pairs));
    MccOutcome {
        is_match,
        rows,
        cols,
    }
}

/// One finger's cylinders as authenticated ring values 0/1: plane `t`
/// holds bit `t` of every cylinder.
#[derive(Debug, Clone)]
pub struct RingFinger {
    pub planes: Vec<Auth>,
}

/// Convert shared fingers to the ring, all in the same rounds.
pub fn to_ring_fingers(
    e: &mut Engine,
    macs: &mut Macs,
    fingers: &[&SharedFinger],
) -> Vec<RingFinger> {
    let all: Vec<&Bits> = fingers.iter().flat_map(|f| f.planes.iter()).collect();
    let mut ring = auth_from_bits(e, macs, &all).into_iter();
    fingers
        .iter()
        .map(|f| RingFinger {
            planes: ring.by_ref().take(f.planes.len()).collect(),
        })
        .collect()
}

/// [`mcc_match`] with the dot products on the ring: each cylinder pair's
/// `dot` is one ring element, the sizes are local sums, and
/// `4·dot − |a| − |b| − 1` (for τ = 50) goes back to bits only for its sign.
pub fn mcc_match_ring(
    e: &mut Engine,
    macs: &mut Macs,
    pairs: &[(&RingFinger, &RingFinger)],
    mp: &MccMatchParams,
) -> MccOutcome {
    let n_pairs = pairs.len();
    let m = pairs[0].0.planes[0].lanes();
    let nbits = pairs[0].0.planes.len();
    let lanes = n_pairs * m * m;
    // Cylinder-major copies (cylinder c, bit t at c·nbits + t), so each
    // cylinder pair's dot product is one contiguous sum, computed in place.
    let cyl = |f: &RingFinger, mac: bool, part: usize| -> Vec<u64> {
        let mut out = alloc::vec![0u64; m * nbits];
        for (t, plane) in f.planes.iter().enumerate() {
            let src = if mac {
                &plane.m.parts[part]
            } else {
                &plane.v.parts[part]
            };
            for c in 0..m {
                out[c * nbits + t] = src[c];
            }
        }
        out
    };
    let parties: Vec<usize> = match e.me() {
        None => alloc::vec![0, 1, 2],
        Some(me) => alloc::vec![me, (me + 1) % 3],
    };
    // [pair][part] for a's values, a's MACs and b's values.
    let mut av = alloc::vec![[Vec::new(), Vec::new(), Vec::new()]; n_pairs];
    let mut am = alloc::vec![[Vec::new(), Vec::new(), Vec::new()]; n_pairs];
    let mut bv = alloc::vec![[Vec::new(), Vec::new(), Vec::new()]; n_pairs];
    for (k, (a, b)) in pairs.iter().enumerate() {
        for &q in &parties {
            av[k][q] = cyl(a, false, q);
            am[k][q] = cyl(a, true, q);
            bv[k][q] = cyl(b, false, q);
        }
    }
    let local = |i: usize, mac: bool| -> Vec<u64> {
        let j = (i + 1) % 3;
        let x = if mac { &am } else { &av };
        let mut z = alloc::vec![0u64; lanes];
        for k in 0..n_pairs {
            let (xi, xj, yi, yj) = (&x[k][i], &x[k][j], &bv[k][i], &bv[k][j]);
            let ysum: Vec<u64> = yi.iter().zip(yj).map(|(a, b)| a.wrapping_add(*b)).collect();
            for ci in 0..m {
                let (xa, xb) = (
                    &xi[ci * nbits..(ci + 1) * nbits],
                    &xj[ci * nbits..(ci + 1) * nbits],
                );
                for cj in 0..m {
                    let (ys, y1) = (
                        &ysum[cj * nbits..(cj + 1) * nbits],
                        &yi[cj * nbits..(cj + 1) * nbits],
                    );
                    let mut acc = 0u64;
                    for t in 0..nbits {
                        acc = acc
                            .wrapping_add(xa[t].wrapping_mul(ys[t]))
                            .wrapping_add(xb[t].wrapping_mul(y1[t]));
                    }
                    z[k * m * m + ci * m + cj] = acc;
                }
            }
        }
        z
    };
    let dots = auth_dot_local(e, macs, lanes, &local);
    drop((av, am, bv));
    // Cylinder sizes. The new finger's are local sums of its authenticated
    // planes; the stored finger's may carry no MACs (`arith::stored`), so
    // they are dot products with the authenticated constant 1.
    let size = |f: &RingFinger| {
        f.planes
            .iter()
            .skip(1)
            .fold(f.planes[0].clone(), |s, p| s.add(p))
    };
    let sizes_a = Auth::concat(
        &pairs
            .iter()
            .map(|(a, _)| size(a))
            .collect::<Vec<_>>()
            .iter()
            .collect::<Vec<_>>(),
    );
    let b_planes: Vec<Auth> = (0..nbits)
        .map(|t| Auth::concat(&pairs.iter().map(|(_, b)| &b.planes[t]).collect::<Vec<_>>()))
        .collect();
    let ones: Vec<Auth> = (0..nbits).map(|_| macs.one(n_pairs * m)).collect();
    let sizes_b = auth_dot(e, macs, &ones, &b_planes);
    drop((b_planes, ones));
    let idx_a: Vec<usize> = (0..lanes)
        .map(|l| (l / (m * m)) * m + (l % (m * m)) / m)
        .collect();
    let idx_b: Vec<usize> = (0..lanes).map(|l| (l / (m * m)) * m + l % m).collect();
    let (sa, sb) = (sizes_a.gather(&idx_a), sizes_b.gather(&idx_b));

    // strong = 200·dot > τ·(|a| + |b|)  ⇔  kd·dot − ks·(|a| + |b|) − 1 ≥ 0.
    let g = gcd(200, mp.tau as u64);
    let (kd, ks) = (200 / g, mp.tau as u64 / g);
    let max = (kd * nbits as u64).max(ks * 2 * nbits as u64 + 1);
    let w = bits_for(max) + 1;
    let d = dots
        .scale(kd)
        .sub(&sa.add(&sb).scale(ks))
        .add_const(macs, u64::MAX);
    let sign = to_int(e, &d.v, w).planes.pop().unwrap();
    finish(e, &sign.not(), n_pairs, m, mp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fingerprint::mcc::{mcc_compare, mcc_template};
    use crate::fingerprint::synth::{impression, master, Press, IMP_H, IMP_W};
    use crate::fingerprint::{fingerprint_template, FingerImage};
    use rand::SeedableRng;

    fn template(seed: u64, press: &Press) -> MccTemplate {
        let px = impression(&master(seed), press);
        let t = fingerprint_template(&FingerImage::new(IMP_W, IMP_H, &px).unwrap()).unwrap();
        mcc_template(t.minutiae(), &MccParams::default())
    }

    #[test]
    fn shares_give_the_same_decision_as_the_plain_comparison() {
        let (p, mp) = (MccParams::default(), MccMatchParams::default());
        let mut rng = rand::rngs::StdRng::seed_from_u64(7);
        let enrolled = [
            template(
                5000,
                &Press {
                    seed: 1,
                    ..Press::clean()
                },
            ),
            template(
                5001,
                &Press {
                    seed: 2,
                    ..Press::clean()
                },
            ),
        ];
        let again = template(
            5000,
            &Press {
                rotation: 0.15,
                dx: 10.0,
                dy: -8.0,
                distortion: 2.0,
                noise: 9.0,
                dry: 0.2,
                seed: 77,
            },
        );
        let s_again = share_finger(&again, &p, &mut rng);
        let s_enrolled: Vec<SharedFinger> = enrolled
            .iter()
            .map(|t| share_finger(t, &p, &mut rng))
            .collect();

        let mut e = Engine::new([3; 32]);
        let pairs: Vec<(&SharedFinger, &SharedFinger)> =
            s_enrolled.iter().map(|s| (&s_again, s)).collect();
        let out = mcc_match(&mut e, &pairs, &mp);
        let (and_gates, rounds, sent) = (e.and_gates, e.rounds, e.sent_bits);
        let decided = out.is_match.reveal(&mut e);
        let rows = out.rows.reveal(&mut e);
        let cols = out.cols.reveal(&mut e);
        for (k, t) in enrolled.iter().enumerate() {
            let plain = mcc_compare(&again, t, &mp);
            assert_eq!(
                (rows[k] as u32, cols[k] as u32),
                (plain.rows, plain.cols),
                "pair {k}"
            );
            assert_eq!(decided[k], plain.is_match(&mp), "pair {k}");
        }
        assert_eq!(decided, [true, false], "same finger, then a different one");

        // The ring version decides the same, with the same counts.
        let mut e = Engine::new([3; 32]);
        let mut macs = Macs::new(&mut e);
        let mut all = vec![&s_again];
        all.extend(s_enrolled.iter());
        let ring = to_ring_fingers(&mut e, &mut macs, &all);
        let (g0, s0) = (e.and_gates, e.sent_bits);
        let pairs: Vec<(&RingFinger, &RingFinger)> =
            ring[1..].iter().map(|s| (&ring[0], s)).collect();
        let out = mcc_match_ring(&mut e, &mut macs, &pairs, &mp);
        let (ring_gates, ring_sent) = (e.and_gates - g0, e.sent_bits - s0);
        super::super::malicious::verify_macs(&mut e, &mut macs, [6; 32]).unwrap();
        assert_eq!(out.is_match.reveal(&mut e), decided);
        assert_eq!(out.rows.reveal(&mut e), rows);
        assert_eq!(out.cols.reveal(&mut e), cols);
        std::println!(
            "ring: {ring_gates} AND gates, {} KiB sent for the comparison (conversion of 3 fingers: {} KiB)",
            ring_sent / 8 / 1024,
            s0 / 8 / 1024
        );
        std::println!(
            "2 finger pairs: {and_gates} AND gates, {rounds} rounds, {} KiB sent in all",
            sent / 8 / 1024
        );
    }
}

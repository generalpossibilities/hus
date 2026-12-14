//! Replicated arithmetic sharing over the ring Z/2⁶⁴, for the parts of
//! matching that are sums of products.
//!
//! A value `x` is `x₀ + x₁ + x₂ (mod 2⁶⁴)`, and operator `i` holds `xᵢ` and
//! `xᵢ₊₁`, exactly as bits are held in [`super::rss`]. Additions and public
//! multiples are local. A product costs each operator **one ring element**
//! sent, and so does a whole **dot product**: each operator sums its local
//! cross terms over every position first, and only the total is reshared.
//! That is what makes this layer worth having: an iris row or an MCC
//! cylinder pair of 384 bits costs one element, where the boolean circuit
//! costs an AND per bit plus a bit-count tree.
//!
//! Conversions:
//!
//! - **bits to ring** ([`from_bits`]): `x = x₀ ⊕ x₁ ⊕ x₂`. Operator 0 knows
//!   `y = x₀ ⊕ x₁` and inputs it; `x₂` is already a valid ring sharing held
//!   by operators 1 and 2; then `x = y + x₂ − 2·y·x₂`. Two elements per bit
//!   per operator, two rounds for any number of bits.
//! - **ring to bits** ([`to_int`]): share `j` of a ring value is held by
//!   the same two operators as bit share `j`, so the three shares are three
//!   bit-shared integers for free; one carry-save layer and one adder give
//!   their sum's low `k` bits.
//!
//! **Security against a cheating operator: MACs** ([`Auth`], [`Macs`]),
//! following Abspoel, Dalskov, Escudero and Nof (ACNS 2021), who carry
//! Chida et al.'s compiler (CRYPTO 2018) to Z/2ᵏ with SPDZ2k-style MACs:
//!
//! - every value `x` travels with `α·x`, where `α` is a random shared key no
//!   one knows; linear steps update both;
//! - a product or dot product computes `z = Σ x·y` and `α·z = Σ (α·x)·y` in
//!   the same round (two elements per lane instead of one);
//! - at the end ([`super::malicious::verify_macs`]) a coin drawn then gives
//!   a random coefficient to every value; with `u = Σ r·z` and
//!   `w = Σ r·(α·z)`, `α` is opened and `w − α·u` must open to zero, the
//!   same for every operator.
//!
//! The ring is Z/2⁶⁴, with values meaningful in the low 16 bits (k = 16,
//! s = 48): an error in those bits passes with probability about 2⁻⁴²
//! (SPDZ2k's bound, 2^(−s + log₂(s + 1))). Everything that leaves the ring
//! for bits uses at most 13 bits.

use alloc::vec::Vec;

use super::rss::{compress, Bits, Engine, Int};

/// Ring values in lanes, replicated shares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Arith {
    pub lanes: usize,
    pub parts: [Vec<u64>; 3],
}

fn zip3(a: &[u64], b: &[u64], f: impl Fn(u64, u64) -> u64) -> Vec<u64> {
    a.iter().zip(b).map(|(x, y)| f(*x, *y)).collect()
}

impl Arith {
    pub fn zero(lanes: usize) -> Self {
        Arith {
            lanes,
            parts: [
                alloc::vec![0; lanes],
                alloc::vec![0; lanes],
                alloc::vec![0; lanes],
            ],
        }
    }

    /// Public values, held in share 0.
    pub fn public(values: &[u64]) -> Self {
        let mut a = Arith::zero(values.len());
        a.parts[0] = values.to_vec();
        a
    }

    /// Share `values` with randomness from `rng` (whoever holds the data).
    pub fn share(values: &[u64], rng: &mut impl rand::RngCore) -> Self {
        let p0: Vec<u64> = values.iter().map(|_| rng.next_u64()).collect();
        let p1: Vec<u64> = values.iter().map(|_| rng.next_u64()).collect();
        let p2 = values
            .iter()
            .zip(&p0)
            .zip(&p1)
            .map(|((v, a), b)| v.wrapping_sub(*a).wrapping_sub(*b))
            .collect();
        Arith {
            lanes: values.len(),
            parts: [p0, p1, p2],
        }
    }

    fn map2(&self, o: &Arith, f: impl Fn(u64, u64) -> u64 + Copy) -> Arith {
        debug_assert_eq!(self.lanes, o.lanes);
        Arith {
            lanes: self.lanes,
            parts: core::array::from_fn(|i| zip3(&self.parts[i], &o.parts[i], f)),
        }
    }

    pub fn add(&self, o: &Arith) -> Arith {
        self.map2(o, u64::wrapping_add)
    }

    pub fn sub(&self, o: &Arith) -> Arith {
        self.map2(o, u64::wrapping_sub)
    }

    /// Times a public constant (two's complement for negatives).
    pub fn scale(&self, k: u64) -> Arith {
        Arith {
            lanes: self.lanes,
            parts: core::array::from_fn(|i| {
                self.parts[i].iter().map(|v| v.wrapping_mul(k)).collect()
            }),
        }
    }

    /// Plus a public constant in every lane.
    pub fn add_const(&self, c: u64) -> Arith {
        let mut a = self.clone();
        a.parts[0].iter_mut().for_each(|v| *v = v.wrapping_add(c));
        a
    }

    /// Lane `l` of the result is lane `idx[l]`: local.
    pub fn gather(&self, idx: &[usize]) -> Arith {
        Arith {
            lanes: idx.len(),
            parts: core::array::from_fn(|i| idx.iter().map(|&k| self.parts[i][k]).collect()),
        }
    }

    pub fn concat(xs: &[&Arith]) -> Arith {
        Arith {
            lanes: xs.iter().map(|x| x.lanes).sum(),
            parts: core::array::from_fn(|i| {
                xs.iter().flat_map(|x| x.parts[i].iter().copied()).collect()
            }),
        }
    }

    pub fn slice(&self, from: usize, lanes: usize) -> Arith {
        Arith {
            lanes,
            parts: core::array::from_fn(|i| self.parts[i][from..from + lanes].to_vec()),
        }
    }

    /// The sum over lanes `k·group .. (k + 1)·group` for every `k`: local.
    pub fn sum_groups(&self, group: usize) -> Arith {
        Arith {
            lanes: self.lanes / group,
            parts: core::array::from_fn(|i| {
                self.parts[i]
                    .chunks(group)
                    .map(|c| c.iter().fold(0u64, |s, v| s.wrapping_add(*v)))
                    .collect()
            }),
        }
    }

    pub fn reveal(&self, e: &mut Engine) -> Vec<u64> {
        e.open_ring(&self.parts)
    }
}

/// `Σₜ x[t] · y[t]` lane by lane, for any number of terms: **one** ring
/// element per lane per operator, one round. Every `x[t]`, `y[t]` has the
/// same lanes.
pub fn dot(e: &mut Engine, x: &[Arith], y: &[Arith]) -> Arith {
    assert_eq!(x.len(), y.len());
    let lanes = x[0].lanes;
    let local = |i: usize| -> Vec<u64> {
        let j = (i + 1) % 3;
        let mut z = alloc::vec![0u64; lanes];
        for (a, b) in x.iter().zip(y) {
            let (ai, aj, bi, bj) = (&a.parts[i], &a.parts[j], &b.parts[i], &b.parts[j]);
            for l in 0..lanes {
                // xᵢyᵢ + xᵢyⱼ + xⱼyᵢ = xᵢ(yᵢ + yⱼ) + xⱼyᵢ
                z[l] = z[l]
                    .wrapping_add(ai[l].wrapping_mul(bi[l].wrapping_add(bj[l])))
                    .wrapping_add(aj[l].wrapping_mul(bi[l]));
            }
        }
        z
    };
    Arith {
        lanes,
        parts: e.reshare_ring(lanes, &local),
    }
}

/// Lane-by-lane products.
pub fn mul(e: &mut Engine, x: &Arith, y: &Arith) -> Arith {
    dot(e, core::slice::from_ref(x), core::slice::from_ref(y))
}

fn word_bits(words: &[u64], lanes: usize) -> Vec<u64> {
    (0..lanes).map(|l| words[l / 64] >> (l % 64) & 1).collect()
}

/// Shared bits as ring values 0 or 1 (see the module notes), without MACs
/// (semi-honest; matching uses [`auth_from_bits`]). All of `bits` go
/// through the same two rounds.
pub fn from_bits(e: &mut Engine, bits: &[&Bits]) -> Vec<Arith> {
    let all = Bits::concat(bits);
    let lanes = all.lanes;
    // y = x₀ ⊕ x₁, known to operator 0, input as its summand.
    let y = Arith {
        lanes,
        parts: e.reshare_ring(lanes, &|i: usize| {
            if i == 0 {
                word_bits(&all.parts[0], lanes)
                    .iter()
                    .zip(word_bits(&all.parts[1], lanes))
                    .map(|(a, b)| a ^ b)
                    .collect()
            } else {
                alloc::vec![0; lanes]
            }
        }),
    };
    // x₂ is held by operators 1 and 2 (share 2 of both kinds).
    let mut x2 = Arith::zero(lanes);
    x2.parts[2] = word_bits(&all.parts[2], lanes);
    let yx2 = mul(e, &y, &x2);
    let x = y.add(&x2).sub(&yx2.scale(2));
    let mut at = 0;
    bits.iter()
        .map(|b| {
            let s = x.slice(at, b.lanes);
            at += b.lanes;
            s
        })
        .collect()
}

/// The low `k` bits of each lane as a bit-shared integer (two's complement:
/// plane `k − 1` is the sign of values in `−2^(k−1) .. 2^(k−1)`).
pub fn to_int(e: &mut Engine, a: &Arith, k: usize) -> Int {
    let lanes = a.lanes;
    let words = lanes.div_ceil(64);
    // Share j of the ring value as an integer held in bit share j.
    let plane = |j: usize, t: usize| -> Bits {
        let mut b = Bits::zero(lanes);
        let mut w = alloc::vec![0u64; words];
        for (l, v) in a.parts[j].iter().enumerate() {
            w[l / 64] |= (v >> t & 1) << (l % 64);
        }
        b.parts[j] = w;
        b
    };
    let columns: Vec<Vec<Bits>> = (0..k)
        .map(|t| (0..3).map(|j| plane(j, t)).collect())
        .collect();
    compress(e, lanes, columns, k)
}

/// A ring value and its MAC `α·v`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Auth {
    pub v: Arith,
    pub m: Arith,
}

/// The MAC key `α` (shared, never opened until the check) and every
/// product computed so far, to be checked.
pub struct Macs {
    alpha: Arith,
    pub(crate) wires: Vec<(Arith, Arith)>,
}

impl Macs {
    pub fn new(e: &mut Engine) -> Self {
        Macs {
            alpha: Arith {
                lanes: 1,
                parts: e.random_ring(1),
            },
            wires: Vec::new(),
        }
    }

    /// The same key with no recorded products: for a concurrent group of
    /// the same job, which checks its own products ([`super::malicious::check_macs`]
    /// keeps `α` secret, so the key stays usable by all).
    pub fn sibling(&self) -> Macs {
        Macs {
            alpha: self.alpha.clone(),
            wires: Vec::new(),
        }
    }

    pub(crate) fn alpha(&self) -> &Arith {
        &self.alpha
    }

    fn alpha_lanes(&self, lanes: usize) -> Arith {
        self.alpha.gather(&alloc::vec![0; lanes])
    }

    /// The public value 1 in every lane, authenticated (its MAC is `α`).
    pub fn one(&self, lanes: usize) -> Auth {
        Auth {
            v: Arith::public(&alloc::vec![1; lanes]),
            m: self.alpha_lanes(lanes),
        }
    }

    fn record(&mut self, a: &Auth) {
        self.wires.push((a.v.clone(), a.m.clone()));
    }
}

impl Auth {
    pub fn zero(lanes: usize) -> Self {
        Auth {
            v: Arith::zero(lanes),
            m: Arith::zero(lanes),
        }
    }

    pub fn lanes(&self) -> usize {
        self.v.lanes
    }

    pub fn add(&self, o: &Auth) -> Auth {
        Auth {
            v: self.v.add(&o.v),
            m: self.m.add(&o.m),
        }
    }

    pub fn sub(&self, o: &Auth) -> Auth {
        Auth {
            v: self.v.sub(&o.v),
            m: self.m.sub(&o.m),
        }
    }

    pub fn scale(&self, k: u64) -> Auth {
        Auth {
            v: self.v.scale(k),
            m: self.m.scale(k),
        }
    }

    /// Plus a public constant: the MAC gains `c·α`.
    pub fn add_const(&self, macs: &Macs, c: u64) -> Auth {
        Auth {
            v: self.v.add_const(c),
            m: self.m.add(&macs.alpha_lanes(self.lanes()).scale(c)),
        }
    }

    pub fn gather(&self, idx: &[usize]) -> Auth {
        Auth {
            v: self.v.gather(idx),
            m: self.m.gather(idx),
        }
    }

    pub fn concat(xs: &[&Auth]) -> Auth {
        Auth {
            v: Arith::concat(&xs.iter().map(|x| &x.v).collect::<Vec<_>>()),
            m: Arith::concat(&xs.iter().map(|x| &x.m).collect::<Vec<_>>()),
        }
    }

    pub fn slice(&self, from: usize, lanes: usize) -> Auth {
        Auth {
            v: self.v.slice(from, lanes),
            m: self.m.slice(from, lanes),
        }
    }
}

/// `Σₜ x[t] · y[t]` with its MAC `Σₜ (α·x[t]) · y[t]`, in one round: two
/// ring elements per lane per operator. The result is recorded for the
/// check.
pub fn auth_dot(e: &mut Engine, macs: &mut Macs, x: &[Auth], y: &[Auth]) -> Auth {
    let lanes = x[0].lanes();
    let xs: Vec<Arith> = x.iter().map(|a| Arith::concat(&[&a.v, &a.m])).collect();
    let ys: Vec<Arith> = y.iter().map(|b| Arith::concat(&[&b.v, &b.v])).collect();
    let both = dot(e, &xs, &ys);
    let out = Auth {
        v: both.slice(0, lanes),
        m: both.slice(lanes, lanes),
    };
    macs.record(&out);
    out
}

/// Authenticated dot products whose terms a circuit computes in place
/// (without gathering operands): `local(i, mac)` returns party `i`'s sums
/// of cross terms `xᵢ(yᵢ + yⱼ) + xⱼyᵢ` for every lane, with `x` taken
/// from the values (`mac = false`) or their MACs (`mac = true`) and `y`
/// always from the values. One round, two elements per lane, recorded for
/// the check.
pub fn auth_dot_local(
    e: &mut Engine,
    macs: &mut Macs,
    lanes: usize,
    local: &(dyn Fn(usize, bool) -> Vec<u64> + Sync),
) -> Auth {
    let both = Arith {
        lanes: 2 * lanes,
        parts: e.reshare_ring(2 * lanes, &|i: usize| {
            let mut z = local(i, false);
            z.extend(local(i, true));
            z
        }),
    };
    let out = Auth {
        v: both.slice(0, lanes),
        m: both.slice(lanes, lanes),
    };
    macs.record(&out);
    out
}

/// Ring shares kept from an earlier job, as a second operand: they need no
/// MACs. In `Σ x·y` with `y` stored, the MAC `Σ (α·x)·y` comes from `x`; a
/// cheater who changes its copy of `y` by `δ` changes its value term by
/// `xᵢ·δ` and its MAC term by `(αx)ᵢ·δ`, which disagree unless it knows
/// `α`, so the check catches it. Linear functions of stored values become
/// dot products with [`Macs::one`].
pub fn stored(x: &Arith) -> Auth {
    Auth {
        v: x.clone(),
        m: Arith::zero(x.lanes),
    }
}

/// MACs for ring shares kept from an earlier job: `α·x` in one round, one
/// element per value. (Not needed when they are only second operands; see
/// [`stored`].)
/// A stored share is held by two operators, at least one honest, so a
/// cheater's altered copy shows up as an inconsistency or a wrong product,
/// both caught by the checks.
pub fn authenticate(e: &mut Engine, macs: &mut Macs, x: &Arith) -> Auth {
    let m = mul(e, &macs.alpha_lanes(x.lanes), x);
    let out = Auth { v: x.clone(), m };
    macs.record(&out);
    out
}

/// Shared bits as authenticated ring values 0 or 1. The three bit shares
/// `x₀, x₁, x₂` are already ring sharings, each held by the two operators
/// that hold it as a bit share. Then, for every bit at once:
///
/// 1. their MACs `α·xⱼ`, and `x₀·x₁`;
/// 2. the MAC of `x₀·x₁`, so `y = x₀ ⊕ x₁ = x₀ + x₁ − 2·x₀x₁` is
///    authenticated;
/// 3. `y·x₂` with its MAC, so `x = y + x₂ − 2·y·x₂`.
///
/// Three rounds and seven ring elements per bit per operator; do it once
/// per record.
pub fn auth_from_bits(e: &mut Engine, macs: &mut Macs, bits: &[&Bits]) -> Vec<Auth> {
    let all = Bits::concat(bits);
    let lanes = all.lanes;
    let x: [Arith; 3] = core::array::from_fn(|j| {
        let mut a = Arith::zero(lanes);
        a.parts[j] = word_bits(&all.parts[j], lanes);
        a
    });
    let al = macs.alpha_lanes(lanes);
    // 1. α·x₀, α·x₁, α·x₂ and x₀·x₁ in one round.
    let r1 = dot(
        e,
        &[Arith::concat(&[&al, &al, &al, &x[0]])],
        &[Arith::concat(&[&x[0], &x[1], &x[2], &x[1]])],
    );
    let xa: [Auth; 3] = core::array::from_fn(|j| Auth {
        v: x[j].clone(),
        m: r1.slice(j * lanes, lanes),
    });
    for a in &xa {
        macs.record(a);
    }
    let z01 = r1.slice(3 * lanes, lanes);
    // 2. MAC of x₀·x₁ = (α·x₀)·x₁.
    let p01 = Auth {
        v: z01,
        m: mul(e, &xa[0].m, &x[1]),
    };
    macs.record(&p01);
    let y = xa[0].add(&xa[1]).sub(&p01.scale(2));
    // 3. y·x₂ with its MAC.
    let yx2 = auth_dot(
        e,
        macs,
        core::slice::from_ref(&y),
        core::slice::from_ref(&xa[2]),
    );
    let out = y.add(&xa[2]).sub(&yx2.scale(2));
    let mut at = 0;
    bits.iter()
        .map(|b| {
            let s = out.slice(at, b.lanes);
            at += b.lanes;
            s
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{Rng, SeedableRng};

    #[test]
    fn dot_products_conversions_and_signs() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(1);
        let mut e = Engine::new([2; 32]);
        let (n, terms) = (50usize, 40usize);
        let xv: Vec<Vec<u64>> = (0..terms)
            .map(|_| (0..n).map(|_| rng.gen_range(0..1000)).collect())
            .collect();
        let yv: Vec<Vec<u64>> = (0..terms)
            .map(|_| (0..n).map(|_| rng.gen_range(0..1000)).collect())
            .collect();
        let x: Vec<Arith> = xv.iter().map(|v| Arith::share(v, &mut rng)).collect();
        let y: Vec<Arith> = yv.iter().map(|v| Arith::share(v, &mut rng)).collect();
        let (r0, s0) = (e.rounds, e.sent_bits);
        let d = dot(&mut e, &x, &y);
        assert_eq!(
            (e.rounds - r0, e.sent_bits - s0),
            (1, 3 * 64 * n as u64),
            "one element per lane, however many terms"
        );
        let want: Vec<u64> = (0..n)
            .map(|l| (0..terms).map(|t| xv[t][l] * yv[t][l]).sum())
            .collect();
        assert_eq!(d.reveal(&mut e), want);

        // Bits to ring.
        let bv: Vec<bool> = (0..300).map(|_| rng.gen()).collect();
        let cv: Vec<bool> = (0..70).map(|_| rng.gen()).collect();
        let (b, c) = (Bits::share(&bv, &mut rng), Bits::share(&cv, &mut rng));
        let r = from_bits(&mut e, &[&b, &c]);
        assert_eq!(
            r[0].reveal(&mut e),
            bv.iter().map(|&v| v as u64).collect::<Vec<_>>()
        );
        assert_eq!(
            r[1].reveal(&mut e),
            cv.iter().map(|&v| v as u64).collect::<Vec<_>>()
        );

        // Ring to bits, negatives included: the sign is plane k − 1.
        let vals: Vec<i64> = (0..200).map(|_| rng.gen_range(-2000..2000)).collect();
        let a = Arith::share(
            &vals.iter().map(|&v| v as u64).collect::<Vec<_>>(),
            &mut rng,
        );
        let k = 12;
        let int = to_int(&mut e, &a, k);
        let low = int.reveal(&mut e);
        for (v, got) in vals.iter().zip(&low) {
            assert_eq!(*got, (*v as u64) & ((1 << k) - 1));
            assert_eq!(got >> (k - 1) & 1 == 1, *v < 0);
        }
    }
}

//! Security against an operator who cheats, not only one who peeks.
//!
//! The semi-honest engine ([`super::rss`]) keeps data secret from any single
//! operator, but a cheating operator could flip the share it sends in an AND
//! gate and change the result: make a returning person look new, or
//! the other way round. This module catches that, following Furukawa,
//! Lindell, Nof and Weinstein (EUROCRYPT 2017), for three operators with an
//! honest majority:
//!
//! 1. While the circuit runs, every AND gate `(x, y, z)` is recorded
//!    (`Engine::log`). Nothing is opened yet.
//! 2. **Triples.** The operators make random shared `a`, `b` (free) and
//!    `c = a ∧ b` with the same AND gate, for `B·G + C` lanes (`G` gates).
//! 3. **Cut and choose.** A joint random permutation is drawn after the
//!    triples exist (a commit–reveal coin tossed at that moment: a
//!    permutation known in advance would let a cheater spoil one whole
//!    bucket alike and flip the gate checked against it); `C` triples are opened and must satisfy `c = a ∧ b`.
//! 4. **Buckets.** The rest go into `G` buckets of `B` (triple `j` of bucket
//!    `k` is lane `C + j·G + k` after the permutation, so each slot is one
//!    contiguous run). The first triple of each
//!    The first triple of each bucket is checked against each other one: open `ρ = a ⊕ a′`,
//!    `σ = b ⊕ b′`, then `c ⊕ c′ ⊕ σa′ ⊕ ρb′ ⊕ ρσ` must open to 0. A bucket
//!    passes only if all its triples are right or all wrong; with the
//!    permutation unknown in advance, a cheater can't arrange that (error
//!    below 2⁻⁴⁰ for the bucket sizes chosen).
//! 5. **Gates.** Each recorded gate is checked against its bucket's first
//!    triple the same way: `z ⊕ c ⊕ σa ⊕ ρb ⊕ ρσ` must open to 0, which
//!    holds only if `z = x ∧ y`. Any flipped gate is caught.
//! 6. **Views.** Every opened value is reconstructed by each operator from
//!    its two shares and the third it receives. They compare hashes of all
//!    they opened: an operator who sends different values to different
//!    parties is caught.
//!
//! On any failure the computation **aborts** and nothing about the inputs is
//! opened. What is opened (`ρ`, `σ`, the zero checks, the sacrificed
//! triples) is random or zero, so verification leaks nothing.
//!
//! **Who cheated?** A failed check proves someone deviated, but in the
//! online phase it can't say who without opening inputs: a flipped gate
//! share is seen by only one honest party. Cheating while making triples
//! *can* be traced (the triples are random, independent of any input), and
//! messages are signed, so an operator who sends conflicting signed values is
//! provably at fault. Everything else is handled by the node registry: an
//! aborted epoch's committee is replaced, and nodes in repeated aborts lose
//! reputation and stake.

use alloc::vec::Vec;
use sha2::{Digest, Sha256};

use super::arith::{Arith, Macs};
use super::rss::{Bits, Engine};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Abort {
    /// An opened triple wasn't a correct triple.
    CutAndChoose,
    /// A bucket's triples didn't agree.
    Bucket,
    /// A computed AND gate was wrong.
    Gate,
    /// Operators reconstructed different values: someone sent inconsistent
    /// shares.
    Views,
    /// A coin reveal didn't match its commitment.
    Coin,
    /// A ring value's MAC didn't check ([`super::arith`]).
    Mac,
}

/// A joint random value drawn now: in operator mode, each operator commits
/// to fresh randomness, then all reveal; the result hashes all three and
/// `seed`. In a simulation, `seed` alone. Draw it only after everything it
/// protects is fixed.
pub fn fresh_coin(e: &mut Engine, seed: [u8; 32]) -> Result<[u8; 32], Abort> {
    let Some(me) = e.me() else { return Ok(seed) };
    let mut mine = [0u8; 32];
    getrandom::getrandom(&mut mine).expect("operating system randomness");
    let commits = e.broadcast(Sha256::digest(mine).to_vec());
    let reveals = e.broadcast(mine.to_vec());
    let mut all: [[u8; 32]; 3] = [[0; 32]; 3];
    all[me] = mine;
    for (k, (c, r)) in commits.iter().zip(&reveals).enumerate() {
        if Sha256::digest(r).as_slice() != c.as_slice() || r.len() != 32 {
            return Err(Abort::Coin);
        }
        all[if k == 0 { (me + 2) % 3 } else { (me + 1) % 3 }].copy_from_slice(r);
    }
    let mut h = Sha256::new();
    h.update(b"HUS-MPC-COIN");
    h.update(seed);
    for a in all {
        h.update(a);
    }
    Ok(h.finalize().into())
}

/// Bucket size for `gates` AND gates, and the triples opened, for
/// statistical security 2⁻⁴⁰ (FLNW17, Table 1).
pub fn parameters(gates: usize) -> (usize, usize) {
    if gates >= 1 << 20 {
        (3, 3)
    } else if gates >= 1 << 14 {
        (4, 4)
    } else {
        (5, 5)
    }
}

/// What verification cost, on top of the circuit itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cost {
    pub gates: u64,
    pub triples: u64,
    pub and_gates: u64,
    pub rounds: u64,
    pub sent_bits: u64,
}

/// Opening with views: each operator reconstructs every opened lane itself
/// and hashes what it saw; at the end the hashes must agree.
struct Opener {
    views: [Option<Sha256>; 3],
}

impl Opener {
    fn new() -> Self {
        Opener {
            views: [
                Some(Sha256::new()),
                Some(Sha256::new()),
                Some(Sha256::new()),
            ],
        }
    }

    /// Open `b`; returns this process's reconstruction as packed words.
    fn open(&mut self, e: &mut Engine, b: &Bits) -> Vec<u64> {
        let mut views = e.open_views(b);
        for (i, v) in &views {
            if let Some(h) = self.views[*i].as_mut() {
                h.update((b.lanes as u64).to_le_bytes());
                for w in v {
                    h.update(w.to_le_bytes());
                }
            }
        }
        views.swap_remove(0).1
    }

    /// Open `b`, which should be zero in every lane.
    fn zero(&mut self, e: &mut Engine, b: &Bits) -> bool {
        self.open(e, b).iter().all(|&w| w == 0)
    }

    /// In a simulation, compare the three hashes; an operator compares its
    /// own with the two it receives.
    fn agree(self, e: &mut Engine) -> bool {
        match e.me() {
            None => {
                let [a, b, c] = self.views.map(|h| h.unwrap().finalize());
                a == b && b == c
            }
            Some(me) => {
                let [mut views] = [self.views];
                let own: [u8; 32] = views[me].take().unwrap().finalize().into();
                let [p, n] = e.broadcast(own.to_vec());
                p == own && n == own
            }
        }
    }
}

/// The triples' shares, one `u16` per lane: bit `3v + i` is share `i` of
/// value `v` (`a`, `b`, `c`). Shuffling these moves a whole triple at once.
fn pack(a: &Bits, b: &Bits, c: &Bits) -> Vec<u16> {
    let mut out = alloc::vec![0u16; a.lanes];
    for (v, x) in [a, b, c].into_iter().enumerate() {
        for i in 0..3 {
            for (k, &w) in x.parts[i].iter().enumerate() {
                if w == 0 {
                    continue;
                }
                let base = k * 64;
                let end = (base + 64).min(a.lanes);
                for (l, slot) in out[base..end].iter_mut().enumerate() {
                    *slot |= ((w >> l & 1) as u16) << (3 * v + i);
                }
            }
        }
    }
    out
}

/// A uniformly random permutation of `t` (Rao–Sandelius): deal every lane
/// into one of 256 bins at random, shuffle each bin (Fisher–Yates), and
/// join the bins. Uniform like a plain Fisher–Yates, but each step works in
/// cache instead of jumping across the whole array.
fn shuffle(t: &mut [u16], rng: &mut impl rand::RngCore) {
    let below = |rng: &mut dyn rand::RngCore, m: usize| {
        ((rng.next_u64() as u128 * m as u128) >> 64) as usize
    };
    let mut bins: Vec<Vec<u16>> = (0..256)
        .map(|_| Vec::with_capacity(t.len() / 256 + 64))
        .collect();
    for chunk in t.chunks(8) {
        let r = rng.next_u64().to_le_bytes();
        for (x, &bin) in chunk.iter().zip(&r) {
            bins[bin as usize].push(*x);
        }
    }
    let mut at = 0;
    for bin in &mut bins {
        for i in (1..bin.len()).rev() {
            bin.swap(i, below(rng, i + 1));
        }
        t[at..at + bin.len()].copy_from_slice(bin);
        at += bin.len();
    }
}

/// Value `v` of packed lanes `t` back into shares.
fn unpack(t: &[u16], v: usize) -> Bits {
    let mut out = Bits::zero(t.len());
    for i in 0..3 {
        let bit = 3 * v + i;
        for (k, chunk) in t.chunks(64).enumerate() {
            out.parts[i][k] = chunk
                .iter()
                .enumerate()
                .fold(0u64, |w, (l, &x)| w | ((x >> bit & 1) as u64) << l);
        }
    }
    out
}

/// `σ ∧ ρ`, wordwise.
fn and_words(a: &[u64], b: &[u64]) -> Vec<u64> {
    a.iter().zip(b).map(|(x, y)| x & y).collect()
}

/// `(x ⊕ x′) ⊕ (y ∧ σ) ⊕ (y′ ∧ ρ) ⊕ ρσ`: zero in every lane when the
/// triple `(a′, b′, x′)` checks the product `x` of `a, b` (y = a′, y′ = b′).
fn check(x: &Bits, c: &Bits, a: &Bits, b: &Bits, rho: &[u64], sigma: &[u64]) -> Bits {
    x.xor(c)
        .xor(&a.and_public_words(sigma))
        .xor(&b.and_public_words(rho))
        .xor(&Bits::public_words(x.lanes, and_words(rho, sigma)))
}

/// Open ring values, and in operator mode make sure all three operators
/// reconstructed the same thing (hashes exchanged).
fn open_ring_agreed(e: &mut Engine, a: &Arith) -> Result<Vec<u64>, Abort> {
    let v = a.reveal(e);
    if e.me().is_some() {
        let mut h = Sha256::new();
        h.update(b"HUS-MPC-RING-VIEW");
        for x in &v {
            h.update(x.to_le_bytes());
        }
        let own: [u8; 32] = h.finalize().into();
        let [p, n] = e.broadcast(own.to_vec());
        if p != own || n != own {
            return Err(Abort::Views);
        }
    }
    Ok(v)
}

/// Check the MAC of every ring product recorded in `macs` (and forget
/// them) **without opening `α`**, so the same key and every authenticated
/// value stay usable afterwards. A random shared `s` and its MAC `α·s` are
/// made first, *before* the coin, so a cheater can't fit an error to the
/// coefficients. Then `u = s + Σ r·z` is opened (uniform, thanks to `s`)
/// and `(α·s + Σ r·(α·z)) − α·u`, computed locally from the shares of `α`,
/// must open to zero.
pub fn check_macs(e: &mut Engine, macs: &mut Macs, coin: [u8; 32]) -> Result<(), Abort> {
    let wires = core::mem::take(&mut macs.wires);
    let s = Arith {
        lanes: 1,
        parts: e.random_ring(1),
    };
    let ms = super::arith::mul(e, macs.alpha(), &s);
    let coin = fresh_coin(e, coin)?;
    let mut h = Sha256::new();
    h.update(b"HUS-MPC-MACS-KEEP");
    h.update(coin);
    let mut stream = <rand::rngs::StdRng as rand::SeedableRng>::from_seed(h.finalize().into());
    let (mut u, mut w) = (s, ms);
    for (z, m) in wires {
        for l in 0..z.lanes {
            let r = rand::RngCore::next_u64(&mut stream);
            for i in 0..3 {
                u.parts[i][0] = u.parts[i][0].wrapping_add(r.wrapping_mul(z.parts[i][l]));
                w.parts[i][0] = w.parts[i][0].wrapping_add(r.wrapping_mul(m.parts[i][l]));
            }
        }
    }
    let uo = open_ring_agreed(e, &u)?[0];
    let t = w.sub(&macs.alpha().scale(uo));
    if open_ring_agreed(e, &t)?[0] != 0 {
        return Err(Abort::Mac);
    }
    Ok(())
}

/// Check the MAC of every ring product recorded in `macs` (and forget
/// them). A coin drawn now gives each value-and-lane a random coefficient
/// `r`; each operator sums `u = Σ r·z` and `w = Σ r·(α·z)` locally; `α` is
/// opened, then `w − α·u`, which must be zero for every operator.
pub fn verify_macs(e: &mut Engine, macs: &mut Macs, coin: [u8; 32]) -> Result<(), Abort> {
    let coin = fresh_coin(e, coin)?;
    let mut h = Sha256::new();
    h.update(b"HUS-MPC-MACS");
    h.update(coin);
    let mut stream = <rand::rngs::StdRng as rand::SeedableRng>::from_seed(h.finalize().into());
    let (mut u, mut w) = (Arith::zero(1), Arith::zero(1));
    for (z, m) in core::mem::take(&mut macs.wires) {
        for l in 0..z.lanes {
            let r = rand::RngCore::next_u64(&mut stream);
            for i in 0..3 {
                u.parts[i][0] = u.parts[i][0].wrapping_add(r.wrapping_mul(z.parts[i][l]));
                w.parts[i][0] = w.parts[i][0].wrapping_add(r.wrapping_mul(m.parts[i][l]));
            }
        }
    }
    let alpha = open_ring_agreed(e, macs.alpha())?[0];
    let t = w.sub(&u.scale(alpha));
    if open_ring_agreed(e, &t)?[0] != 0 {
        return Err(Abort::Mac);
    }
    Ok(())
}

/// Verify every AND gate with the distributed zero-knowledge proofs of
/// [`super::dzk`] (the checked triples of [`verify`] remain for comparison),
/// then open with every share checked.
///
/// Verify, then open: the only safe way to open a result computed with a
/// recording engine. A tampered result is never opened.
pub fn verify_then_open(e: &mut Engine, coin: [u8; 32], result: &Bits) -> Result<Vec<bool>, Abort> {
    super::dzk::verify_gates(e, coin)?;
    super::dzk::open_checked(e, result)
}

/// Check every AND gate recorded in `e.log` (and clear the log). The
/// permutation comes from a coin tossed after the triples are made
/// ([`fresh_coin`]), mixed with `coin`; in a simulation `coin` alone.
pub fn verify(e: &mut Engine, coin: [u8; 32]) -> Result<Cost, Abort> {
    let log = e.log.take().unwrap_or_default();
    let (g0, r0, s0) = (e.and_gates, e.rounds, e.sent_bits);
    let x = Bits::concat(&log.iter().map(|t| &t.0).collect::<Vec<_>>());
    let y = Bits::concat(&log.iter().map(|t| &t.1).collect::<Vec<_>>());
    let z = Bits::concat(&log.iter().map(|t| &t.2).collect::<Vec<_>>());
    let gates = x.lanes;
    let (b, c) = parameters(gates);
    let n = gates * b + c;

    // 2. Triples.
    let a = e.random(n);
    let bb = e.random(n);
    let cc = e.and(&a, &bb);
    let coin = fresh_coin(e, coin)?;

    // 3. A permutation drawn after the triples exist, applied to whole
    // triples in place (Fisher–Yates).
    let mut h = Sha256::new();
    h.update(b"HUS-MPC-TRIPLES");
    h.update(coin);
    let seed: [u8; 32] = h.finalize().into();
    // Every operator derives the same stream from the coin (ChaCha12).
    let mut stream = <rand::rngs::StdRng as rand::SeedableRng>::from_seed(seed);
    let mut t = pack(&a, &bb, &cc);
    drop((a, bb, cc));
    shuffle(&mut t, &mut stream);
    let mut op = Opener::new();
    // Opened triples must be correct.
    let (oa, ob, oc) = (
        op.open(e, &unpack(&t[..c], 0)),
        op.open(e, &unpack(&t[..c], 1)),
        op.open(e, &unpack(&t[..c], 2)),
    );
    let cut_ok =
        (0..c).all(|l| (oc[l / 64] >> (l % 64) & 1) == (oa[l / 64] & ob[l / 64]) >> (l % 64) & 1);

    // 4. Buckets: slot j is lanes C + j·G .. C + (j + 1)·G.
    let slot = |j: usize| &t[c + j * gates..c + (j + 1) * gates];
    let (fa, fb, fc) = (unpack(slot(0), 0), unpack(slot(0), 1), unpack(slot(0), 2));
    let mut bucket_ok = true;
    for j in 1..b {
        let (xa, xb, xc) = (unpack(slot(j), 0), unpack(slot(j), 1), unpack(slot(j), 2));
        let rho = op.open(e, &fa.xor(&xa));
        let sigma = op.open(e, &fb.xor(&xb));
        bucket_ok &= op.zero(e, &check(&fc, &xc, &xa, &xb, &rho, &sigma));
    }
    drop(t);

    // 5. Gates against their bucket's checked triple.
    let rho = op.open(e, &x.xor(&fa));
    let sigma = op.open(e, &y.xor(&fb));
    let gates_ok = op.zero(e, &check(&z, &fc, &fa, &fb, &rho, &sigma));

    // 6. Views.
    let views_ok = op.agree(e);
    let cost = Cost {
        gates: gates as u64,
        triples: n as u64,
        and_gates: e.and_gates - g0,
        rounds: e.rounds - r0,
        sent_bits: e.sent_bits - s0,
    };
    if !views_ok {
        return Err(Abort::Views);
    }
    if !cut_ok {
        return Err(Abort::CutAndChoose);
    }
    if !bucket_ok {
        return Err(Abort::Bucket);
    }
    if !gates_ok {
        return Err(Abort::Gate);
    }
    Ok(cost)
}

#[cfg(test)]
mod tests {
    use super::super::rss::{add, greater, Int, Tamper};
    use super::*;
    use rand::{Rng, SeedableRng};

    fn share_int(values: &[u64], width: usize, rng: &mut impl rand::RngCore) -> Int {
        Int {
            planes: (0..width)
                .map(|t| {
                    Bits::share(
                        &values.iter().map(|v| v >> t & 1 == 1).collect::<Vec<_>>(),
                        rng,
                    )
                })
                .collect(),
        }
    }

    /// A small circuit: `a + b > c` on 300 lanes; returns the shared result
    /// (not opened) and the expected values.
    fn circuit(e: &mut Engine) -> (Bits, Vec<bool>) {
        let mut rng = rand::rngs::StdRng::seed_from_u64(40);
        let v: Vec<[u64; 3]> = (0..300)
            .map(|_| {
                [
                    rng.gen_range(0..1000),
                    rng.gen_range(0..1000),
                    rng.gen_range(0..2000),
                ]
            })
            .collect();
        let (a, b, c) = (
            share_int(&v.iter().map(|x| x[0]).collect::<Vec<_>>(), 12, &mut rng),
            share_int(&v.iter().map(|x| x[1]).collect::<Vec<_>>(), 12, &mut rng),
            share_int(&v.iter().map(|x| x[2]).collect::<Vec<_>>(), 12, &mut rng),
        );
        let s = add(e, &a, &b, 12, false, false);
        let out = greater(e, &s, &c, 12);
        let expected = v.iter().map(|x| x[0] + x[1] > x[2]).collect();
        (out, expected)
    }

    fn recording() -> Engine {
        let mut e = Engine::new([41; 32]);
        e.log = Some(Vec::new());
        e
    }

    /// A small authenticated computation: bits to the ring, a dot product,
    /// a constant; returns the low bits of the result, the expected ones,
    /// and the engine's call count after the last ring product.
    fn ring_circuit(
        e: &mut Engine,
        macs: &mut super::super::arith::Macs,
    ) -> (Vec<u64>, Vec<u64>, u64) {
        use super::super::arith::{auth_dot, auth_from_bits, to_int};
        let mut rng = rand::rngs::StdRng::seed_from_u64(61);
        let (lanes, terms) = (20usize, 30usize);
        let bits: Vec<Vec<bool>> = (0..2 * terms)
            .map(|_| (0..lanes).map(|_| rng.gen()).collect())
            .collect();
        let shared: Vec<Bits> = bits.iter().map(|b| Bits::share(b, &mut rng)).collect();
        let ring = auth_from_bits(e, macs, &shared.iter().collect::<Vec<_>>());
        let d =
            auth_dot(e, macs, &ring[..terms], &ring[terms..]).add_const(macs, 5u64.wrapping_neg());
        let ring_calls = e.calls();
        let low = to_int(e, &d.v, 8).reveal(e);
        let want = (0..lanes)
            .map(|l| {
                ((0..terms)
                    .filter(|&t| bits[t][l] && bits[terms + t][l])
                    .count() as u64)
                    .wrapping_sub(5)
                    & 0xff
            })
            .collect();
        (low, want, ring_calls)
    }

    #[test]
    fn ring_macs_pass_honestly_and_catch_any_changed_product() {
        use super::super::arith::Macs;
        let mut e = Engine::new([62; 32]);
        let mut macs = Macs::new(&mut e);
        let start = e.calls();
        let (low, want, ring_calls) = ring_circuit(&mut e, &mut macs);
        assert_eq!(low, want);
        // The ring reshares (the AND gates after them are checked by `verify`).
        let reshares = ring_calls - start;
        assert_eq!(
            reshares, 4,
            "three for the conversion, one for the dot product"
        );
        assert_eq!(verify_macs(&mut e, &mut macs, [63; 32]), Ok(()));
        // Every reshare round, every party, small and high-bit errors.
        for call in 1..=reshares {
            for (party, delta) in [(0usize, 1u64), (1, 1 << 15), (2, 1 << 40)] {
                let mut e = Engine::new([62; 32]);
                let mut macs = Macs::new(&mut e);
                e.tamper = Some(Tamper::RingAdd {
                    party,
                    call: start + call,
                    lane: 3,
                    delta,
                });
                let _ = ring_circuit(&mut e, &mut macs);
                e.tamper = None;
                assert_eq!(
                    verify_macs(&mut e, &mut macs, [64; 32]),
                    Err(Abort::Mac),
                    "call {call} party {party} delta {delta}"
                );
            }
        }
    }

    #[test]
    fn the_shuffle_is_a_permutation_that_moves_lanes_everywhere() {
        let n = 100_003usize;
        let mut t: Vec<u16> = (0..n).map(|i| (i % 65_536) as u16).collect();
        let mut rng = rand::rngs::StdRng::seed_from_u64(9);
        shuffle(&mut t, &mut rng);
        let mut sorted = t.clone();
        sorted.sort_unstable();
        let mut want: Vec<u16> = (0..n).map(|i| (i % 65_536) as u16).collect();
        want.sort_unstable();
        assert_eq!(sorted, want);
        // Lane 0's value lands anywhere: the first and last tenths each hold
        // about a tenth of the small values.
        let small = |r: &[u16]| r.iter().filter(|&&v| v < 6_554).count();
        let (head, tail) = (small(&t[..n / 10]), small(&t[n - n / 10..]));
        assert!(
            (1_000..1_400).contains(&head) && (1_000..1_400).contains(&tail),
            "{head} {tail}"
        );
    }

    #[test]
    fn an_honest_run_verifies() {
        let mut e = recording();
        let (out, want) = circuit(&mut e);
        assert_eq!(verify_then_open(&mut e, [1; 32], &out).unwrap(), want);
    }

    #[test]
    fn a_flipped_gate_is_caught_wherever_it_is() {
        for call in 1..=4 {
            for lane in [0usize, 77, 299] {
                let mut e = recording();
                e.tamper = Some(Tamper::FlipAnd {
                    party: (call as usize) % 3,
                    call,
                    lane,
                });
                let (out, _) = circuit(&mut e);
                e.tamper = None;
                assert_eq!(
                    verify_then_open(&mut e, [2; 32], &out),
                    Err(Abort::Gate),
                    "call {call} lane {lane}"
                );
            }
        }
    }

    #[test]
    fn a_bad_triple_is_caught() {
        // Run honestly, then cheat in the AND that makes the triples.
        for lane in [0usize, 5, 1000, 4000] {
            let mut e = recording();
            let _ = circuit(&mut e);
            let triple_call = e.calls() + 3; // two random() calls, then the AND
            e.tamper = Some(Tamper::FlipAnd {
                party: 1,
                call: triple_call,
                lane,
            });
            let r = verify(&mut e, [3; 32]);
            assert!(
                matches!(
                    r,
                    Err(Abort::CutAndChoose) | Err(Abort::Bucket) | Err(Abort::Gate)
                ),
                "lane {lane}: {r:?}"
            );
        }
    }

    #[test]
    fn inconsistent_openings_are_caught() {
        for open in [1u64, 4, 9] {
            let mut e = recording();
            let _ = circuit(&mut e);
            e.tamper = Some(Tamper::BadOpen {
                party: 2,
                open,
                lane: 0,
            });
            assert_eq!(verify(&mut e, [4; 32]), Err(Abort::Views), "opening {open}");
        }
    }

    #[test]
    #[ignore = "measurement; run with --nocapture"]
    fn overhead_on_the_mcc_comparison() {
        use super::super::mcc::{mcc_match, share_finger};
        use crate::fingerprint::mcc::{mcc_template, MccMatchParams, MccParams};
        use crate::fingerprint::synth::{impression, master, Press, IMP_H, IMP_W};
        use crate::fingerprint::{fingerprint_template, FingerImage};
        let p = MccParams::default();
        let t = |seed: u64| {
            let px = impression(
                &master(seed),
                &Press {
                    seed,
                    ..Press::clean()
                },
            );
            mcc_template(
                fingerprint_template(&FingerImage::new(IMP_W, IMP_H, &px).unwrap())
                    .unwrap()
                    .minutiae(),
                &p,
            )
        };
        let mut rng = rand::rngs::StdRng::seed_from_u64(42);
        let (a, b) = (
            share_finger(&t(7000), &p, &mut rng),
            share_finger(&t(7001), &p, &mut rng),
        );
        let mut e = recording();
        mcc_match(&mut e, &[(&a, &b)], &MccMatchParams::default());
        let (g, r, s) = (e.and_gates, e.rounds, e.sent_bits);
        let cost = verify(&mut e, [5; 32]).unwrap();
        std::println!(
            "one MCC finger pair: semi-honest {g} ANDs, {r} rounds, {} KiB; verification adds {} ANDs, {} rounds, {} KiB ({:.1}x traffic in all)",
            s / 8 / 1024,
            cost.and_gates,
            cost.rounds,
            cost.sent_bits / 8 / 1024,
            (s + cost.sent_bits) as f64 / s as f64
        );
    }
}

#[cfg(test)]
mod bench {
    use super::*;
    #[test]
    #[ignore = "measurement"]
    fn primitive_costs() {
        let n = 17_613_540usize / 3;
        let mut e = Engine::new([1; 32]);
        let t = std::time::Instant::now();
        let lap = |t: &mut std::time::Instant, s: &str| {
            std::println!("{s:<12} {:>7.3} s", t.elapsed().as_secs_f64());
            *t = std::time::Instant::now();
        };
        let mut t = t;
        let a = e.random(n);
        lap(&mut t, "random");
        let b = e.random(n);
        let c = e.and(&a, &b);
        lap(&mut t, "and");
        let x = a.xor(&b);
        lap(&mut t, "xor");
        let p = pack(&a, &b, &c);
        lap(&mut t, "pack");
        let u = unpack(&p, 1);
        lap(&mut t, "unpack");
        let o = e.open_views(&x);
        lap(&mut t, "open_views");
        let mut op = Opener::new();
        let r = op.open(&mut e, &x);
        lap(&mut t, "opener");
        let k = check(&a, &b, &c, &u, &r, &o[0].1);
        lap(&mut t, "check");
        std::println!("{}", k.lanes);
    }
}

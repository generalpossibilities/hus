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
//!    triples exist; `C` triples are opened and must satisfy `c = a ∧ b`.
//! 4. **Buckets.** The rest go into buckets of `B`. The first triple of each
//!    bucket is checked against each other one: open `ρ = a ⊕ a′`,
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

use super::rss::{Bits, Engine, Tamper};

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

fn get(v: &[u64], l: usize) -> bool {
    v[l / 64] >> (l % 64) & 1 == 1
}

/// Opening with views: party `i` reconstructs each lane from its parts `i`,
/// `i + 1` and part `i + 2` as sent by party `i + 1`; every party hashes
/// what it reconstructed.
struct Opener {
    views: [Sha256; 3],
    opens: u64,
}

impl Opener {
    fn new() -> Self {
        Opener { views: [Sha256::new(), Sha256::new(), Sha256::new()], opens: 0 }
    }

    /// Open `b`; returns what party 0 reconstructed (all agree when honest).
    fn open(&mut self, e: &mut Engine, b: &Bits) -> Vec<bool> {
        self.opens += 1;
        e.rounds += 1;
        e.sent_bits += 3 * b.lanes as u64;
        let mut seen: [Vec<bool>; 3] = Default::default();
        for i in 0..3 {
            let (j, k) = ((i + 1) % 3, (i + 2) % 3);
            seen[i] = (0..b.lanes)
                .map(|l| {
                    let mut received = get(&b.parts[k], l);
                    if let Some(Tamper::BadOpen { party, open, lane }) = e.tamper {
                        if party == j && open == self.opens && lane == l {
                            received = !received;
                        }
                    }
                    get(&b.parts[i], l) ^ get(&b.parts[j], l) ^ received
                })
                .collect();
            let bytes: Vec<u8> = seen[i].iter().map(|&x| x as u8).collect();
            self.views[i].update(&bytes);
        }
        seen[0].clone()
    }

    fn agree(self) -> bool {
        let [a, b, c] = self.views.map(|h| h.finalize());
        a == b && b == c
    }
}

/// `x ∧ p` for a public bit per lane: local.
fn and_public(x: &Bits, p: &[bool]) -> Bits {
    x.and_public(p)
}

/// Verify, then open: the only safe way to open a result computed with a
/// recording engine. A tampered result is never opened.
pub fn verify_then_open(e: &mut Engine, coin: [u8; 32], result: &Bits) -> Result<Vec<bool>, Abort> {
    verify(e, coin)?;
    Ok(result.reveal(e))
}

/// Check every AND gate recorded in `e.log` (and clear the log). `coin` is
/// the joint random value drawn after the triples are made (in a deployment,
/// a coin toss among the operators).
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

    // 3. A permutation drawn after the triples exist.
    let mut perm: Vec<usize> = (0..n).collect();
    let mut h = Sha256::new();
    h.update(b"HUS-MPC-TRIPLES");
    h.update(coin);
    let seed: [u8; 32] = h.finalize().into();
    for i in (1..n).rev() {
        let mut d = Sha256::new();
        d.update(seed);
        d.update((i as u64).to_le_bytes());
        let r = u64::from_le_bytes(d.finalize()[..8].try_into().unwrap());
        perm.swap(i, (r % (i as u64 + 1)) as usize);
    }
    let pa = a.gather(&perm);
    let pb = bb.gather(&perm);
    let pc = cc.gather(&perm);

    let mut op = Opener::new();
    // Opened triples must be correct.
    let (oa, ob, oc) = (op.open(e, &pa.slice(0, c)), op.open(e, &pb.slice(0, c)), op.open(e, &pc.slice(0, c)));
    let cut_ok = (0..c).all(|l| oc[l] == (oa[l] & ob[l]));

    // 4. Buckets: lanes C + k·B + j, j = 0 the checked triple.
    let first: Vec<usize> = (0..gates).map(|k| c + k * b).collect();
    let (fa, fb, fc) = (pa.gather(&first), pb.gather(&first), pc.gather(&first));
    let mut bucket_ok = true;
    for j in 1..b {
        let other: Vec<usize> = (0..gates).map(|k| c + k * b + j).collect();
        let (xa, xb, xc) = (pa.gather(&other), pb.gather(&other), pc.gather(&other));
        let rho = op.open(e, &fa.xor(&xa));
        let sigma = op.open(e, &fb.xor(&xb));
        let rs: Vec<bool> = rho.iter().zip(&sigma).map(|(r, s)| r & s).collect();
        let check = fc.xor(&xc).xor(&and_public(&xa, &sigma)).xor(&and_public(&xb, &rho)).xor(&Bits::public(&rs));
        bucket_ok &= op.open(e, &check).iter().all(|&v| !v);
    }

    // 5. Gates against their bucket's checked triple.
    let rho = op.open(e, &x.xor(&fa));
    let sigma = op.open(e, &y.xor(&fb));
    let rs: Vec<bool> = rho.iter().zip(&sigma).map(|(r, s)| r & s).collect();
    let check = z.xor(&fc).xor(&and_public(&fa, &sigma)).xor(&and_public(&fb, &rho)).xor(&Bits::public(&rs));
    let gates_ok = op.open(e, &check).iter().all(|&v| !v);

    // 6. Views.
    let views_ok = op.agree();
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
    use super::super::rss::{add, greater, Int};
    use super::*;
    use rand::{Rng, SeedableRng};

    fn share_int(values: &[u64], width: usize, rng: &mut impl rand::RngCore) -> Int {
        Int { planes: (0..width).map(|t| Bits::share(&values.iter().map(|v| v >> t & 1 == 1).collect::<Vec<_>>(), rng)).collect() }
    }

    /// A small circuit: `a + b > c` on 300 lanes; returns the shared result
    /// (not opened) and the expected values.
    fn circuit(e: &mut Engine) -> (Bits, Vec<bool>) {
        let mut rng = rand::rngs::StdRng::seed_from_u64(40);
        let v: Vec<[u64; 3]> = (0..300).map(|_| [rng.gen_range(0..1000), rng.gen_range(0..1000), rng.gen_range(0..2000)]).collect();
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
                e.tamper = Some(Tamper::FlipAnd { party: (call as usize) % 3, call, lane });
                let (out, _) = circuit(&mut e);
                e.tamper = None;
                assert_eq!(verify_then_open(&mut e, [2; 32], &out), Err(Abort::Gate), "call {call} lane {lane}");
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
            e.tamper = Some(Tamper::FlipAnd { party: 1, call: triple_call, lane });
            let r = verify(&mut e, [3; 32]);
            assert!(matches!(r, Err(Abort::CutAndChoose) | Err(Abort::Bucket) | Err(Abort::Gate)), "lane {lane}: {r:?}");
        }
    }

    #[test]
    fn inconsistent_openings_are_caught() {
        for open in [1u64, 4, 9] {
            let mut e = recording();
            let _ = circuit(&mut e);
            e.tamper = Some(Tamper::BadOpen { party: 2, open, lane: 0 });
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
            let px = impression(&master(seed), &Press { seed, ..Press::clean() });
            mcc_template(fingerprint_template(&FingerImage::new(IMP_W, IMP_H, &px).unwrap()).unwrap().minutiae(), &p)
        };
        let mut rng = rand::rngs::StdRng::seed_from_u64(42);
        let (a, b) = (share_finger(&t(7000), &p, &mut rng), share_finger(&t(7001), &p, &mut rng));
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

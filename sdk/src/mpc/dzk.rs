//! Verifying every AND gate with distributed zero-knowledge proofs, after
//! Boyle, Gilboa, Ishai and Nof, "Practical Fully Secure Three-Party
//! Computation via Sublinear Distributed Zero-Knowledge Proofs" (CCS 2019),
//! §2.3.4, §4.1 and the recursive protocol of §7.
//!
//! **The statement.** In an AND gate, operator `p` (holding shares `p` and
//! `p + 1`) sends `zₚ = uₚvₚ ⊕ uₚvₚ₊₁ ⊕ uₚ₊₁vₚ ⊕ αₚ` to operator `p − 1`,
//! with `αₚ = F(kₚ) ⊕ F(kₚ₊₁)`. So for every gate
//! `c(x) = x₁x₃ ⊕ x₁x₄ ⊕ x₂x₃ ⊕ x₅ ⊕ x₆ = 0` with
//! `x = (uₚ, uₚ₊₁, vₚ, vₚ₊₁, αₚ, zₚ)`, and `x` is split between the other two:
//! operator `p − 1` (which received `zₚ`) knows `(uₚ, ·, vₚ, ·, F(kₚ), zₚ)`,
//! operator `p + 1` knows `(·, uₚ₊₁, ·, vₚ₊₁, F(kₚ₊₁), ·)`. Each operator
//! proves its own gates to the other two; it knows all of `x`, they each
//! know only their part.
//!
//! **The proof**, in GF(2⁶⁴) ([`super::gf64`]):
//!
//! 1. Random weights `β` (a coin tossed after the circuit) turn "every gate
//!    is zero" into one claim `Σ c(yₘ) = 0` with
//!    `y = (βx₁, βx₂, x₃, x₄, βx₅, βx₆)` (`c` is bilinear in the first and
//!    second pairs, so `c(y) = β·c(x)`).
//! 2. Each round halves the claim `Σ_g c(y_g) = T`: pair `g` with
//!    `g + h`, let `f_g(X) = y_g + X·(y_g + y_{g+h})`, and
//!    `p(X) = Σ c(f_g(X))` (degree 2). The prover sends additive shares of
//!    `p(0), p(1), p(ω)` to the two verifiers (the share of operator `p − 1`
//!    is derived from the key they share, so only one message is sent); the
//!    verifiers draw `r` from the key only they share and send it back; the
//!    new claim is `Σ c(f_g(r)) = p(r)`, on half as many entries, and each
//!    verifier keeps `p(0) + p(1) − T` as a check for later.
//! 3. With one entry left, the prover masks it (§4.1 with one gate): a
//!    random `w`, `f(X) = w + X·(w + y)`, `q(X) = c(f(X))`; shares of `w`
//!    and `q(0), q(1), q(ω)` go to the verifiers. They draw `r* ∉ {0, 1}`,
//!    exchange their shares of `f(r*)` (uniformly random, thanks to `w`),
//!    `q(r*)` and a random combination of all the deferred checks, and
//!    accept if `q(r*) = c(f(r*))` and the combination is zero.
//!
//! A cheating prover passes with probability about
//! `(5·log₂ m + 1)/2⁶⁴` (§7), about 2⁻⁵⁷ for a million gates. Each proof
//! sends about 32 bytes per round and 200 bytes at the end: hundreds of
//! bytes in all, where checked triples send kilobytes per thousand gates.
//!
//! **Memory.** The prover streams its first rounds from the bit log
//! (recomputing folded entries on the fly) until the claim fits a fixed
//! budget, then folds in memory; each verifier computes its final share in
//! one pass over the log. Nothing grows with the circuit beyond the log.

use alloc::vec::Vec;
use sha2::{Digest, Sha256};

use super::gf64::{inv, mul};
use super::malicious::{fresh_coin, Abort};
use super::rss::{Bits, Engine, Tamper};

type V6 = [u64; 6];
const ZERO: V6 = [0; 6];
const OMEGA: u64 = 2;
/// Entries the prover keeps in memory (48 bytes each).
const IN_MEMORY: usize = 1 << 21;

/// What the gate proofs cost.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cost {
    pub gates: u64,
    pub rounds: u64,
    pub sent_bytes: u64,
}

fn c(y: &V6) -> u64 {
    mul(y[0], y[2] ^ y[3]) ^ mul(y[1], y[2]) ^ y[4] ^ y[5]
}

/// `a + r·(a + b)`: the line through `a` (at 0) and `b` (at 1), at `r`.
fn lerp(a: &V6, b: &V6, r: u64) -> V6 {
    core::array::from_fn(|i| a[i] ^ mul(r, a[i] ^ b[i]))
}

/// A degree-2 polynomial given at 0, 1 and ω, evaluated at `r`.
struct Lagrange {
    d0: u64,
    d1: u64,
    dw: u64,
}

impl Lagrange {
    fn new() -> Self {
        // (0−1)(0−ω), (1−0)(1−ω), (ω−0)(ω−1); minus is plus.
        Lagrange {
            d0: inv(OMEGA),
            d1: inv(1 ^ OMEGA),
            dw: inv(mul(OMEGA, 1 ^ OMEGA)),
        }
    }
    fn eval(&self, p: &[u64; 3], r: u64) -> u64 {
        let l0 = mul(mul(r ^ 1, r ^ OMEGA), self.d0);
        let l1 = mul(mul(r, r ^ OMEGA), self.d1);
        let lw = mul(mul(r, r ^ 1), self.dw);
        mul(l0, p[0]) ^ mul(l1, p[1]) ^ mul(lw, p[2])
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Role {
    Prover,
    /// Operator `p − 1`, which received `zₚ`.
    Recv,
    /// Operator `p + 1`.
    Other,
}

/// The recorded gates, flattened: lane `g` of every call, in order.
struct Gates {
    m: usize,
    x: Bits,
    y: Bits,
    z: Bits,
    r: Bits,
    beta: Vec<u64>,
}

fn bit(b: &Bits, slot: usize, g: usize) -> u64 {
    b.parts[slot][g / 64] >> (g % 64) & 1
}

impl Gates {
    /// Role `role`'s part of `y` for proof `p`, gate `g` (zero past the end).
    fn orig(&self, p: usize, role: Role, g: usize) -> V6 {
        if g >= self.m {
            return ZERO;
        }
        let q = (p + 1) % 3;
        let (x, y, z, r) = (&self.x, &self.y, &self.z, &self.r);
        let v: [u64; 6] = match role {
            Role::Prover => [
                bit(x, p, g),
                bit(x, q, g),
                bit(y, p, g),
                bit(y, q, g),
                bit(r, p, g) ^ bit(r, q, g),
                bit(z, p, g),
            ],
            Role::Recv => [bit(x, p, g), 0, bit(y, p, g), 0, bit(r, p, g), bit(z, p, g)],
            Role::Other => [0, bit(x, q, g), 0, bit(y, q, g), bit(r, q, g), 0],
        };
        let b = self.beta[g];
        [v[0] * b, v[1] * b, v[2], v[3], v[4] * b, v[5] * b]
    }
}

/// Sizes of the claim, round by round: `n[0] = m`, `n[l + 1] = ⌈n[l] / 2⌉`,
/// down to 1.
fn sizes(m: usize) -> Vec<usize> {
    let mut n = alloc::vec![m];
    while *n.last().unwrap() > 1 {
        let k = *n.last().unwrap();
        n.push(k.div_ceil(2));
    }
    n
}

/// The prover of one proof.
struct Prover<'a> {
    gates: &'a Gates,
    p: usize,
    n: Vec<usize>,
    rs: Vec<u64>,
    /// The claim in memory, once it fits; `None` while streaming.
    vec: Option<Vec<V6>>,
    t: u64,
}

impl<'a> Prover<'a> {
    /// Entry `pos` of the claim after `l` rounds, recomputed from the log.
    fn val(&self, l: usize, pos: usize) -> V6 {
        if pos >= self.n[l] {
            return ZERO;
        }
        if l == 0 {
            return self.gates.orig(self.p, Role::Prover, pos);
        }
        let h = self.n[l];
        lerp(
            &self.val(l - 1, pos),
            &self.val(l - 1, pos + h),
            self.rs[l - 1],
        )
    }

    fn entry(&self, l: usize, pos: usize) -> V6 {
        match &self.vec {
            Some(v) => v.get(pos).copied().unwrap_or(ZERO),
            None => self.val(l, pos),
        }
    }

    /// `p(0), p(1), p(ω)` for round `l`.
    fn round(&self, l: usize) -> [u64; 3] {
        let h = self.n[l + 1];
        let mut out = [0u64; 3];
        for pos in 0..h {
            let (a, b) = (self.entry(l, pos), self.entry(l, pos + h));
            out[0] ^= c(&a);
            out[1] ^= c(&b);
            out[2] ^= c(&lerp(&a, &b, OMEGA));
        }
        out
    }

    fn fold(&mut self, l: usize, r: u64, lag: &Lagrange, pvals: &[u64; 3]) {
        self.t = lag.eval(pvals, r);
        self.rs.push(r);
        let next = l + 1;
        if let Some(v) = self.vec.as_mut() {
            let h = self.n[next];
            for pos in 0..h {
                let b = v.get(pos + h).copied().unwrap_or(ZERO);
                v[pos] = lerp(&v[pos], &b, r);
            }
            v.truncate(h);
        } else if self.n[next] <= IN_MEMORY {
            let v = (0..self.n[next]).map(|pos| self.val(next, pos)).collect();
            self.vec = Some(v);
        }
    }

    fn last(&self) -> V6 {
        let l = self.n.len() - 1;
        self.entry(l, 0)
    }
}

/// One verifier of one proof.
struct Verifier {
    p: usize,
    role: Role,
    t: u64,
    /// Deferred checks `p(0) + p(1) + T`, round by round.
    deferred: Vec<u64>,
    rs: Vec<u64>,
}

impl Verifier {
    /// This verifier's share of the final entry: every gate's part,
    /// weighted along its path through the rounds (one pass, depth-first).
    fn last(&self, gates: &Gates, n: &[usize]) -> V6 {
        fn walk(
            v: &Verifier,
            gates: &Gates,
            n: &[usize],
            l: usize,
            pos: usize,
            w: u64,
            acc: &mut V6,
        ) {
            if l == 0 {
                let o = gates.orig(v.p, v.role, pos);
                for i in 0..6 {
                    if o[i] != 0 {
                        acc[i] ^= mul(w, o[i]);
                    }
                }
                return;
            }
            let (h, r) = (n[l], v.rs[l - 1]);
            walk(v, gates, n, l - 1, pos, mul(w, 1 ^ r), acc);
            if pos + h < n[l - 1] {
                walk(v, gates, n, l - 1, pos + h, mul(w, r), acc);
            }
        }
        let mut acc = ZERO;
        walk(self, gates, n, n.len() - 1, 0, 1, &mut acc);
        acc
    }
}

fn label(nonce: u64, what: &[u8], p: usize, l: usize) -> Vec<u8> {
    let mut v = what.to_vec();
    v.extend_from_slice(&nonce.to_le_bytes());
    v.push(p as u8);
    v.extend_from_slice(&(l as u64).to_le_bytes());
    v
}

fn to_bytes(v: &[u64]) -> Vec<u8> {
    v.iter().flat_map(|w| w.to_le_bytes()).collect()
}

fn from_bytes(b: &[u8], n: usize) -> Result<Vec<u64>, Abort> {
    if b.len() != 8 * n {
        return Err(Abort::Gate);
    }
    Ok(b.chunks_exact(8)
        .map(|c| u64::from_le_bytes(c.try_into().unwrap()))
        .collect())
}

/// The verifiers' random point for round `l` of proof `p`, from key
/// `k_{p−1}`, which both verifiers hold and the prover doesn't.
fn point(e: &Engine, nonce: u64, p: usize, l: usize) -> u64 {
    e.derive((p + 2) % 3, &label(nonce, b"dzk-r", p, l), 1)[0]
}

/// The final point `r* ∉ {0, 1}`, so `f(r*)` stays masked by `w`.
fn final_point(e: &Engine, nonce: u64, p: usize) -> u64 {
    let mut k = 0;
    loop {
        let r = e.derive((p + 2) % 3, &label(nonce, b"dzk-rf", p, k), 1)[0];
        if r > 1 {
            return r;
        }
        k += 1;
    }
}

/// Check every AND gate recorded in `e.log` (and clear the log) with the
/// proofs above. A coin tossed now gives the weights; any wrong gate, wrong
/// proof or inconsistent message makes every operator abort.
pub fn verify_gates(e: &mut Engine, coin: [u8; 32]) -> Result<Cost, Abort> {
    let log = e.log.take().unwrap_or_default();
    let (r0, s0) = (e.rounds, e.sent_bits);
    let cat = |k: usize| {
        Bits::concat(
            &log.iter()
                .map(|t| [&t.0, &t.1, &t.2, &t.3][k])
                .collect::<Vec<_>>(),
        )
    };
    let m = log.iter().map(|t| t.0.lanes).sum::<usize>();
    let coin = fresh_coin(e, coin)?;
    if m == 0 {
        return Ok(Cost {
            gates: 0,
            rounds: 0,
            sent_bytes: 0,
        });
    }
    let mut h = Sha256::new();
    h.update(b"HUS-DZK-WEIGHTS");
    h.update(coin);
    let mut stream = <rand::rngs::StdRng as rand::SeedableRng>::from_seed(h.finalize().into());
    let beta: Vec<u64> = (0..m)
        .map(|_| rand::RngCore::next_u64(&mut stream))
        .collect();
    let gates = Gates {
        m,
        x: cat(0),
        y: cat(1),
        z: cat(2),
        r: cat(3),
        beta,
    };
    drop(log);
    let n = sizes(m);
    let levels = n.len() - 1;
    let nonce = e.calls();
    let lag = Lagrange::new();
    let bad_proof = match e.tamper {
        Some(Tamper::BadProof { party, round }) => Some((party, round)),
        _ => None,
    };

    // The proofs this process takes part in, and in which role.
    let me = e.me();
    let provers: Vec<usize> = match me {
        None => alloc::vec![0, 1, 2],
        Some(me) => alloc::vec![me],
    };
    let mut ps: Vec<Prover> = provers
        .iter()
        .map(|&p| Prover {
            gates: &gates,
            p,
            n: n.clone(),
            rs: Vec::new(),
            vec: if m <= IN_MEMORY {
                Some((0..m).map(|g| gates.orig(p, Role::Prover, g)).collect())
            } else {
                None
            },
            t: 0,
        })
        .collect();
    let mut vs: Vec<Verifier> = match me {
        None => (0..3)
            .flat_map(|p| [Role::Recv, Role::Other].map(|role| (p, role)))
            .collect(),
        // Operator me receives z from me + 1 and is "other" for me − 1.
        Some(me) => alloc::vec![((me + 1) % 3, Role::Recv), ((me + 2) % 3, Role::Other)],
    }
    .into_iter()
    .map(|(p, role)| Verifier {
        p,
        role,
        t: 0,
        deferred: Vec::new(),
        rs: Vec::new(),
    })
    .collect();
    let mut sent = 0u64;

    for l in 0..levels {
        // Prover: p(0), p(1), p(ω); the share of verifier p − 1 is derived.
        let pvals: Vec<[u64; 3]> = ps.iter().map(|pr| pr.round(l)).collect();
        let shares_other: Vec<[u64; 3]> = ps
            .iter()
            .zip(&pvals)
            .map(|(pr, pv)| {
                let d = e.derive(pr.p, &label(nonce, b"dzk-share", pr.p, l), 3);
                let mut s: [u64; 3] = core::array::from_fn(|i| pv[i] ^ d[i]);
                if bad_proof == Some((pr.p, l)) {
                    s[0] ^= 1;
                }
                s
            })
            .collect();
        // To verifier p + 1 (the next operator).
        let received: Vec<[u64; 3]> = match me {
            None => shares_other.clone(),
            Some(_) => {
                let got = from_bytes(&e.exchange_rev(to_bytes(&shares_other[0])), 3)?;
                sent += 24;
                alloc::vec![[got[0], got[1], got[2]]]
            }
        };
        // Verifiers: their shares, the deferred check, the next claim.
        for v in vs.iter_mut() {
            let share: [u64; 3] = match v.role {
                Role::Recv => {
                    let d = e.derive(v.p, &label(nonce, b"dzk-share", v.p, l), 3);
                    [d[0], d[1], d[2]]
                }
                Role::Other => match me {
                    None => received[v.p],
                    Some(_) => received[0],
                },
                Role::Prover => unreachable!(),
            };
            let r = point(e, nonce, v.p, l);
            v.deferred.push(share[0] ^ share[1] ^ v.t);
            v.t = lag.eval(&share, r);
            v.rs.push(r);
        }
        // Verifier p + 1 sends r to the prover.
        let rs_for_provers: Vec<u64> = match me {
            None => (0..3).map(|p| point(e, nonce, p, l)).collect(),
            Some(me) => {
                let mine = point(e, nonce, (me + 2) % 3, l);
                let got = from_bytes(&e.exchange(to_bytes(&[mine])), 1)?;
                sent += 8;
                alloc::vec![got[0]]
            }
        };
        for (k, pr) in ps.iter_mut().enumerate() {
            pr.fold(l, rs_for_provers[k], &lag, &pvals[k]);
        }
        e.rounds += 2;
    }

    // Final round: mask the last entry.
    let mut finals: Vec<[u64; 9]> = Vec::new();
    for pr in &ps {
        let y = pr.last();
        let mut w = [0u8; 48];
        getrandom::getrandom(&mut w).expect("operating system randomness");
        let w: V6 =
            core::array::from_fn(|i| u64::from_le_bytes(w[8 * i..8 * i + 8].try_into().unwrap()));
        let q = [c(&w), c(&y), c(&lerp(&w, &y, OMEGA))];
        let d = e.derive(pr.p, &label(nonce, b"dzk-final", pr.p, 0), 9);
        let pi: [u64; 9] = [w[0], w[1], w[2], w[3], w[4], w[5], q[0], q[1], q[2]];
        finals.push(core::array::from_fn(|i| pi[i] ^ d[i]));
    }
    let received: Vec<[u64; 9]> = match me {
        None => finals.clone(),
        Some(_) => {
            let got = from_bytes(&e.exchange_rev(to_bytes(&finals[0])), 9)?;
            sent += 72;
            alloc::vec![core::array::from_fn(|i| got[i])]
        }
    };
    // Each verifier's message to the other: f(r*) (6), q(r*), the deferred
    // checks combined.
    let msgs: Vec<[u64; 8]> = vs
        .iter()
        .map(|v| {
            let pi: [u64; 9] = match v.role {
                Role::Recv => {
                    let d = e.derive(v.p, &label(nonce, b"dzk-final", v.p, 0), 9);
                    core::array::from_fn(|i| d[i])
                }
                _ => match me {
                    None => received[v.p],
                    Some(_) => received[0],
                },
            };
            let w: V6 = core::array::from_fn(|i| pi[i]);
            let q = [pi[6], pi[7], pi[8]];
            let y = v.last(&gates, &n);
            let rf = final_point(e, nonce, v.p);
            let f = lerp(&w, &y, rf);
            let mut checks = v.deferred.clone();
            checks.push(q[1] ^ v.t);
            let rho = e.derive(
                (v.p + 2) % 3,
                &label(nonce, b"dzk-rho", v.p, 0),
                checks.len(),
            );
            let combined = checks
                .iter()
                .zip(&rho)
                .fold(0u64, |s, (a, b)| s ^ mul(*a, *b));
            [
                f[0],
                f[1],
                f[2],
                f[3],
                f[4],
                f[5],
                lag.eval(&q, rf),
                combined,
            ]
        })
        .collect();
    let check = |a: &[u64; 8], b: &[u64; 8]| -> bool {
        let f: V6 = core::array::from_fn(|i| a[i] ^ b[i]);
        c(&f) == a[6] ^ b[6] && a[7] ^ b[7] == 0
    };
    let ok = match me {
        None => (0..3).all(|p| check(&msgs[2 * p], &msgs[2 * p + 1])),
        Some(_) => {
            // vs[0]: receiver of proof me + 1, whose other verifier is the
            // previous operator; vs[1]: other verifier of proof me − 1, whose
            // receiver is the next operator.
            let [from_prev, from_next] = e.swap(to_bytes(&msgs[0]), to_bytes(&msgs[1]));
            sent += 128;
            let (a, b) = (from_bytes(&from_prev, 8)?, from_bytes(&from_next, 8)?);
            let mine = check(&msgs[0], &core::array::from_fn(|i| a[i]))
                && check(&msgs[1], &core::array::from_fn(|i| b[i]));
            // Everyone hears everyone's verdict.
            let [vp, vn] = e.broadcast(alloc::vec![mine as u8]);
            sent += 2;
            mine && vp == [1] && vn == [1]
        }
    };
    e.rounds += 4;
    e.sent_bits += 3 * 8 * sent;
    let _ = (r0, s0);
    if !ok {
        return Err(Abort::Gate);
    }
    Ok(Cost {
        gates: m as u64,
        rounds: 2 * levels as u64 + 4,
        sent_bytes: sent,
    })
}

/// Open shared bits with every share checked: each operator sends both its
/// shares to both others, so every operator receives the share it lacks
/// twice and sees its own two echoed back; any disagreement aborts, and the
/// operators confirm to each other before using the value.
pub fn open_checked(e: &mut Engine, b: &Bits) -> Result<Vec<bool>, Abort> {
    e.rounds += 2;
    e.sent_bits += 3 * 2 * 2 * b.lanes as u64;
    let lanes = b.lanes;
    let bad = match e.tamper {
        Some(Tamper::BadOpen { party, lane, .. }) if lane < lanes => Some((party, lane)),
        _ => None,
    };
    // What operator `i` sends: its shares i and i + 1 (one flipped if it cheats).
    let sends = |i: usize, parts: &[Vec<u64>; 3]| -> (Vec<u64>, Vec<u64>) {
        let (mut a, b2) = (parts[i].clone(), parts[(i + 1) % 3].clone());
        if let Some((party, lane)) = bad {
            if party == i {
                a[lane / 64] ^= 1 << (lane % 64);
            }
        }
        (a, b2)
    };
    let value = |a: &[u64], b2: &[u64], c2: &[u64]| -> Vec<bool> {
        (0..lanes)
            .map(|l| (a[l / 64] ^ b2[l / 64] ^ c2[l / 64]) >> (l % 64) & 1 == 1)
            .collect()
    };
    match e.me() {
        None => {
            // Operator i lacks share i + 2: from i + 1 (its second) and i + 2 (its first).
            let mut views = Vec::new();
            for i in 0..3 {
                let (n1, n2) = ((i + 1) % 3, (i + 2) % 3);
                let from_next = sends(n1, &b.parts).1;
                let from_after = sends(n2, &b.parts).0;
                if from_next != from_after {
                    return Err(Abort::Views);
                }
                views.push(value(&b.parts[i], &b.parts[n1], &from_next));
            }
            if views[0] != views[1] || views[1] != views[2] {
                return Err(Abort::Views);
            }
            Ok(views.pop().unwrap())
        }
        Some(me) => {
            let (a, b2) = sends(me, &b.parts);
            let msg = [to_bytes(&a), to_bytes(&b2)].concat();
            let [fp, fnx] = e.broadcast(msg);
            let w = lanes.div_ceil(64);
            let split = |m: &[u8]| -> Result<(Vec<u64>, Vec<u64>), Abort> {
                let v = from_bytes(m, 2 * w)?;
                Ok((v[..w].to_vec(), v[w..].to_vec()))
            };
            // prev holds (me − 1, me); next holds (me + 1, me + 2 = me − 1).
            let ((p_first, p_second), (n_first, n_second)) = (split(&fp)?, split(&fnx)?);
            let (s0, s1) = (&b.parts[me], &b.parts[(me + 1) % 3]);
            let ok = p_first == n_second && p_second == *s0 && n_first == *s1;
            let [vp, vn] = e.broadcast(alloc::vec![ok as u8]);
            if !ok || vp != [1] || vn != [1] {
                return Err(Abort::Views);
            }
            Ok(value(s0, s1, &p_first))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::rss::{add, greater, Int};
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

    /// `a + b > c` on `n` lanes, recorded.
    fn circuit(e: &mut Engine, n: usize) -> (Bits, Vec<bool>) {
        let mut rng = rand::rngs::StdRng::seed_from_u64(40);
        let v: Vec<[u64; 3]> = (0..n)
            .map(|_| {
                [
                    rng.gen_range(0..1000),
                    rng.gen_range(0..1000),
                    rng.gen_range(0..2000),
                ]
            })
            .collect();
        let (a, b, cc) = (
            share_int(&v.iter().map(|x| x[0]).collect::<Vec<_>>(), 12, &mut rng),
            share_int(&v.iter().map(|x| x[1]).collect::<Vec<_>>(), 12, &mut rng),
            share_int(&v.iter().map(|x| x[2]).collect::<Vec<_>>(), 12, &mut rng),
        );
        let s = add(e, &a, &b, 12, false, false);
        let out = greater(e, &s, &cc, 12);
        (out, v.iter().map(|x| x[0] + x[1] > x[2]).collect())
    }

    fn recording() -> Engine {
        let mut e = Engine::new([41; 32]);
        e.log = Some(Vec::new());
        e
    }

    #[test]
    fn honest_gates_pass_and_any_flipped_gate_or_bad_proof_aborts() {
        let mut e = recording();
        let (out, want) = circuit(&mut e, 300);
        let cost = verify_gates(&mut e, [1; 32]).unwrap();
        assert!(cost.gates > 1000);
        assert_eq!(open_checked(&mut e, &out).unwrap(), want);
        for call in 1..=4 {
            for (party, lane) in [(0usize, 0usize), (1, 77), (2, 299)] {
                let mut e = recording();
                e.tamper = Some(Tamper::FlipAnd { party, call, lane });
                let _ = circuit(&mut e, 300);
                e.tamper = None;
                assert_eq!(
                    verify_gates(&mut e, [2; 32]),
                    Err(Abort::Gate),
                    "call {call} party {party} lane {lane}"
                );
            }
        }
        for (party, round) in [(0usize, 0usize), (1, 3), (2, 7)] {
            let mut e = recording();
            let _ = circuit(&mut e, 300);
            e.tamper = Some(Tamper::BadProof { party, round });
            assert_eq!(
                verify_gates(&mut e, [3; 32]),
                Err(Abort::Gate),
                "bad proof from {party} in round {round}"
            );
        }
        let mut e = recording();
        let (out, _) = circuit(&mut e, 300);
        verify_gates(&mut e, [4; 32]).unwrap();
        e.tamper = Some(Tamper::BadOpen {
            party: 1,
            open: 1,
            lane: 5,
        });
        assert_eq!(open_checked(&mut e, &out), Err(Abort::Views));
    }

    #[test]
    fn streaming_and_in_memory_folds_agree() {
        // More gates than fit in memory: the prover streams its first rounds.
        let mut e = recording();
        let mut rng = rand::rngs::StdRng::seed_from_u64(9);
        let n = IN_MEMORY + 4097;
        let x = Bits::share(&(0..n).map(|_| rng.gen()).collect::<Vec<bool>>(), &mut rng);
        let y = Bits::share(&(0..n).map(|_| rng.gen()).collect::<Vec<bool>>(), &mut rng);
        let _ = e.and(&x, &y);
        assert!(verify_gates(&mut e, [5; 32]).is_ok());
        let mut e = recording();
        e.tamper = Some(Tamper::FlipAnd {
            party: 2,
            call: 1,
            lane: n - 3,
        });
        let _ = e.and(&x, &y);
        e.tamper = None;
        assert_eq!(verify_gates(&mut e, [6; 32]), Err(Abort::Gate));
    }
}

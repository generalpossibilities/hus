//! Replicated boolean secret sharing among three parties, bit-sliced.

use alloc::vec::Vec;
use sha2::{Digest, Sha256};

/// Lanes of shared bits: lane `l` is `parts[0] ⊕ parts[1] ⊕ parts[2]` at bit
/// `l`. Party `i` holds `parts[i]` and `parts[(i + 1) % 3]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bits {
    pub lanes: usize,
    pub parts: [Vec<u64>; 3],
}

fn words(lanes: usize) -> usize {
    lanes.div_ceil(64)
}

fn get(v: &[u64], l: usize) -> bool {
    v[l / 64] >> (l % 64) & 1 == 1
}

/// Copy `len` bits from `src` at bit `from` into `dst` at bit `to`, a word
/// at a time (`dst`'s bits there must be zero).
fn copy_bits(dst: &mut [u64], to: usize, src: &[u64], from: usize, len: usize) {
    let mut k = 0;
    while k < len {
        let n = (len - k).min(64);
        let (sw, sb) = ((from + k) / 64, (from + k) % 64);
        let mut v = src[sw] >> sb;
        if sb != 0 && sw + 1 < src.len() {
            v |= src[sw + 1] << (64 - sb);
        }
        if n < 64 {
            v &= (1u64 << n) - 1;
        }
        let (dw, db) = ((to + k) / 64, (to + k) % 64);
        dst[dw] |= v << db;
        if db != 0 && db + n > 64 {
            dst[dw + 1] |= v >> (64 - db);
        }
        k += n;
    }
}

fn set(v: &mut [u64], l: usize, b: bool) {
    if b {
        v[l / 64] |= 1 << (l % 64);
    }
}

impl Bits {
    pub fn zero(lanes: usize) -> Self {
        let w = words(lanes);
        Bits {
            lanes,
            parts: [alloc::vec![0; w], alloc::vec![0; w], alloc::vec![0; w]],
        }
    }

    /// A public constant: every lane `bit`.
    pub fn constant(lanes: usize, bit: bool) -> Self {
        let mut b = Bits::zero(lanes);
        if bit {
            for l in 0..lanes {
                set(&mut b.parts[0], l, true);
            }
        }
        b
    }

    /// Public values (every party knows them): held in the first share.
    pub fn public(values: &[bool]) -> Self {
        let mut b = Bits::zero(values.len());
        for (l, &v) in values.iter().enumerate() {
            set(&mut b.parts[0], l, v);
        }
        b
    }

    /// Public values given as packed words (lane `l` is bit `l % 64` of word `l / 64`).
    pub fn public_words(lanes: usize, mut words_: Vec<u64>) -> Self {
        words_.resize(words(lanes), 0);
        mask_tail(&mut words_, lanes);
        Bits {
            lanes,
            parts: [
                words_,
                alloc::vec![0; words(lanes)],
                alloc::vec![0; words(lanes)],
            ],
        }
    }

    /// Share `values` (one bool per lane) with randomness from `rng`. Done by
    /// whoever holds the data (the phone at enrolment).
    pub fn share(values: &[bool], rng: &mut impl rand::RngCore) -> Self {
        let lanes = values.len();
        let w = words(lanes);
        let mut p0 = alloc::vec![0u64; w];
        let mut p1 = alloc::vec![0u64; w];
        for v in p0.iter_mut().chain(p1.iter_mut()) {
            *v = rng.next_u64();
        }
        if !lanes.is_multiple_of(64) {
            let mask = (1u64 << (lanes % 64)) - 1;
            p0[w - 1] &= mask;
            p1[w - 1] &= mask;
        }
        let mut p2 = alloc::vec![0u64; w];
        for l in 0..lanes {
            set(&mut p2, l, values[l] ^ get(&p0, l) ^ get(&p1, l));
        }
        Bits {
            lanes,
            parts: [p0, p1, p2],
        }
    }

    /// Open every lane (each party sends one share to the next).
    pub fn reveal(&self, e: &mut Engine) -> Vec<bool> {
        e.open(self)
    }

    pub fn xor(&self, o: &Bits) -> Bits {
        debug_assert_eq!(self.lanes, o.lanes);
        let x = |i: usize| {
            self.parts[i]
                .iter()
                .zip(&o.parts[i])
                .map(|(a, b)| a ^ b)
                .collect::<Vec<u64>>()
        };
        Bits {
            lanes: self.lanes,
            parts: [x(0), x(1), x(2)],
        }
    }

    pub fn not(&self) -> Bits {
        let mut b = self.clone();
        for l in 0..self.lanes {
            b.parts[0][l / 64] ^= 1 << (l % 64);
        }
        b
    }

    /// AND with a public bit per lane: local (each party masks its shares).
    pub fn and_public(&self, mask: &[bool]) -> Bits {
        let mut out = Bits::zero(self.lanes);
        for (l, &m) in mask.iter().enumerate() {
            if m {
                for i in 0..3 {
                    set(&mut out.parts[i], l, get(&self.parts[i], l));
                }
            }
        }
        out
    }

    /// AND with public bits given as packed words: local.
    pub fn and_public_words(&self, mask: &[u64]) -> Bits {
        let m = |i: usize| {
            self.parts[i]
                .iter()
                .zip(mask)
                .map(|(a, b)| a & b)
                .collect::<Vec<u64>>()
        };
        Bits {
            lanes: self.lanes,
            parts: [m(0), m(1), m(2)],
        }
    }

    /// Lane `l` of the result is lane `idx[l]` of `self`. Local: every
    /// party applies the same rearrangement to its shares.
    pub fn gather(&self, idx: &[usize]) -> Bits {
        let mut out = Bits::zero(idx.len());
        for (l, &src) in idx.iter().enumerate() {
            for i in 0..3 {
                set(&mut out.parts[i], l, get(&self.parts[i], src));
            }
        }
        out
    }

    /// Lanes of `parts` one after another.
    pub fn concat(parts: &[&Bits]) -> Bits {
        let lanes = parts.iter().map(|b| b.lanes).sum();
        let mut out = Bits::zero(lanes);
        let mut at = 0;
        for b in parts {
            for i in 0..3 {
                copy_bits(&mut out.parts[i], at, &b.parts[i], 0, b.lanes);
            }
            at += b.lanes;
        }
        out
    }

    /// Lanes `from..from + lanes`.
    pub fn slice(&self, from: usize, lanes: usize) -> Bits {
        let mut out = Bits::zero(lanes);
        for i in 0..3 {
            copy_bits(&mut out.parts[i], 0, &self.parts[i], from, lanes);
        }
        out
    }
}

/// Messages between the three operators. Implementations must not block on
/// `send` (queue it): every party sends before it receives.
pub trait Net: Send {
    fn send(&mut self, to: usize, data: Vec<u8>);
    fn recv(&mut self, from: usize) -> Vec<u8>;
}

/// This process is operator `me`, talking to the other two over `net`.
pub struct Party {
    pub me: usize,
    pub net: alloc::boxed::Box<dyn Net>,
}

fn mask_tail(v: &mut [u64], lanes: usize) {
    if !lanes.is_multiple_of(64) {
        if let Some(last) = v.get_mut(lanes / 64) {
            *last &= (1u64 << (lanes % 64)) - 1;
        }
    }
}

fn to_bytes(v: &[u64]) -> Vec<u8> {
    v.iter().flat_map(|w| w.to_le_bytes()).collect()
}

fn from_bytes(b: &[u8], words: usize) -> Vec<u64> {
    let mut out: Vec<u64> = b
        .chunks_exact(8)
        .map(|c| u64::from_le_bytes(c.try_into().unwrap()))
        .collect();
    out.resize(words, 0);
    out
}

/// Correlated randomness and cost counters for one computation. Either a
/// simulation of all three operators in one process, or one operator
/// ([`Engine::party`]) holding only its own two shares of every value.
pub struct Engine {
    /// PRF key `k` is known to parties `k` and `k − 1` (in a deployment,
    /// agreed pairwise at setup).
    keys: [[u8; 32]; 3],
    counter: u64,
    pub and_gates: u64,
    pub rounds: u64,
    pub sent_bits: u64,
    /// Every AND gate `(x, y, z, r)`, when recording for malicious-security
    /// verification ([`super::malicious`], [`super::dzk`]); `r.parts[k]` is
    /// `F(k_k)`, the PRF output behind the zero share, for the keys this
    /// process holds.
    pub log: Option<Vec<(Bits, Bits, Bits, Bits)>>,
    /// A cheating operator, for tests: see [`Tamper`].
    pub tamper: Option<Tamper>,
    /// `Some` when this process is one operator.
    pub party: Option<Party>,
    /// Openings made in verification views (for [`Tamper::BadOpen`]).
    opens: u64,
}

/// How a test makes one operator cheat.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tamper {
    /// In AND call number `call` (1-based), `party` flips lane `lane` of
    /// the share it sends.
    FlipAnd {
        party: usize,
        call: u64,
        lane: usize,
    },
    /// When values are opened during verification, `party` flips lane
    /// `lane` of the share it sends to the party before it, in opening
    /// number `open` (1-based).
    BadOpen {
        party: usize,
        open: u64,
        lane: usize,
    },
    /// In call number `call` that reshares ring values, `party` adds
    /// `delta` to lane `lane` of the value it sends.
    RingAdd {
        party: usize,
        call: u64,
        lane: usize,
        delta: u64,
    },
    /// In round `round` of its gate proof ([`super::dzk`]), `party` sends a
    /// wrong proof share.
    BadProof { party: usize, round: usize },
    /// In step `step` of a shuffle ([`super::shuffle`]), `party` (one of
    /// that step's pair) either swaps two records on its side (`swap`), or
    /// adds 1 to one value it sends.
    Shuffle {
        party: usize,
        step: usize,
        swap: bool,
    },
}

impl Engine {
    pub fn new(seed: [u8; 32]) -> Self {
        let key = |k: u8| {
            let mut h = Sha256::new();
            h.update(b"HUS-MPC-KEY");
            h.update(seed);
            h.update([k]);
            h.finalize().into()
        };
        Engine {
            keys: [key(0), key(1), key(2)],
            counter: 0,
            and_gates: 0,
            rounds: 0,
            sent_bits: 0,
            log: None,
            tamper: None,
            party: None,
            opens: 0,
        }
    }

    /// Operator `me` of a networked committee. `own` is PRF key `me` and
    /// `next` key `me + 1`: party `me` holds those two, shared with its
    /// neighbours (in a deployment each pair agrees on its key at setup; for
    /// tests, [`Engine::keys_for`] gives the same keys as a simulation).
    /// A sub-engine for concurrent group `g` of one job (for example one
    /// slice of the stage-1 screen, [`super::job::screen_epoch`]): PRF keys
    /// derived from this engine's and `g` (operators sharing a key derive
    /// the same one), fresh counters and log. An operator's fork needs its
    /// own message channel to the same two operators (`net`), so groups'
    /// messages never mix.
    pub fn fork(&self, g: u64, net: Option<alloc::boxed::Box<dyn Net>>) -> Engine {
        let mut e = Engine::new([0; 32]);
        for k in 0..3 {
            e.keys[k] = if self.keys[k] == [0; 32] {
                [0; 32]
            } else {
                let mut h = Sha256::new();
                h.update(b"HUS-MPC-FORK");
                h.update(self.keys[k]);
                h.update(g.to_le_bytes());
                h.finalize().into()
            };
        }
        e.party = self.party.as_ref().map(|p| Party {
            me: p.me,
            net: net.expect("an operator's fork needs its own channel"),
        });
        e
    }

    pub fn party(
        me: usize,
        own: [u8; 32],
        next: [u8; 32],
        net: alloc::boxed::Box<dyn Net>,
    ) -> Self {
        let mut e = Engine::new([0; 32]);
        e.keys = [[0; 32]; 3];
        e.keys[me] = own;
        e.keys[(me + 1) % 3] = next;
        e.party = Some(Party { me, net });
        e
    }

    /// The PRF keys operator `me` holds in the committee [`Engine::new`]`(seed)`
    /// simulates: `(own, next)`.
    pub fn keys_for(seed: [u8; 32], me: usize) -> ([u8; 32], [u8; 32]) {
        let e = Engine::new(seed);
        (e.keys[me], e.keys[(me + 1) % 3])
    }

    /// This operator's index, or `None` in a simulation.
    pub fn me(&self) -> Option<usize> {
        self.party.as_ref().map(|p| p.me)
    }

    /// Send `data` to the previous operator and receive the next one's.
    pub fn exchange(&mut self, data: Vec<u8>) -> Vec<u8> {
        let p = self
            .party
            .as_mut()
            .expect("exchange needs a networked operator");
        let (prev, next) = ((p.me + 2) % 3, (p.me + 1) % 3);
        p.net.send(prev, data);
        p.net.recv(next)
    }

    /// Send `data` to operator `peer` and receive its message.
    pub fn talk(&mut self, peer: usize, data: Vec<u8>) -> Vec<u8> {
        let p = self
            .party
            .as_mut()
            .expect("talk needs a networked operator");
        p.net.send(peer, data);
        p.net.recv(peer)
    }

    /// Send `data` to the next operator and receive the previous one's.
    pub fn exchange_rev(&mut self, data: Vec<u8>) -> Vec<u8> {
        let p = self
            .party
            .as_mut()
            .expect("exchange needs a networked operator");
        let (prev, next) = ((p.me + 2) % 3, (p.me + 1) % 3);
        p.net.send(next, data);
        p.net.recv(prev)
    }

    /// Send one message to the previous operator and another to the next;
    /// their messages, previous then next.
    pub fn swap(&mut self, to_prev: Vec<u8>, to_next: Vec<u8>) -> [Vec<u8>; 2] {
        let p = self
            .party
            .as_mut()
            .expect("swap needs a networked operator");
        let (prev, next) = ((p.me + 2) % 3, (p.me + 1) % 3);
        p.net.send(prev, to_prev);
        p.net.send(next, to_next);
        [p.net.recv(prev), p.net.recv(next)]
    }

    /// `n` words derived from PRF key `k` (which this process must hold)
    /// and `label`, separate from the circuit's randomness: for the gate
    /// proofs ([`super::dzk`]).
    pub(crate) fn derive(&self, k: usize, label: &[u8], n: usize) -> Vec<u64> {
        if let Some(me) = self.me() {
            assert!(
                k == me || k == (me + 1) % 3,
                "operator {me} doesn't hold PRF key {k}"
            );
        }
        let mut out = Vec::with_capacity(n);
        let mut block = 0u64;
        while out.len() < n {
            let mut h = Sha256::new();
            h.update(b"HUS-MPC-DERIVE");
            h.update(self.keys[k]);
            h.update((label.len() as u64).to_le_bytes());
            h.update(label);
            h.update(block.to_le_bytes());
            for c in h.finalize().chunks_exact(8) {
                if out.len() < n {
                    out.push(u64::from_le_bytes(c.try_into().unwrap()));
                }
            }
            block += 1;
        }
        out
    }

    /// Send `data` to both other operators; their two messages, previous then next.
    pub fn broadcast(&mut self, data: Vec<u8>) -> [Vec<u8>; 2] {
        let p = self
            .party
            .as_mut()
            .expect("broadcast needs a networked operator");
        let (prev, next) = ((p.me + 2) % 3, (p.me + 1) % 3);
        p.net.send(prev, data.clone());
        p.net.send(next, data);
        [p.net.recv(prev), p.net.recv(next)]
    }

    /// Open every lane. A simulation XORs the three shares; operator `i`
    /// sends share `i + 1` to operator `i − 1` and receives share `i + 2`
    /// from operator `i + 1`.
    pub fn open(&mut self, b: &Bits) -> Vec<bool> {
        self.rounds += 1;
        self.sent_bits += 3 * b.lanes as u64;
        match self.me() {
            None => (0..b.lanes)
                .map(|l| get(&b.parts[0], l) ^ get(&b.parts[1], l) ^ get(&b.parts[2], l))
                .collect(),
            Some(me) => {
                let j = (me + 1) % 3;
                let got = self.exchange(to_bytes(&b.parts[j]));
                let other = from_bytes(&got, words(b.lanes));
                (0..b.lanes)
                    .map(|l| get(&b.parts[me], l) ^ get(&b.parts[j], l) ^ get(&other, l))
                    .collect()
            }
        }
    }

    /// Open for verification: each operator's own reconstruction (all three
    /// in a simulation, one for an operator) as packed words, with
    /// [`Tamper::BadOpen`] applied.
    pub fn open_views(&mut self, b: &Bits) -> Vec<(usize, Vec<u64>)> {
        self.opens += 1;
        self.rounds += 1;
        self.sent_bits += 3 * b.lanes as u64;
        let bad = match self.tamper {
            Some(Tamper::BadOpen { party, open, lane }) if open == self.opens && lane < b.lanes => {
                Some((party, lane))
            }
            _ => None,
        };
        let w = words(b.lanes);
        match self.me() {
            None => (0..3)
                .map(|i| {
                    let (j, k) = ((i + 1) % 3, (i + 2) % 3);
                    let mut v: Vec<u64> = (0..w)
                        .map(|x| b.parts[i][x] ^ b.parts[j][x] ^ b.parts[k][x])
                        .collect();
                    // Party i receives share i + 2 from party j = i + 1.
                    if let Some((party, lane)) = bad {
                        if party == j {
                            v[lane / 64] ^= 1 << (lane % 64);
                        }
                    }
                    (i, v)
                })
                .collect(),
            Some(me) => {
                let j = (me + 1) % 3;
                let mut send = b.parts[j].clone();
                if let Some((party, lane)) = bad {
                    if party == me {
                        send[lane / 64] ^= 1 << (lane % 64);
                    }
                }
                let got = self.exchange(to_bytes(&send));
                let other = from_bytes(&got, w);
                let mut v: Vec<u64> = (0..w)
                    .map(|x| b.parts[me][x] ^ b.parts[j][x] ^ other[x])
                    .collect();
                mask_tail(&mut v, b.lanes);
                alloc::vec![(me, v)]
            }
        }
    }

    /// AND calls so far.
    pub fn calls(&self) -> u64 {
        self.counter
    }

    /// Random shared bits, free: part `j` comes from key `j`, which its two
    /// holders share, so no one learns the value and nothing is sent.
    pub fn random(&mut self, lanes: usize) -> Bits {
        let w = words(lanes);
        self.counter += 1;
        let mut parts = match self.me() {
            None => [self.prf(0, w), self.prf(1, w), self.prf(2, w)],
            Some(me) => {
                let mut p: [Vec<u64>; 3] =
                    [alloc::vec![0; w], alloc::vec![0; w], alloc::vec![0; w]];
                p[me] = self.prf(me, w);
                p[(me + 1) % 3] = self.prf((me + 1) % 3, w);
                p
            }
        };
        if !lanes.is_multiple_of(64) {
            let mask = (1u64 << (lanes % 64)) - 1;
            for p in parts.iter_mut() {
                p[w - 1] &= mask;
            }
        }
        Bits { lanes, parts }
    }

    fn prf(&self, k: usize, n: usize) -> Vec<u64> {
        let mut out = Vec::with_capacity(n);
        let mut block = 0u64;
        while out.len() < n {
            let mut h = Sha256::new();
            h.update(self.keys[k]);
            h.update(self.counter.to_le_bytes());
            h.update(block.to_le_bytes());
            let d = h.finalize();
            for c in d.chunks_exact(8) {
                if out.len() < n {
                    out.push(u64::from_le_bytes(c.try_into().unwrap()));
                }
            }
            block += 1;
        }
        out
    }

    /// AND of every lane. Party `i` computes its share of the product from
    /// its own two shares of each input plus a share of zero
    /// (`αᵢ = F(kᵢ) ⊕ F(kᵢ₊₁)`, which XOR to zero over the parties), then
    /// sends it to party `i − 1`.
    pub fn and(&mut self, x: &Bits, y: &Bits) -> Bits {
        assert_eq!(x.lanes, y.lanes);
        let w = words(x.lanes);
        self.counter += 1;
        if let Some(me) = self.me() {
            return self.and_as_party(me, x, y, w);
        }
        let r = [self.prf(0, w), self.prf(1, w), self.prf(2, w)];
        let mut z: [Vec<u64>; 3] = [alloc::vec![0; w], alloc::vec![0; w], alloc::vec![0; w]];
        for i in 0..3 {
            let j = (i + 1) % 3;
            for k in 0..w {
                let alpha = r[i][k] ^ r[j][k];
                z[i][k] = (x.parts[i][k] & y.parts[i][k])
                    ^ (x.parts[i][k] & y.parts[j][k])
                    ^ (x.parts[j][k] & y.parts[i][k])
                    ^ alpha;
            }
        }
        // Bits beyond the last lane are zero in value; keep them zero in
        // every share too.
        if !x.lanes.is_multiple_of(64) {
            let mask = (1u64 << (x.lanes % 64)) - 1;
            for share in z.iter_mut() {
                share[w - 1] &= mask;
            }
        }
        if let Some(Tamper::FlipAnd { party, call, lane }) = self.tamper {
            if call == self.counter && lane < x.lanes {
                z[party][lane / 64] ^= 1 << (lane % 64);
            }
        }
        self.and_gates += x.lanes as u64;
        self.rounds += 1;
        self.sent_bits += 3 * x.lanes as u64;
        let out = Bits {
            lanes: x.lanes,
            parts: z,
        };
        if let Some(log) = self.log.as_mut() {
            log.push((
                x.clone(),
                y.clone(),
                out.clone(),
                Bits {
                    lanes: x.lanes,
                    parts: r,
                },
            ));
        }
        out
    }

    /// Operator `me`'s AND: its share of the product from its own two
    /// shares and a share of zero, sent to the previous operator; the next
    /// operator's share received.
    fn and_as_party(&mut self, me: usize, x: &Bits, y: &Bits, w: usize) -> Bits {
        let j = (me + 1) % 3;
        let (ri, rj) = (self.prf(me, w), self.prf(j, w));
        let mut zi: Vec<u64> = (0..w)
            .map(|k| {
                (x.parts[me][k] & y.parts[me][k])
                    ^ (x.parts[me][k] & y.parts[j][k])
                    ^ (x.parts[j][k] & y.parts[me][k])
                    ^ ri[k]
                    ^ rj[k]
            })
            .collect();
        if !x.lanes.is_multiple_of(64) {
            zi[w - 1] &= (1u64 << (x.lanes % 64)) - 1;
        }
        if let Some(Tamper::FlipAnd { party, call, lane }) = self.tamper {
            if party == me && call == self.counter && lane < x.lanes {
                zi[lane / 64] ^= 1 << (lane % 64);
            }
        }
        let got = self.exchange(to_bytes(&zi));
        let mut parts: [Vec<u64>; 3] = [alloc::vec![0; w], alloc::vec![0; w], alloc::vec![0; w]];
        parts[j] = from_bytes(&got, w);
        parts[me] = zi;
        self.and_gates += x.lanes as u64;
        self.rounds += 1;
        self.sent_bits += 3 * x.lanes as u64;
        let out = Bits {
            lanes: x.lanes,
            parts,
        };
        if let Some(log) = self.log.as_mut() {
            let mut r: [Vec<u64>; 3] = [alloc::vec![0; w], alloc::vec![0; w], alloc::vec![0; w]];
            r[me] = ri;
            r[j] = rj;
            log.push((
                x.clone(),
                y.clone(),
                out.clone(),
                Bits {
                    lanes: x.lanes,
                    parts: r,
                },
            ));
        }
        out
    }

    /// Products over the ring Z/2⁶⁴ ([`super::arith`]): `local(i)` is party
    /// `i`'s summand of a three-way additive sharing, computed from its own
    /// two shares. Each party adds its share of zero
    /// (`F(kᵢ) − F(kᵢ₊₁)`, which sum to zero) and sends the result to party
    /// `i − 1`, as an AND does. Returns the replicated shares (only this
    /// operator's two are filled in operator mode). Not recorded for
    /// [`super::malicious`]: the ring layer has its own checks.
    pub fn reshare_ring(
        &mut self,
        lanes: usize,
        local: &dyn Fn(usize) -> Vec<u64>,
    ) -> [Vec<u64>; 3] {
        self.counter += 1;
        self.rounds += 1;
        self.sent_bits += 3 * 64 * lanes as u64;
        let bad = match self.tamper {
            Some(Tamper::RingAdd {
                party,
                call,
                lane,
                delta,
            }) if call == self.counter && lane < lanes => Some((party, lane, delta)),
            _ => None,
        };
        let mask = |i: usize, z: Vec<u64>, r: &[u64], r1: &[u64]| -> Vec<u64> {
            let mut out: Vec<u64> = z
                .iter()
                .zip(r)
                .zip(r1)
                .map(|((v, a), b)| v.wrapping_add(*a).wrapping_sub(*b))
                .collect();
            if let Some((party, lane, delta)) = bad {
                if party == i {
                    out[lane] = out[lane].wrapping_add(delta);
                }
            }
            out
        };
        match self.me() {
            None => {
                let r = [self.prf(0, lanes), self.prf(1, lanes), self.prf(2, lanes)];
                core::array::from_fn(|i| mask(i, local(i), &r[i], &r[(i + 1) % 3]))
            }
            Some(me) => {
                let j = (me + 1) % 3;
                let (ri, rj) = (self.prf(me, lanes), self.prf(j, lanes));
                let zi = mask(me, local(me), &ri, &rj);
                let got = self.exchange(to_bytes(&zi));
                let mut parts: [Vec<u64>; 3] = [
                    alloc::vec![0; lanes],
                    alloc::vec![0; lanes],
                    alloc::vec![0; lanes],
                ];
                parts[j] = from_bytes(&got, lanes);
                parts[me] = zi;
                parts
            }
        }
    }

    /// Random shared ring values, free (as [`Engine::random`]: share `j`
    /// from key `j`).
    pub fn random_ring(&mut self, lanes: usize) -> [Vec<u64>; 3] {
        self.random(64 * lanes).parts
    }

    /// Open ring values: operator `i` sends share `i + 1` to operator
    /// `i − 1` and receives share `i + 2`, as [`Engine::open`].
    pub fn open_ring(&mut self, parts: &[Vec<u64>; 3]) -> Vec<u64> {
        let lanes = parts[0].len();
        self.rounds += 1;
        self.sent_bits += 3 * 64 * lanes as u64;
        let sum = |a: &[u64], b: &[u64], c: &[u64]| -> Vec<u64> {
            a.iter()
                .zip(b)
                .zip(c)
                .map(|((x, y), z)| x.wrapping_add(*y).wrapping_add(*z))
                .collect()
        };
        match self.me() {
            None => sum(&parts[0], &parts[1], &parts[2]),
            Some(me) => {
                let j = (me + 1) % 3;
                let got = self.exchange(to_bytes(&parts[j]));
                sum(&parts[me], &parts[j], &from_bytes(&got, lanes))
            }
        }
    }

    /// OR of every lane: `¬(¬x ∧ ¬y)`.
    pub fn or(&mut self, x: &Bits, y: &Bits) -> Bits {
        self.and(&x.not(), &y.not()).not()
    }
}

/// AND of each pair `(x[k], y[k])`, all in one round.
pub fn and_all(e: &mut Engine, x: &[Bits], y: &[Bits]) -> Vec<Bits> {
    let lanes = x[0].lanes;
    let big = e.and(
        &Bits::concat(&x.iter().collect::<Vec<_>>()),
        &Bits::concat(&y.iter().collect::<Vec<_>>()),
    );
    (0..x.len()).map(|k| big.slice(k * lanes, lanes)).collect()
}

/// Unsigned integers in lanes, as bit planes, least significant first.
#[derive(Debug, Clone)]
pub struct Int {
    pub planes: Vec<Bits>,
}

impl Int {
    pub fn lanes(&self) -> usize {
        self.planes[0].lanes
    }

    pub fn width(&self) -> usize {
        self.planes.len()
    }

    pub fn from_bit(b: Bits) -> Int {
        Int {
            planes: alloc::vec![b],
        }
    }

    /// A public constant in every lane.
    pub fn constant(lanes: usize, value: u64, width: usize) -> Int {
        Int {
            planes: (0..width)
                .map(|t| Bits::constant(lanes, value >> t & 1 == 1))
                .collect(),
        }
    }

    /// A public constant per lane.
    pub fn constant_lanes(values: &[u64], width: usize) -> Int {
        let lanes = values.len();
        Int {
            planes: (0..width)
                .map(|t| {
                    let mut b = Bits::zero(lanes);
                    for (l, v) in values.iter().enumerate() {
                        set(&mut b.parts[0], l, v >> t & 1 == 1);
                    }
                    b
                })
                .collect(),
        }
    }

    /// Zero-extended (or truncated) to `width` planes.
    pub fn resized(&self, width: usize) -> Int {
        let lanes = self.lanes();
        let mut planes: Vec<Bits> = self.planes.iter().take(width).cloned().collect();
        planes.resize(width, Bits::zero(lanes));
        Int { planes }
    }

    /// Multiplied by `2^k` (free: the planes move up).
    pub fn shifted(&self, k: usize) -> Int {
        let lanes = self.lanes();
        let mut planes = alloc::vec![Bits::zero(lanes); k];
        planes.extend(self.planes.iter().cloned());
        Int { planes }
    }

    pub fn gather(&self, idx: &[usize]) -> Int {
        Int {
            planes: self.planes.iter().map(|p| p.gather(idx)).collect(),
        }
    }

    pub fn concat(parts: &[&Int]) -> Int {
        let width = parts[0].width();
        Int {
            planes: (0..width)
                .map(|t| Bits::concat(&parts.iter().map(|p| &p.planes[t]).collect::<Vec<_>>()))
                .collect(),
        }
    }

    pub fn slice(&self, from: usize, lanes: usize) -> Int {
        Int {
            planes: self.planes.iter().map(|p| p.slice(from, lanes)).collect(),
        }
    }

    /// Open every lane; all planes in one round.
    pub fn reveal(&self, e: &mut Engine) -> Vec<u64> {
        let lanes = self.lanes();
        let all = e.open(&Bits::concat(&self.planes.iter().collect::<Vec<_>>()));
        (0..lanes)
            .map(|l| {
                (0..self.width())
                    .map(|t| (all[t * lanes + l] as u64) << t)
                    .sum()
            })
            .collect()
    }
}

/// Bits needed for `v`.
pub fn bits_for(v: u64) -> usize {
    (64 - v.leading_zeros()) as usize
}

/// `a + b + carry_in`, `width` planes, plus the final carry as one more
/// plane if `keep_carry`. Kogge–Stone: the generate bits in one round, then
/// ⌈log₂ width⌉ rounds of prefix combination
/// (`G ← G ⊕ (P ∧ G′)`, `P ← P ∧ P′`; with `P = a ⊕ b` a span that
/// propagates can't also generate, so XOR is OR).
pub fn add(
    e: &mut Engine,
    a: &Int,
    b: &Int,
    width: usize,
    carry_in: bool,
    keep_carry: bool,
) -> Int {
    let (a, b) = (a.resized(width), b.resized(width));
    let lanes = a.lanes();
    let p: Vec<Bits> = (0..width).map(|t| a.planes[t].xor(&b.planes[t])).collect();
    // Prefix carries needed: out of bits 0..need.
    let need = if keep_carry { width } else { width - 1 };
    let mut g: Vec<Bits> = if need > 0 {
        and_all(e, &a.planes[..need], &b.planes[..need])
    } else {
        Vec::new()
    };
    if carry_in && need > 0 {
        // Carry out of bit 0 with a carry in: a₀ ∨ b₀ = g₀ ⊕ p₀.
        g[0] = g[0].xor(&p[0]);
    }
    let mut pp: Vec<Bits> = p[..need].to_vec();
    let mut d = 1;
    while d < need {
        let idx: Vec<usize> = (d..need).collect();
        let last = 2 * d >= need;
        let (mut xs, mut ys) = (Vec::new(), Vec::new());
        for &i in &idx {
            xs.push(pp[i].clone());
            ys.push(g[i - d].clone());
        }
        if !last {
            for &i in &idx {
                xs.push(pp[i].clone());
                ys.push(pp[i - d].clone());
            }
        }
        let r = and_all(e, &xs, &ys);
        let n = idx.len();
        let mut ng = g.clone();
        for (k, &i) in idx.iter().enumerate() {
            ng[i] = g[i].xor(&r[k]);
        }
        if !last {
            let mut np = pp.clone();
            for (k, &i) in idx.iter().enumerate() {
                np[i] = r[n + k].clone();
            }
            pp = np;
        }
        g = ng;
        d *= 2;
    }
    let mut planes = Vec::with_capacity(width + 1);
    for t in 0..width {
        let c = if t == 0 {
            Bits::constant(lanes, carry_in)
        } else {
            g[t - 1].clone()
        };
        planes.push(p[t].xor(&c));
    }
    if keep_carry {
        planes.push(g[width - 1].clone());
    }
    Int { planes }
}

/// The sum of every bit in `columns` (column `k` weighs `2^k`), mod
/// `2^width`. A carry-save (Wallace) tree turns each three bits of a column
/// into a sum bit and a carry bit with one AND, all columns in one round,
/// until no column holds more than two bits; then one fast addition.
pub fn compress(e: &mut Engine, lanes: usize, mut columns: Vec<Vec<Bits>>, width: usize) -> Int {
    columns.resize(width, Vec::new());
    columns.truncate(width);
    while columns.iter().any(|c| c.len() > 2) {
        let mut next: Vec<Vec<Bits>> = alloc::vec![Vec::new(); width];
        let (mut xs, mut ys, mut carry_of) = (Vec::new(), Vec::new(), Vec::new());
        for (k, col) in columns.into_iter().enumerate() {
            if col.len() <= 2 {
                next[k].extend(col);
                continue;
            }
            let triples = col.len() / 3;
            let mut it = col.into_iter();
            for _ in 0..triples {
                let (x, y, z) = (it.next().unwrap(), it.next().unwrap(), it.next().unwrap());
                next[k].push(x.xor(&y).xor(&z));
                // carry = maj(x, y, z) = ((x ⊕ z) ∧ (y ⊕ z)) ⊕ z
                xs.push(x.xor(&z));
                ys.push(y.xor(&z));
                carry_of.push((k, z));
            }
            next[k].extend(it);
        }
        let r = and_all(e, &xs, &ys);
        for (m, (k, z)) in r.into_iter().zip(carry_of) {
            if k + 1 < width {
                next[k + 1].push(m.xor(&z));
            }
        }
        columns = next;
    }
    let pick = |n: usize| Int {
        planes: columns
            .iter()
            .map(|c| c.get(n).cloned().unwrap_or_else(|| Bits::zero(lanes)))
            .collect(),
    };
    let x = pick(0);
    if columns.iter().all(|c| c.len() <= 1) {
        return x;
    }
    add(e, &x, &pick(1), width, false, false)
}

/// Multiply by a public constant, `width` planes: the shifted copies summed
/// in one carry-save tree (a power of two costs nothing).
pub fn mul_const(e: &mut Engine, a: &Int, k: u64, width: usize) -> Int {
    mul_const_lanes(e, a, &alloc::vec![k; a.lanes()], width)
}

/// Multiply each lane by its own public constant. A shared bit ANDed with
/// a public bit is local, so lanes with different constants share rounds.
pub fn mul_const_lanes(e: &mut Engine, a: &Int, ks: &[u64], width: usize) -> Int {
    let lanes = a.lanes();
    let mut columns: Vec<Vec<Bits>> = alloc::vec![Vec::new(); width];
    for t in 0..64 {
        let mask: Vec<bool> = ks.iter().map(|k| k >> t & 1 == 1).collect();
        if !mask.iter().any(|&m| m) {
            continue;
        }
        let all = mask.iter().all(|&m| m);
        for (s, plane) in a.planes.iter().enumerate() {
            if t + s < width {
                columns[t + s].push(if all {
                    plane.clone()
                } else {
                    plane.and_public(&mask)
                });
            }
        }
    }
    compress(e, lanes, columns, width)
}

/// Count of set bits across `bits` (each `lanes` wide), per lane.
pub fn popcount(e: &mut Engine, bits: &[Bits]) -> Int {
    compress(
        e,
        bits[0].lanes,
        alloc::vec![bits.to_vec()],
        bits_for(bits.len() as u64),
    )
}

/// `a − b` in `width` bits, two's complement.
pub fn sub(e: &mut Engine, a: &Int, b: &Int, width: usize) -> Int {
    let not_b = Int {
        planes: b.resized(width).planes.iter().map(|p| p.not()).collect(),
    };
    add(e, a, &not_b, width, true, false)
}

/// `a · b` of two shared values, truncated to `width` bits: every partial
/// product in one round, then one carry-save tree.
pub fn mul(e: &mut Engine, a: &Int, b: &Int, width: usize) -> Int {
    let (mut xs, mut ys, mut at) = (Vec::new(), Vec::new(), Vec::new());
    for (s, ap) in a.planes.iter().enumerate() {
        for (t, bp) in b.planes.iter().enumerate() {
            if s + t < width {
                xs.push(ap.clone());
                ys.push(bp.clone());
                at.push(s + t);
            }
        }
    }
    let mut columns: Vec<Vec<Bits>> = alloc::vec![Vec::new(); width];
    if !xs.is_empty() {
        for (pp, k) in and_all(e, &xs, &ys).into_iter().zip(at) {
            columns[k].push(pp);
        }
    }
    compress(e, a.lanes(), columns, width)
}

/// `Σ bits[k] · weights[k]` for public weights, in one carry-save tree.
pub fn weighted_sum(e: &mut Engine, bits: &[Bits], weights: &[u64], width: usize) -> Int {
    let mut columns: Vec<Vec<Bits>> = alloc::vec![Vec::new(); width];
    for (b, &w) in bits.iter().zip(weights) {
        for (t, col) in columns.iter_mut().enumerate() {
            if w >> t & 1 == 1 {
                col.push(b.clone());
            }
        }
    }
    compress(e, bits[0].lanes, columns, width)
}

/// `a > b` for unsigned values below `2^(width − 1)`: the sign of `b − a`
/// computed in `width` bits.
pub fn greater(e: &mut Engine, a: &Int, b: &Int, width: usize) -> Bits {
    let not_a = Int {
        planes: a.resized(width).planes.iter().map(|p| p.not()).collect(),
    };
    let diff = add(e, b, &not_a, width, true, false);
    diff.planes[width - 1].clone()
}

/// `a ≥ k` for a public `k`, with `a` and `k` below `2^(width − 1)`.
pub fn at_least(e: &mut Engine, a: &Int, k: u64, width: usize) -> Bits {
    at_least_lanes(e, a, &alloc::vec![k; a.lanes()], width)
}

/// `a ≥ ks[lane]` per lane, for public `ks`.
pub fn at_least_lanes(e: &mut Engine, a: &Int, ks: &[u64], width: usize) -> Bits {
    // a ≥ k ⇔ ¬(k > a)
    greater(e, &Int::constant_lanes(ks, width), a, width).not()
}

#[cfg(test)]
mod tests {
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

    #[test]
    fn gates_compute_on_shares() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(1);
        let mut e = Engine::new([1; 32]);
        let x: Vec<bool> = (0..200).map(|_| rng.gen()).collect();
        let y: Vec<bool> = (0..200).map(|_| rng.gen()).collect();
        let (sx, sy) = (Bits::share(&x, &mut rng), Bits::share(&y, &mut rng));
        let and = e.and(&sx, &sy).reveal(&mut e);
        let or = e.or(&sx, &sy).reveal(&mut e);
        for l in 0..200 {
            assert_eq!(and[l], x[l] & y[l]);
            assert_eq!(or[l], x[l] | y[l]);
        }
        assert_eq!(
            sx.xor(&sy).reveal(&mut e),
            x.iter().zip(&y).map(|(a, b)| a ^ b).collect::<Vec<_>>()
        );
        assert_eq!(
            sx.not().reveal(&mut e),
            x.iter().map(|a| !a).collect::<Vec<_>>()
        );
        // One party's two shares look random: they don't equal the data.
        assert_ne!(sx.parts[0], sx.parts[1]);
    }

    #[test]
    fn integer_gadgets_compute_on_shares() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(2);
        let mut e = Engine::new([2; 32]);
        let a: Vec<u64> = (0..100).map(|_| rng.gen_range(0..5000)).collect();
        let b: Vec<u64> = (0..100).map(|_| rng.gen_range(0..5000)).collect();
        let (sa, sb) = (share_int(&a, 13, &mut rng), share_int(&b, 13, &mut rng));
        let sum = add(&mut e, &sa, &sb, 14, false, false).reveal(&mut e);
        let prod = mul_const(&mut e, &sa, 200, 21).reveal(&mut e);
        let gt = greater(&mut e, &sa, &sb, 14).reveal(&mut e);
        let ge = at_least(&mut e, &sa, 2500, 14).reveal(&mut e);
        let prod2 = mul(&mut e, &sa, &sb, 26).reveal(&mut e);
        let diff = sub(&mut e, &sa, &sb, 14).reveal(&mut e);
        let bit_a = Bits::share(&a.iter().map(|v| v & 1 == 1).collect::<Vec<_>>(), &mut rng);
        let bit_b = Bits::share(&b.iter().map(|v| v & 2 == 2).collect::<Vec<_>>(), &mut rng);
        let ws = weighted_sum(&mut e, &[bit_a, bit_b], &[45, 20], 8).reveal(&mut e);
        let ks: Vec<u64> = (0..100).map(|l| [3u64, 1741, 200, 0][l % 4]).collect();
        let per_lane = mul_const_lanes(&mut e, &sa, &ks, 26).reveal(&mut e);
        let ge_lanes = at_least_lanes(&mut e, &sa, &ks, 14).reveal(&mut e);
        let sum_c = add(&mut e, &sa, &sb, 14, true, true).reveal(&mut e);
        for l in 0..100 {
            assert_eq!(sum[l], a[l] + b[l]);
            assert_eq!(prod[l], a[l] * 200);
            assert_eq!(gt[l], a[l] > b[l], "{} > {}", a[l], b[l]);
            assert_eq!(ge[l], a[l] >= 2500);
            assert_eq!(prod2[l], a[l] * b[l]);
            assert_eq!(
                diff[l],
                (a[l] as i64 - b[l] as i64).rem_euclid(1 << 14) as u64
            );
            assert_eq!(ws[l], 45 * (a[l] & 1) + 20 * ((b[l] >> 1) & 1));
            assert_eq!(per_lane[l], a[l] * ks[l]);
            assert_eq!(ge_lanes[l], a[l] >= ks[l]);
            assert_eq!(sum_c[l], a[l] + b[l] + 1);
        }
        // Bit counts over 37 inputs (an odd number).
        let inputs: Vec<Vec<bool>> = (0..37)
            .map(|_| (0..50).map(|_| rng.gen()).collect())
            .collect();
        let shared: Vec<Bits> = inputs.iter().map(|v| Bits::share(v, &mut rng)).collect();
        let counts = popcount(&mut e, &shared).reveal(&mut e);
        for l in 0..50 {
            assert_eq!(counts[l], inputs.iter().filter(|v| v[l]).count() as u64);
        }
    }
}

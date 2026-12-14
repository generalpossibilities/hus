//! LowMC (Albrecht, Rechberger, Schneider, Tiessen, Zohner 2015): a block
//! cipher designed for few AND gates.
//!
//! Each round applies `m` 3-bit S-boxes to the first `3m` state bits (the
//! rest pass through), a random invertible linear layer, a round constant
//! and a round key that is a linear function of the key. Only the S-boxes
//! cost AND gates on shares: 3 per S-box per round.
//!
//! **The matrices and constants here are generated from a public seed with
//! SHA-256** (nothing up the sleeve, like the reference's Grain LFSR, but not
//! the same numbers), and **the round count is a parameter**. Before any
//! production use the round count must come from the designers' script
//! (`determine_rounds.py` in github.com/LowMC/lowmc) for the data each key
//! encrypts, and recent cryptanalysis of low-data instances must be checked.
//! The AND-gate cost doesn't depend on the matrices, so measurements made
//! with these instances hold.

use alloc::vec::Vec;
use sha2::{Digest, Sha256};

/// A bit vector of `n` bits in u64 words.
pub type BitVec = Vec<u64>;

fn bit(v: &[u64], i: usize) -> bool {
    v[i / 64] >> (i % 64) & 1 == 1
}

fn flip(v: &mut [u64], i: usize) {
    v[i / 64] ^= 1 << (i % 64);
}

/// Matrix as rows of bit vectors; `apply` multiplies by a column vector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Matrix {
    pub rows: Vec<BitVec>,
    pub cols: usize,
}

impl Matrix {
    pub fn apply(&self, v: &[u64]) -> BitVec {
        let mut out = alloc::vec![0u64; self.rows.len().div_ceil(64)];
        for (i, row) in self.rows.iter().enumerate() {
            let parity = row
                .iter()
                .zip(v)
                .map(|(a, b)| (a & b).count_ones())
                .sum::<u32>()
                & 1;
            if parity == 1 {
                flip(&mut out, i);
            }
        }
        out
    }

    /// Rank over GF(2).
    pub fn rank(&self) -> usize {
        let mut rows = self.rows.clone();
        let mut rank = 0;
        for c in 0..self.cols {
            if let Some(p) = (rank..rows.len()).find(|&r| bit(&rows[r], c)) {
                rows.swap(rank, p);
                let pivot = rows[rank].clone();
                for (r, row) in rows.iter_mut().enumerate() {
                    if r != rank && bit(row, c) {
                        for (a, b) in row.iter_mut().zip(&pivot) {
                            *a ^= b;
                        }
                    }
                }
                rank += 1;
            }
        }
        rank
    }
}

/// One LowMC instance.
#[derive(Debug, Clone)]
pub struct LowMc {
    pub n: usize,
    pub k: usize,
    pub m: usize,
    pub rounds: usize,
    /// Linear layers, one per round.
    pub linear: Vec<Matrix>,
    /// Round-key matrices, `rounds + 1` (the first whitens the input).
    pub key: Vec<Matrix>,
    /// Round constants.
    pub constants: Vec<BitVec>,
}

struct Drbg {
    seed: [u8; 32],
    counter: u64,
    buf: Vec<u8>,
}

impl Drbg {
    fn bit(&mut self) -> bool {
        if self.buf.is_empty() {
            let mut h = Sha256::new();
            h.update(b"HUS-LOWMC-INSTANCE-v1");
            h.update(self.seed);
            h.update(self.counter.to_le_bytes());
            self.counter += 1;
            self.buf = h
                .finalize()
                .iter()
                .flat_map(|b| (0..8).map(move |i| b >> i & 1))
                .collect();
        }
        self.buf.pop().unwrap() == 1
    }

    fn vec(&mut self, n: usize) -> BitVec {
        let mut v = alloc::vec![0u64; n.div_ceil(64)];
        for i in 0..n {
            if self.bit() {
                flip(&mut v, i);
            }
        }
        v
    }

    /// A random `rows × cols` matrix of full rank.
    fn matrix(&mut self, rows: usize, cols: usize) -> Matrix {
        loop {
            let m = Matrix {
                rows: (0..rows).map(|_| self.vec(cols)).collect(),
                cols,
            };
            if m.rank() == rows.min(cols) {
                return m;
            }
        }
    }
}

impl LowMc {
    /// The instance for block size `n`, key size `k`, `m` S-boxes and
    /// `rounds` rounds, generated from `seed`.
    pub fn new(n: usize, k: usize, m: usize, rounds: usize, seed: [u8; 32]) -> Self {
        assert!(3 * m <= n);
        let mut g = Drbg {
            seed,
            counter: 0,
            buf: Vec::new(),
        };
        let linear = (0..rounds).map(|_| g.matrix(n, n)).collect();
        let key = (0..=rounds).map(|_| g.matrix(n, k)).collect();
        let constants = (0..rounds).map(|_| g.vec(n)).collect();
        LowMc {
            n,
            k,
            m,
            rounds,
            linear,
            key,
            constants,
        }
    }

    /// The prototype instance: 128-bit block and key, 10 S-boxes.
    pub fn prototype(rounds: usize) -> Self {
        LowMc::new(128, 128, 10, rounds, [0x48; 32])
    }

    /// AND gates per block on shares.
    pub fn and_gates_per_block(&self) -> usize {
        3 * self.m * self.rounds
    }

    pub fn encrypt(&self, key: &[u64], block: &[u64]) -> BitVec {
        let mut s: BitVec = block
            .iter()
            .zip(self.key[0].apply(key))
            .map(|(a, b)| a ^ b)
            .collect();
        for r in 0..self.rounds {
            for j in 0..self.m {
                let (a, b, c) = (bit(&s, 3 * j), bit(&s, 3 * j + 1), bit(&s, 3 * j + 2));
                let out = [a ^ (b & c), a ^ b ^ (a & c), a ^ b ^ c ^ (a & b)];
                for (t, &o) in out.iter().enumerate() {
                    if o != bit(&s, 3 * j + t) {
                        flip(&mut s, 3 * j + t);
                    }
                }
            }
            s = self.linear[r].apply(&s);
            let rk = self.key[r + 1].apply(key);
            for ((x, c), k) in s.iter_mut().zip(&self.constants[r]).zip(&rk) {
                *x ^= c ^ k;
            }
        }
        s
    }

    /// Counter mode over bytes (block size 128 bits).
    pub fn ctr(&self, key: &[u8; 16], nonce: &[u8; 12], data: &[u8]) -> Vec<u8> {
        assert_eq!((self.n, self.k), (128, 128));
        let key = bytes_to_bits(key);
        data.chunks(16)
            .enumerate()
            .flat_map(|(b, chunk)| {
                let ks = bits_to_bytes(
                    &self.encrypt(&key, &bytes_to_bits(&super::ctr_block(nonce, b as u32))),
                );
                chunk
                    .iter()
                    .zip(ks)
                    .map(|(d, k)| d ^ k)
                    .collect::<Vec<u8>>()
            })
            .collect()
    }
}

/// Bit `8i + j` is bit `j` of byte `i`.
pub fn bytes_to_bits(b: &[u8; 16]) -> BitVec {
    alloc::vec![
        u64::from_le_bytes(b[..8].try_into().unwrap()),
        u64::from_le_bytes(b[8..].try_into().unwrap())
    ]
}

pub fn bits_to_bytes(v: &[u64]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&v[0].to_le_bytes());
    out[8..].copy_from_slice(&v[1].to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn instances_are_well_formed_and_deterministic() {
        let a = LowMc::prototype(4);
        assert!(a.linear.iter().all(|m| m.rank() == 128));
        assert!(a.key.iter().all(|m| m.rank() == 128));
        let b = LowMc::prototype(4);
        assert_eq!(a.linear, b.linear);
        assert_eq!(a.and_gates_per_block(), 120);
    }

    #[test]
    fn counter_mode_round_trips_and_depends_on_the_key() {
        let c = LowMc::prototype(4);
        let data: Vec<u8> = (0..70u8).collect();
        let enc = c.ctr(&[1; 16], &[2; 12], &data);
        assert_eq!(c.ctr(&[1; 16], &[2; 12], &enc), data);
        assert_ne!(c.ctr(&[3; 16], &[2; 12], &data), enc);
    }
}

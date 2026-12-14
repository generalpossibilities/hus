//! Saber CPA public-key encryption, FireSaber parameters
//! (n = 256, l = 4, q = 2¹³, p = 2¹⁰, T = 2⁶, μ = 6).

use alloc::vec::Vec;
use sha3::digest::{ExtendableOutput, Update, XofReader};

pub const N: usize = 256;
pub const L: usize = 4;
pub const EQ: u32 = 13;
pub const EP: u32 = 10;
pub const ET: u32 = 6;
/// Secret coefficients are centred binomial with parameter μ = 6.
pub const MU: usize = 6;

const QM: u16 = (1 << EQ) - 1;
const PM: u16 = (1 << EP) - 1;
const H1: u16 = 1 << (EQ - EP - 1);
pub const H2: u16 = (1 << (EP - 2)) - (1 << (EP - ET - 1)) + (1 << (EQ - EP - 1));

pub type Poly = [u16; N];
pub type PolyVec = [Poly; L];
pub type Matrix = [[Poly; L]; L];

/// Negacyclic product in Z[x]/(xⁿ + 1), mod 2¹⁶ (callers mask).
pub fn poly_mul(a: &Poly, b: &Poly) -> Poly {
    let mut c = [0u16; N];
    for i in 0..N {
        if a[i] == 0 {
            continue;
        }
        for j in 0..N {
            let p = a[i].wrapping_mul(b[j]);
            let k = i + j;
            if k < N {
                c[k] = c[k].wrapping_add(p);
            } else {
                c[k - N] = c[k - N].wrapping_sub(p);
            }
        }
    }
    c
}

fn add_into(acc: &mut Poly, x: &Poly) {
    for (a, b) in acc.iter_mut().zip(x) {
        *a = a.wrapping_add(*b);
    }
}

fn shake(domain: &[u8], seed: &[u8; 32]) -> impl XofReader {
    let mut h = sha3::Shake128::default();
    h.update(b"HUS-SABER-v1/");
    h.update(domain);
    h.update(seed);
    h.finalize_xof()
}

/// The public matrix A from its seed.
pub fn gen_matrix(seed: &[u8; 32]) -> Matrix {
    let mut r = shake(b"A", seed);
    let mut a = [[[0u16; N]; L]; L];
    for row in a.iter_mut() {
        for poly in row.iter_mut() {
            for c in poly.iter_mut() {
                let mut b = [0u8; 2];
                r.read(&mut b);
                *c = u16::from_le_bytes(b) & QM;
            }
        }
    }
    a
}

/// A vector of centred binomial polynomials with parameter `mu` (each
/// coefficient the difference of two sums of `mu / 2` bits), mod 2¹³.
pub fn binomial(seed: &[u8; 32], domain: &[u8], mu: usize) -> PolyVec {
    let mut r = shake(domain, seed);
    let mut v = [[0u16; N]; L];
    let mut byte = [0u8; 1];
    let (mut bits, mut have) = (0u8, 0u32);
    let mut bit = |r: &mut dyn XofReader| -> u16 {
        if have == 0 {
            r.read(&mut byte);
            bits = byte[0];
            have = 8;
        }
        let b = bits & 1;
        bits >>= 1;
        have -= 1;
        b as u16
    };
    for poly in v.iter_mut() {
        for c in poly.iter_mut() {
            let mut x = 0u16;
            let mut y = 0u16;
            for _ in 0..mu / 2 {
                x += bit(&mut r);
            }
            for _ in 0..mu / 2 {
                y += bit(&mut r);
            }
            *c = x.wrapping_sub(y) & QM;
        }
    }
    v
}

/// `Aᵀ s` (transpose) or `A s`, mod 2¹⁶.
pub fn mat_vec(a: &Matrix, s: &PolyVec, transpose: bool) -> PolyVec {
    let mut out = [[0u16; N]; L];
    for i in 0..L {
        for j in 0..L {
            let m = if transpose { &a[j][i] } else { &a[i][j] };
            add_into(&mut out[i], &poly_mul(m, &s[j]));
        }
    }
    out
}

/// `Σ b_j · s_j`, mod 2¹⁶.
pub fn inner(b: &PolyVec, s: &PolyVec) -> Poly {
    let mut out = [0u16; N];
    for j in 0..L {
        add_into(&mut out, &poly_mul(&b[j], &s[j]));
    }
    out
}

/// Round `A ᵀ s + h` from q to p: the public key's `b`.
pub fn round_to_p(x: &PolyVec) -> PolyVec {
    let mut out = *x;
    for poly in out.iter_mut() {
        for c in poly.iter_mut() {
            *c = (c.wrapping_add(H1) & QM) >> (EQ - EP);
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey {
    pub seed_a: [u8; 32],
    pub b: PolyVec,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ciphertext {
    /// In Z_T.
    pub cm: Poly,
    /// In Z_p.
    pub b_prime: PolyVec,
}

/// Bytes of a serialized ciphertext: 4 × 256 × 10 bits + 256 × 6 bits.
pub const CIPHERTEXT_BYTES: usize = L * N * EP as usize / 8 + N * ET as usize / 8;

/// A single-party key (for tests and as the reference the committee's
/// shared key must agree with).
pub fn keygen(seed_a: &[u8; 32], seed_s: &[u8; 32]) -> (PublicKey, PolyVec) {
    let s = binomial(seed_s, b"s", MU);
    let b = round_to_p(&mat_vec(&gen_matrix(seed_a), &s, true));
    (PublicKey { seed_a: *seed_a, b }, s)
}

/// Encrypt 32 bytes (bit `8i + j` is coefficient `8i + j`) with fresh `coins`.
pub fn encrypt(pk: &PublicKey, m: &[u8; 32], coins: &[u8; 32]) -> Ciphertext {
    let a = gen_matrix(&pk.seed_a);
    let s1 = binomial(coins, b"s'", MU);
    let b_prime = round_to_p(&mat_vec(&a, &s1, false));
    let s1p: PolyVec = s1.map(|p| p.map(|c| c & PM));
    let v1 = inner(&pk.b, &s1p);
    let mut cm = [0u16; N];
    for i in 0..N {
        let bit = (m[i / 8] >> (i % 8) & 1) as u16;
        let x = v1[i].wrapping_add(H1).wrapping_sub(bit << (EP - 1)) & PM;
        cm[i] = x >> (EP - ET);
    }
    Ciphertext { cm, b_prime }
}

/// The value whose top bit (of 10) is message bit `i`: `v − 2^{p−T} c_m + h2`
/// before reduction, from `v = b'ᵀ (s mod p)`.
pub fn pre_round(v: &Poly, ct: &Ciphertext) -> Poly {
    core::array::from_fn(|i| v[i].wrapping_sub(ct.cm[i] << (EP - ET)).wrapping_add(H2) & PM)
}

pub fn decrypt(s: &PolyVec, ct: &Ciphertext) -> [u8; 32] {
    let sp: PolyVec = s.map(|p| p.map(|c| c & PM));
    let x = pre_round(&inner(&ct.b_prime, &sp), ct);
    let mut m = [0u8; 32];
    for i in 0..N {
        m[i / 8] |= ((x[i] >> (EP - 1)) as u8 & 1) << (i % 8);
    }
    m
}

impl PublicKey {
    /// `seed_a ‖ b` (coefficients little-endian u16), as published (`pk.bin`).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.seed_a.to_vec();
        for c in self.b.iter().flatten() {
            out.extend_from_slice(&c.to_le_bytes());
        }
        out
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() != 32 + 2 * L * N {
            return None;
        }
        let c = |k: usize| u16::from_le_bytes([b[32 + 2 * k], b[33 + 2 * k]]);
        Some(PublicKey {
            seed_a: b[..32].try_into().unwrap(),
            b: core::array::from_fn(|i| core::array::from_fn(|j| c(i * N + j))),
        })
    }
}

impl Ciphertext {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bits: Vec<bool> = Vec::with_capacity(CIPHERTEXT_BYTES * 8);
        for poly in &self.b_prime {
            for &c in poly {
                bits.extend((0..EP).map(|t| c >> t & 1 == 1));
            }
        }
        for &c in &self.cm {
            bits.extend((0..ET).map(|t| c >> t & 1 == 1));
        }
        bits.chunks(8)
            .map(|c| c.iter().enumerate().map(|(i, &b)| (b as u8) << i).sum())
            .collect()
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() != CIPHERTEXT_BYTES {
            return None;
        }
        let bit = |k: usize| (b[k / 8] >> (k % 8) & 1) as u16;
        let mut k = 0;
        let mut take = |w: u32| -> u16 {
            let v = (0..w).map(|t| bit(k + t as usize) << t).sum();
            k += w as usize;
            v
        };
        let mut b_prime = [[0u16; N]; L];
        for poly in b_prime.iter_mut() {
            for c in poly.iter_mut() {
                *c = take(EP);
            }
        }
        let mut cm = [0u16; N];
        for c in cm.iter_mut() {
            *c = take(ET);
        }
        Some(Ciphertext { cm, b_prime })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_then_decrypt() {
        let (pk, s) = keygen(&[1; 32], &[2; 32]);
        for i in 0..20u8 {
            let m: [u8; 32] = core::array::from_fn(|k| (k as u8).wrapping_mul(37).wrapping_add(i));
            let ct = encrypt(&pk, &m, &[i; 32]);
            assert_eq!(decrypt(&s, &ct), m, "message {i}");
            assert_eq!(Ciphertext::from_bytes(&ct.to_bytes()).unwrap(), ct);
        }
        assert_eq!(CIPHERTEXT_BYTES, 1472);
    }

    #[test]
    fn another_key_does_not_decrypt() {
        let (pk, _) = keygen(&[1; 32], &[2; 32]);
        let (_, wrong) = keygen(&[1; 32], &[3; 32]);
        let m = [0x5a; 32];
        assert_ne!(decrypt(&wrong, &encrypt(&pk, &m, &[4; 32])), m);
    }

    #[test]
    fn secrets_are_small() {
        let s = binomial(&[9; 32], b"s", MU);
        for c in s.iter().flatten() {
            let v = ((*c as i32) << 19) >> 19; // sign-extend 13 bits
            assert!(v.abs() <= (MU / 2) as i32, "{v}");
        }
    }
}

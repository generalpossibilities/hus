//! FrodoPKE (plain learning with errors) with the FrodoKEM-1344 sizes:
//! n = 1344, n̄ = 8, q = 2¹⁶, B = 4 bits per entry, so one ciphertext
//! carries 64 × 4 = 256 bits.
//!
//! This is the hedge beside Saber: its matrix has **no ring or module
//! structure**, so attacks that exploit structure (such as the 2026
//! quantum algorithm for module-LWE) don't apply to it. Like Saber's, its
//! modulus is a power of two, so decryption on shares is a linear map plus
//! one rounding ([`crate::mpc::custody`]).
//!
//! **Not wire-compatible with FrodoKEM:**
//! - the matrix and the noise are expanded with SHAKE in our own way;
//! - the noise is centred binomial with η = 4 (σ = √2 ≈ 1.41), not
//!   FrodoKEM's table (σ = 1.4): the committee draws its secret jointly as
//!   bits, which a binomial allows and the table doesn't;
//! - there is no Fujisaki–Okamoto transform (a capsule is CPA encryption of
//!   a fresh random key, as with Saber).
//!
//! The dimensions, modulus and encoding are FrodoKEM-1344's.

use alloc::vec;
use alloc::vec::Vec;
use sha3::digest::{ExtendableOutput, Update, XofReader};

pub const N: usize = 1344;
pub const NBAR: usize = 8;
/// Bits per entry of the message matrix.
pub const B: u32 = 4;
/// Centred binomial parameter: each coefficient is (η bits) − (η bits).
pub const ETA: usize = 4;
/// Bytes of a public key: seed ‖ B (n × n̄, u16 little-endian).
pub const PUBLIC_KEY_BYTES: usize = 32 + 2 * N * NBAR;
/// Bytes of a ciphertext: B′ (n̄ × n) ‖ C (n̄ × n̄), u16 little-endian.
pub const CIPHERTEXT_BYTES: usize = 2 * (NBAR * N + NBAR * NBAR);

fn shake(domain: &[u8], seed: &[u8; 32], index: u16) -> impl XofReader {
    let mut h = sha3::Shake128::default();
    h.update(b"HUS-FRODO-v1/");
    h.update(domain);
    h.update(seed);
    h.update(&index.to_le_bytes());
    h.finalize_xof()
}

/// Row `i` of the public n × n matrix A.
pub fn row(seed_a: &[u8; 32], i: usize) -> Vec<u16> {
    let mut r = shake(b"A", seed_a, i as u16);
    let mut bytes = vec![0u8; 2 * N];
    r.read(&mut bytes);
    bytes
        .chunks_exact(2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
        .collect()
}

/// `count` centred binomial values (η = 4) mod 2¹⁶.
pub fn binomial(seed: &[u8; 32], domain: &[u8], count: usize) -> Vec<u16> {
    let mut r = shake(domain, seed, 0);
    let mut bytes = vec![0u8; count];
    r.read(&mut bytes);
    bytes
        .iter()
        .map(|&b| ((b & 0x0f).count_ones() as u16).wrapping_sub((b >> 4).count_ones() as u16))
        .collect()
}

/// `A·S + E` for S and E of n × n̄ (row-major), mod 2¹⁶.
pub fn a_times(seed_a: &[u8; 32], s: &[u16], e: &[u16]) -> Vec<u16> {
    let mut out = e.to_vec();
    for i in 0..N {
        let a = row(seed_a, i);
        let o = &mut out[i * NBAR..(i + 1) * NBAR];
        for (k, &aik) in a.iter().enumerate() {
            let sk = &s[k * NBAR..(k + 1) * NBAR];
            for j in 0..NBAR {
                o[j] = o[j].wrapping_add(aik.wrapping_mul(sk[j]));
            }
        }
    }
    out
}

/// `B′·S` (n̄ × n̄) for B′ of n̄ × n and S of n × n̄, mod 2¹⁶.
pub fn b_prime_times(b_prime: &[u16], s: &[u16]) -> [u16; NBAR * NBAR] {
    let mut out = [0u16; NBAR * NBAR];
    for i in 0..NBAR {
        for k in 0..N {
            let b = b_prime[i * N + k];
            for j in 0..NBAR {
                out[i * NBAR + j] = out[i * NBAR + j].wrapping_add(b.wrapping_mul(s[k * NBAR + j]));
            }
        }
    }
    out
}

/// The rounding constant added before reading an entry's top `B` bits.
pub const HALF: u16 = 1 << (16 - B - 1);

#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey {
    pub seed_a: [u8; 32],
    /// n × n̄, row-major.
    pub b: Vec<u16>,
}

impl core::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "frodo::PublicKey({:02x?}…)", &self.seed_a[..4])
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Ciphertext {
    /// n̄ × n, row-major.
    pub b_prime: Vec<u16>,
    /// n̄ × n̄.
    pub c: [u16; NBAR * NBAR],
}

impl core::fmt::Debug for Ciphertext {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "frodo::Ciphertext({:04x?}…)", &self.c[..2])
    }
}

/// A single-party key (for tests, and the reference the committee's shared
/// key must agree with). The secret S is n × n̄.
pub fn keygen(seed_a: &[u8; 32], seed_s: &[u8; 32]) -> (PublicKey, Vec<u16>) {
    let s = binomial(seed_s, b"S", N * NBAR);
    let e = binomial(seed_s, b"E", N * NBAR);
    (
        PublicKey {
            seed_a: *seed_a,
            b: a_times(seed_a, &s, &e),
        },
        s,
    )
}

/// Message bit `4k + t` is bit `12 + t` of entry `k`.
fn encode(m: &[u8; 32]) -> [u16; NBAR * NBAR] {
    core::array::from_fn(|k| {
        (0..B as usize)
            .map(|t| {
                let i = B as usize * k + t;
                ((m[i / 8] >> (i % 8) & 1) as u16) << (16 - B as usize + t)
            })
            .sum()
    })
}

/// Encrypt 32 bytes with fresh `coins`.
pub fn encrypt(pk: &PublicKey, m: &[u8; 32], coins: &[u8; 32]) -> Ciphertext {
    let s1 = binomial(coins, b"S'", NBAR * N);
    let e1 = binomial(coins, b"E'", NBAR * N);
    let e2 = binomial(coins, b"E''", NBAR * NBAR);
    // B′ = S′·A + E′, one row of A at a time.
    let mut b_prime = e1;
    for r in 0..N {
        let a = row(&pk.seed_a, r);
        for i in 0..NBAR {
            let s = s1[i * N + r];
            if s == 0 {
                continue;
            }
            let o = &mut b_prime[i * N..(i + 1) * N];
            for (k, &ark) in a.iter().enumerate() {
                o[k] = o[k].wrapping_add(s.wrapping_mul(ark));
            }
        }
    }
    // C = S′·B + E″ + encode(m).
    let mut c = encode(m);
    for i in 0..NBAR {
        for j in 0..NBAR {
            let mut v = e2[i * NBAR + j];
            for k in 0..N {
                v = v.wrapping_add(s1[i * N + k].wrapping_mul(pk.b[k * NBAR + j]));
            }
            c[i * NBAR + j] = c[i * NBAR + j].wrapping_add(v);
        }
    }
    Ciphertext { b_prime, c }
}

pub fn decrypt(s: &[u16], ct: &Ciphertext) -> [u8; 32] {
    let v = b_prime_times(&ct.b_prime, s);
    let mut m = [0u8; 32];
    for k in 0..NBAR * NBAR {
        let x = ct.c[k].wrapping_sub(v[k]).wrapping_add(HALF) >> (16 - B);
        for t in 0..B as usize {
            let i = B as usize * k + t;
            m[i / 8] |= ((x >> t) as u8 & 1) << (i % 8);
        }
    }
    m
}

fn u16s(b: &[u8]) -> Vec<u16> {
    b.chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect()
}

impl PublicKey {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.seed_a.to_vec();
        out.extend(self.b.iter().flat_map(|c| c.to_le_bytes()));
        out
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        (b.len() == PUBLIC_KEY_BYTES).then(|| PublicKey {
            seed_a: b[..32].try_into().unwrap(),
            b: u16s(&b[32..]),
        })
    }
}

impl Ciphertext {
    pub fn to_bytes(&self) -> Vec<u8> {
        self.b_prime
            .iter()
            .chain(self.c.iter())
            .flat_map(|c| c.to_le_bytes())
            .collect()
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() != CIPHERTEXT_BYTES {
            return None;
        }
        let v = u16s(b);
        Some(Ciphertext {
            b_prime: v[..NBAR * N].to_vec(),
            c: v[NBAR * N..].try_into().unwrap(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypts_and_decrypts_and_round_trips_bytes() {
        let (pk, s) = keygen(&[1; 32], &[2; 32]);
        assert_eq!(PublicKey::from_bytes(&pk.to_bytes()), Some(pk.clone()));
        assert_eq!((PUBLIC_KEY_BYTES, CIPHERTEXT_BYTES), (21_536, 21_632));
        for t in 0..4u8 {
            let m: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(37) ^ t);
            let ct = encrypt(&pk, &m, &[10 + t; 32]);
            assert_eq!(Ciphertext::from_bytes(&ct.to_bytes()), Some(ct.clone()));
            assert_eq!(decrypt(&s, &ct), m);
        }
        // Another key's secret reads garbage.
        let (_, other) = keygen(&[1; 32], &[3; 32]);
        let ct = encrypt(&pk, &[7; 32], &[9; 32]);
        assert_ne!(decrypt(&other, &ct), [7; 32]);
    }

    #[test]
    fn the_noise_is_binomial_with_eta_4() {
        let v = binomial(&[5; 32], b"S", 100_000);
        let signed: Vec<i32> = v.iter().map(|&c| c as i16 as i32).collect();
        assert!(signed.iter().all(|c| (-4..=4).contains(c)));
        let var = signed.iter().map(|c| (c * c) as f64).sum::<f64>() / signed.len() as f64;
        assert!((var - 2.0).abs() < 0.05, "variance {var}");
    }
}

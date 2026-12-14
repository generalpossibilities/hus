//! The record capsule: the record key encrypted twice, under Saber
//! (module-LWR) and under Frodo (plain LWE), as two random halves.
//!
//! The phone draws two random 32-byte messages, encrypts one to each
//! scheme, and uses their XOR as the record key. Learning the key needs
//! **both** messages, so it stays secret while either scheme holds. The
//! XOR is free on shares, so the committee decrypts both into shares and
//! combines them without anything being opened.

use alloc::vec::Vec;

use super::{frodo, saber};

pub const CIPHERTEXT_BYTES: usize = saber::CIPHERTEXT_BYTES + frodo::CIPHERTEXT_BYTES;

/// The committee's public key: Saber's, then Frodo's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey {
    pub saber: saber::PublicKey,
    pub frodo: frodo::PublicKey,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ciphertext {
    pub saber: saber::Ciphertext,
    pub frodo: frodo::Ciphertext,
}

/// A fresh record key and its capsule.
pub fn seal(pk: &PublicKey, rng: &mut impl rand::RngCore) -> ([u8; 32], Ciphertext) {
    let mut m = [[0u8; 32]; 4];
    for x in m.iter_mut() {
        rng.fill_bytes(x);
    }
    let [ms, mf, cs, cf] = m;
    let ct = Ciphertext {
        saber: saber::encrypt(&pk.saber, &ms, &cs),
        frodo: frodo::encrypt(&pk.frodo, &mf, &cf),
    };
    (core::array::from_fn(|i| ms[i] ^ mf[i]), ct)
}

/// Single-party decryption (tests; the committee decrypts on shares).
pub fn open(s_saber: &saber::PolyVec, s_frodo: &[u16], ct: &Ciphertext) -> [u8; 32] {
    let (a, b) = (
        saber::decrypt(s_saber, &ct.saber),
        frodo::decrypt(s_frodo, &ct.frodo),
    );
    core::array::from_fn(|i| a[i] ^ b[i])
}

impl PublicKey {
    /// Saber's key ‖ Frodo's key, as published (`pk.bin`).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.saber.to_bytes();
        out.extend(self.frodo.to_bytes());
        out
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        let cut = b.len().checked_sub(frodo::PUBLIC_KEY_BYTES)?;
        Some(PublicKey {
            saber: saber::PublicKey::from_bytes(&b[..cut])?,
            frodo: frodo::PublicKey::from_bytes(&b[cut..])?,
        })
    }
}

impl Ciphertext {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.saber.to_bytes();
        out.extend(self.frodo.to_bytes());
        out
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() != CIPHERTEXT_BYTES {
            return None;
        }
        let (s, f) = b.split_at(saber::CIPHERTEXT_BYTES);
        Some(Ciphertext {
            saber: saber::Ciphertext::from_bytes(s)?,
            frodo: frodo::Ciphertext::from_bytes(f)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;

    #[test]
    fn the_key_needs_both_halves() {
        let (sp, ss) = saber::keygen(&[1; 32], &[2; 32]);
        let (fp, fs) = frodo::keygen(&[3; 32], &[4; 32]);
        let pk = PublicKey {
            saber: sp,
            frodo: fp,
        };
        assert_eq!(PublicKey::from_bytes(&pk.to_bytes()), Some(pk.clone()));
        let mut rng = rand::rngs::StdRng::seed_from_u64(5);
        let (key, ct) = seal(&pk, &mut rng);
        assert_eq!(CIPHERTEXT_BYTES, 1472 + 21_632);
        assert_eq!(Ciphertext::from_bytes(&ct.to_bytes()), Some(ct.clone()));
        assert_eq!(open(&ss, &fs, &ct), key);
        // Either half alone is independent of the key.
        assert_ne!(saber::decrypt(&ss, &ct.saber), key);
        assert_ne!(frodo::decrypt(&fs, &ct.frodo), key);
    }
}

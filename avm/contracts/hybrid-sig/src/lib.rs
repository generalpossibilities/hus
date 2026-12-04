//! HUS committee signatures, made post-quantum: every committee key is an
//! **Ed25519 key and an SLH-DSA-SHA2-128s key**, and a signature counts only
//! if **both** halves verify the same message.
//!
//! - SLH-DSA (FIPS 205, SPHINCS+) rests only on SHA-256, so it holds against
//!   quantum computers and doesn't depend on lattices.
//! - Ed25519 stays beside it while SLH-DSA implementations are young: a
//!   forgery needs both broken.
//!
//! ```text
//! key       = Ed25519 public (32) ‖ SLH-DSA public (32)            64 bytes
//! signature = Ed25519 (64) ‖ SLH-DSA (7,856), over the same message  7,920 bytes
//! ```
//!
//! SLH-DSA signs in its pure mode with an empty context; HUS messages carry
//! their own domain. Signing is deterministic.
//!
//! On AVM (SDK 0.6.8 stand, `examples/pq-sig-verify`): SLH-DSA-SHA2-128s
//! verification costs 31–32M FUEL, Ed25519 under 1M (precompile). Signing
//! takes about 1 s natively.

#![no_std]

#[cfg(feature = "sign")]
extern crate alloc;

use slh_dsa::signature::Verifier;
use slh_dsa::Sha2_128s;

pub const ED_KEY: usize = 32;
pub const PQ_KEY: usize = 32;
pub const KEY: usize = ED_KEY + PQ_KEY;
pub const ED_SIG: usize = 64;
pub const PQ_SIG: usize = 7856;
pub const SIG: usize = ED_SIG + PQ_SIG;

/// The SLH-DSA half alone.
pub fn verify_pq(pq_key: &[u8; PQ_KEY], pq_sig: &[u8], msg: &[u8]) -> bool {
    let Ok(vk) = slh_dsa::VerifyingKey::<Sha2_128s>::try_from(&pq_key[..]) else { return false };
    let Ok(sig) = slh_dsa::Signature::<Sha2_128s>::try_from(pq_sig) else { return false };
    vk.verify(msg, &sig).is_ok()
}

/// Both halves of `sig` over `msg` under `key`. `ed25519_verify` checks the
/// Ed25519 half (the runtime's precompile on chain; strict verification).
pub fn verify(key: &[u8; KEY], sig: &[u8], msg: &[u8], ed25519_verify: impl FnOnce(&[u8; 32], &[u8; 64], &[u8]) -> bool) -> bool {
    if sig.len() != SIG {
        return false;
    }
    let (ek, pk) = key.split_at(ED_KEY);
    let (es, ps) = sig.split_at(ED_SIG);
    // The cheap half first.
    ed25519_verify(ek.try_into().unwrap(), es.try_into().unwrap(), msg) && verify_pq(pk.try_into().unwrap(), ps, msg)
}

/// A committee member's signing keys, both derived from one 32-byte secret
/// (the node's existing Ed25519 secret): Ed25519 uses it as is; SLH-DSA's
/// three 16-byte seeds are SHA-256("HUS-SLH-DSA-v1" ‖ i ‖ secret)[..16].
#[cfg(feature = "sign")]
pub struct Signer {
    ed: ed25519_dalek::SigningKey,
    pq: slh_dsa::SigningKey<Sha2_128s>,
}

#[cfg(feature = "sign")]
impl Signer {
    pub fn from_secret(secret: &[u8; 32]) -> Self {
        use sha2::{Digest, Sha256};
        let seed = |i: u8| -> [u8; 16] {
            let d = Sha256::new().chain_update(b"HUS-SLH-DSA-v1").chain_update([i]).chain_update(secret).finalize();
            d[..16].try_into().unwrap()
        };
        let pq = slh_dsa::SigningKey::<Sha2_128s>::slh_keygen_internal(&seed(0), &seed(1), &seed(2));
        Signer { ed: ed25519_dalek::SigningKey::from_bytes(secret), pq }
    }

    pub fn public(&self) -> [u8; KEY] {
        let mut k = [0u8; KEY];
        k[..ED_KEY].copy_from_slice(self.ed.verifying_key().as_bytes());
        k[ED_KEY..].copy_from_slice(&self.pq.as_ref().to_bytes());
        k
    }

    pub fn ed25519(&self) -> &ed25519_dalek::SigningKey {
        &self.ed
    }

    /// Ed25519 ‖ SLH-DSA over `msg` (about 1 s, for SLH-DSA).
    pub fn sign(&self, msg: &[u8]) -> alloc::vec::Vec<u8> {
        use slh_dsa::signature::Signer as _;
        let mut out = alloc::vec::Vec::with_capacity(SIG);
        out.extend_from_slice(&ed25519_dalek::Signer::sign(&self.ed, msg).to_bytes());
        out.extend_from_slice(&self.pq.sign(msg).to_bytes());
        out
    }
}

#[cfg(all(test, feature = "sign"))]
mod tests {
    use super::*;

    fn ed(key: &[u8; 32], sig: &[u8; 64], msg: &[u8]) -> bool {
        ed25519_dalek::VerifyingKey::from_bytes(key).is_ok_and(|k| k.verify_strict(msg, &ed25519_dalek::Signature::from_bytes(sig)).is_ok())
    }

    #[test]
    fn both_halves_must_verify() {
        let a = Signer::from_secret(&[1; 32]);
        let b = Signer::from_secret(&[2; 32]);
        let msg = b"HUS-REGISTRY-v1/enroll test";
        let sig = a.sign(msg);
        assert_eq!(sig.len(), SIG);
        assert!(verify(&a.public(), &sig, msg, ed));
        assert!(!verify(&a.public(), &sig, b"another message", ed));
        assert!(!verify(&b.public(), &sig, msg, ed));
        // One half from another key: refused.
        let other = b.sign(msg);
        let mut mixed = sig.clone();
        mixed[ED_SIG..].copy_from_slice(&other[ED_SIG..]);
        assert!(!verify(&a.public(), &mixed, msg, ed));
        let mut mixed = sig.clone();
        mixed[..ED_SIG].copy_from_slice(&other[..ED_SIG]);
        assert!(!verify(&a.public(), &mixed, msg, ed));
        // A changed byte anywhere in the SLH-DSA half; a short signature.
        for at in [ED_SIG, ED_SIG + 4000, SIG - 1] {
            let mut bad = sig.clone();
            bad[at] ^= 1;
            assert!(!verify(&a.public(), &bad, msg, ed), "byte {at}");
        }
        assert!(!verify(&a.public(), &sig[..SIG - 1], msg, ed));
        // Derivation is fixed, and the Ed25519 half is the node's old key.
        assert_eq!(Signer::from_secret(&[1; 32]).public(), a.public());
        assert_eq!(&a.public()[..32], ed25519_dalek::SigningKey::from_bytes(&[1; 32]).verifying_key().as_bytes());
    }
}

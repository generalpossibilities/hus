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
//! Verification is this crate's own (`slh`), over any SHA-256: contracts
//! pass the runtime's SHA-256 precompile, which is far cheaper than SHA-256
//! compiled to WASM. Signing (feature `sign`) uses RustCrypto's `slh-dsa`,
//! and the tests check the two agree.

#![no_std]

extern crate alloc;

pub mod slh;

#[cfg(feature = "sign")]
use slh_dsa::Sha2_128s;

pub const ED_KEY: usize = 32;
pub const PQ_KEY: usize = 32;
pub const KEY: usize = ED_KEY + PQ_KEY;
pub const ED_SIG: usize = 64;
pub const PQ_SIG: usize = 7856;
pub const SIG: usize = ED_SIG + PQ_SIG;

/// SHA-256 in software, for native callers.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(data).into()
}

/// The SLH-DSA half alone, hashing with `sha256` (on chain: the runtime's
/// precompile).
pub fn verify_pq_with(
    pq_key: &[u8; PQ_KEY],
    pq_sig: &[u8],
    msg: &[u8],
    sha256: impl Fn(&[u8]) -> [u8; 32],
) -> bool {
    slh::verify(pq_key, pq_sig, msg, sha256)
}

/// The SLH-DSA half alone, with software SHA-256.
pub fn verify_pq(pq_key: &[u8; PQ_KEY], pq_sig: &[u8], msg: &[u8]) -> bool {
    verify_pq_with(pq_key, pq_sig, msg, sha256)
}

/// Both halves of `sig` over `msg` under `key`, with software SHA-256.
/// `ed25519_verify` checks the Ed25519 half (strict verification).
pub fn verify(
    key: &[u8; KEY],
    sig: &[u8],
    msg: &[u8],
    ed25519_verify: impl FnOnce(&[u8; 32], &[u8; 64], &[u8]) -> bool,
) -> bool {
    if sig.len() != SIG {
        return false;
    }
    let (ek, pk) = key.split_at(ED_KEY);
    let (es, ps) = sig.split_at(ED_SIG);
    // The cheap half first.
    ed25519_verify(ek.try_into().unwrap(), es.try_into().unwrap(), msg)
        && verify_pq(pk.try_into().unwrap(), ps, msg)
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
        let seed = |i: u8| -> [u8; 16] {
            let d = sha256(&[b"HUS-SLH-DSA-v1".as_slice(), &[i], secret].concat());
            d[..16].try_into().unwrap()
        };
        let pq =
            slh_dsa::SigningKey::<Sha2_128s>::slh_keygen_internal(&seed(0), &seed(1), &seed(2));
        Signer {
            ed: ed25519_dalek::SigningKey::from_bytes(secret),
            pq,
        }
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
        ed25519_dalek::VerifyingKey::from_bytes(key).is_ok_and(|k| {
            k.verify_strict(msg, &ed25519_dalek::Signature::from_bytes(sig))
                .is_ok()
        })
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
        assert_eq!(
            &a.public()[..32],
            ed25519_dalek::SigningKey::from_bytes(&[1; 32])
                .verifying_key()
                .as_bytes()
        );
    }

    /// RustCrypto's verifier, as the reference.
    fn reference(pk: &[u8], sig: &[u8], msg: &[u8]) -> bool {
        use slh_dsa::signature::Verifier;
        let (Ok(vk), Ok(s)) = (
            slh_dsa::VerifyingKey::<Sha2_128s>::try_from(pk),
            slh_dsa::Signature::<Sha2_128s>::try_from(sig),
        ) else {
            return false;
        };
        vk.verify(msg, &s).is_ok()
    }

    /// Our verifier agrees with RustCrypto's on valid signatures, on every
    /// region of a tampered signature, on another key and another message.
    #[test]
    fn slh_verify_matches_the_reference() {
        assert_eq!(slh::SIG_BYTES, PQ_SIG);
        let msgs: [&[u8]; 3] = [b"", b"HUS-REGISTRY-v1/rotate", &[0x5a; 1500]];
        for (n, msg) in msgs.iter().enumerate() {
            let s = Signer::from_secret(&[10 + n as u8; 32]);
            let other = Signer::from_secret(&[90 + n as u8; 32]);
            let pk: [u8; PQ_KEY] = s.public()[ED_KEY..].try_into().unwrap();
            let sig = s.sign(msg)[ED_SIG..].to_vec();
            assert!(reference(&pk, &sig, msg));
            assert!(verify_pq(&pk, &sig, msg), "message {n}");
            let mut wrong = msg.to_vec();
            wrong.push(1);
            assert!(!verify_pq(&pk, &sig, &wrong));
            assert!(!verify_pq(
                &other.public()[ED_KEY..].try_into().unwrap(),
                &sig,
                msg
            ));
            for at in [0, 15] {
                let mut k = pk;
                k[at] ^= 1;
                assert!(!verify_pq(&k, &sig, msg), "key byte {at}");
                let mut k = pk;
                k[16 + at] ^= 1;
                assert!(!verify_pq(&k, &sig, msg), "root byte {at}");
            }
            // R, every FORS tree's secret and path, every hypertree layer's
            // WOTS chains and path, and bytes in between.
            let mut spots: alloc::vec::Vec<usize> = (0..PQ_SIG).step_by(37).collect();
            spots.extend([0, 15, 16, 16 + 2911, 16 + 2912, PQ_SIG - 1]);
            for at in spots {
                let mut bad = sig.clone();
                bad[at] ^= 0x80;
                let ours = verify_pq(&pk, &bad, msg);
                assert_eq!(ours, reference(&pk, &bad, msg), "byte {at}");
                assert!(!ours, "byte {at}");
            }
            assert!(!verify_pq(&pk, &sig[..PQ_SIG - 1], msg));
        }
    }
}

//! Sign-ups: the person's identity secret, its commitment (what the registry
//! enrols), and the membership proof the registry checks before it records a
//! nullifier ([`signup_body`]).
//!
//! The proof is `hus-membership`'s zero-knowledge STARK: it shows that the
//! secret behind one of the registry's leaves is the prover's, without
//! saying which leaf, and gives the nullifier for the registry's scope, so
//! one person signs up to one app once. It needs no trusted setup and uses
//! only hashes. Proving takes about 0.3 s on a laptop; the body is about
//! 59 KB.
//!
//! The secret stays on the phone. It is derived from a 32-byte seed the app
//! keeps in hardware-backed storage ([`secret_from_seed`]); anyone with the
//! seed can sign up as that person, and nobody else can.

use alloc::vec::Vec;
use sha2::{Digest as _, Sha256};

pub use hus_membership::{verify, Digest, Public, DEPTH};

pub const SECRET_DOMAIN: &[u8] = b"HUS-IDENTITY-SECRET-v1";
/// The KoalaBear modulus.
const P: u64 = 0x7f00_0001;

/// The identity secret: 8 field elements, each SHA-256(domain ‖ seed ‖ i)
/// read as a u64 and reduced (bias below 2⁻³²).
pub fn secret_from_seed(seed: &[u8; 32]) -> Digest {
    let mut bytes = [0u8; 32];
    for i in 0..8u8 {
        let mut h = Sha256::new();
        h.update(SECRET_DOMAIN);
        h.update(seed);
        h.update([i]);
        let d = h.finalize();
        let v = (u64::from_le_bytes(d[..8].try_into().unwrap()) % P) as u32;
        bytes[4 * i as usize..4 * i as usize + 4].copy_from_slice(&v.to_le_bytes());
    }
    hus_membership::digest_from_bytes(&bytes).expect("reduced below p")
}

/// The identity commitment the registry enrols.
pub fn commitment(secret: &Digest) -> [u8; 32] {
    hus_membership::digest_to_bytes(&hus_membership::identity(secret))
}

/// The nullifier this person would show to the registry with `scope`.
pub fn nullifier(secret: &Digest, scope: &[u8; 32]) -> [u8; 32] {
    hus_membership::digest_to_bytes(&hus_membership::nullifier(
        secret,
        &hus_membership::scope_elements(scope),
    ))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignupError {
    /// None of the leaves is this secret's commitment (never enrolled, or
    /// revoked).
    NotEnrolled,
    /// A leaf isn't a canonical digest: not a registry's leaves.
    BadLeaf,
}

/// The `registry.signup` body: root ‖ scope ‖ nullifier ‖ signal ‖ proof.
/// `leaves` are the registry's current leaves in order
/// (`hus_registry_core::leaves`), `scope` the registry's scope, `signal`
/// what the sign-up is bound to (for example a hash of the new account's
/// key and the app's challenge). `rng` feeds the proof's masking.
pub fn signup_body(
    secret: &Digest,
    leaves: &[[u8; 32]],
    scope: &[u8; 32],
    signal: &[u8; 32],
    rng: &mut impl rand::RngCore,
) -> Result<Vec<u8>, SignupError> {
    let mine = commitment(secret);
    let index = leaves
        .iter()
        .position(|l| *l == mine)
        .ok_or(SignupError::NotEnrolled)?;
    let digests = leaves
        .iter()
        .map(hus_membership::digest_from_bytes)
        .collect::<Option<Vec<_>>>()
        .ok_or(SignupError::BadLeaf)?;
    let siblings = hus_membership::path(&digests, index);
    let mut seed = [0u8; 32];
    rng.fill_bytes(&mut seed);
    let (public, proof) =
        hus_membership::prove(secret, index as u32, &siblings, scope, signal, seed);
    let mut body = Vec::with_capacity(128 + proof.len());
    for part in [public.root, public.scope, public.nullifier, public.signal] {
        body.extend_from_slice(&part);
    }
    body.extend_from_slice(&proof);
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;

    #[test]
    fn a_sign_up_body_verifies_and_names_the_nullifier() {
        let secrets: Vec<Digest> = (0..6u8).map(|i| secret_from_seed(&[i; 32])).collect();
        let mut leaves: Vec<[u8; 32]> = secrets.iter().map(commitment).collect();
        leaves[2] = [0; 32]; // a revoked leaf
        let mut rng = rand::rngs::StdRng::seed_from_u64(1);
        let (scope, signal) = ([3u8; 32], [4u8; 32]);
        let body = signup_body(&secrets[4], &leaves, &scope, &signal, &mut rng).unwrap();
        let public = Public {
            root: body[..32].try_into().unwrap(),
            scope: body[32..64].try_into().unwrap(),
            nullifier: body[64..96].try_into().unwrap(),
            signal: body[96..128].try_into().unwrap(),
        };
        assert_eq!(public.nullifier, nullifier(&secrets[4], &scope));
        assert_eq!((public.scope, public.signal), (scope, signal));
        let digests: Vec<Digest> = leaves
            .iter()
            .map(|l| hus_membership::digest_from_bytes(l).unwrap())
            .collect();
        assert_eq!(
            public.root,
            hus_membership::digest_to_bytes(&hus_membership::root_of(&digests))
        );
        assert!(verify(&public, &body[128..]));
        // The revoked person, and someone never enrolled, can't.
        assert_eq!(
            signup_body(&secrets[2], &leaves, &scope, &signal, &mut rng),
            Err(SignupError::NotEnrolled)
        );
        assert_eq!(
            signup_body(
                &secret_from_seed(&[9; 32]),
                &leaves,
                &scope,
                &signal,
                &mut rng
            ),
            Err(SignupError::NotEnrolled)
        );
        // Seeds give distinct secrets; the derivation is fixed.
        assert_ne!(secrets[0], secrets[1]);
        assert_eq!(secret_from_seed(&[0; 32]), secrets[0]);
    }
}

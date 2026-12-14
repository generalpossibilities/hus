//! Turning an embedding captured in a passed session into a finished request:
//! projection, proof and the attestation challenge.
//!
//! ```text
//! seal(challenge, embedding, modality, pk, seed, owner, app)
//!   → Enrollment { commitment, v_obf, proof, binding, attestation_challenge }
//! ```
//!
//! The integrator must never choose the embedding itself: the iris and
//! fingerprint sessions that call [`seal`] take it from the scanner capture
//! they ran, so a genuine, attested agent device can't register a made-up
//! person.

use alloc::string::String;
use alloc::vec::Vec;

use crate::config::{Modality, DEFAULT_PROJ_DIM};
use crate::projection::derive_and_project;
use crate::prover::{attestation_challenge, proof_binding, ProverKey};
use crate::v_obf_to_contract;

#[derive(Debug, Clone, PartialEq)]
pub enum EnrollError {
    BadChallenge,
    NotLive,
    WrongModel,
    Model(String),
    Prove(String),
}

impl core::fmt::Display for EnrollError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            EnrollError::BadChallenge => write!(f, "challenge must be at least 16 bytes"),
            EnrollError::NotLive => write!(f, "the liveness check has not passed"),
            EnrollError::WrongModel => write!(f, "model does not match the pinned model"),
            EnrollError::Model(e) => write!(f, "model: {e}"),
            EnrollError::Prove(e) => write!(f, "prove: {e}"),
        }
    }
}

/// A finished request, ready for the verifier once attested.
#[derive(Debug, Clone, PartialEq)]
pub struct Enrollment {
    pub modality_id: u8,
    pub commitment: [u8; 32],
    /// Fixed-point vector as the contract stores it (`v_obf_to_contract`).
    pub v_obf: Vec<i64>,
    pub proof: Vec<u8>,
    pub binding: [u8; 32],
    /// What the device's hardware attestation must carry.
    pub attestation_challenge: [u8; 32],
}

/// Project an embedding captured in a passed session, prove it for the
/// owner and the session's challenge, and compute the attestation challenge.
/// Crate-private on purpose: only the scanner sessions may supply the
/// embedding (they are not written yet, hence the allow).
#[allow(dead_code)]
pub(crate) fn seal(
    challenge: &[u8],
    embedding: &[f32],
    modality: Modality,
    pk: &ProverKey,
    projection_seed: &[u8; 32],
    owner_pubkey: &[u8],
    app_address: &str,
) -> Result<Enrollment, EnrollError> {
    if challenge.len() < 16 {
        return Err(EnrollError::BadChallenge);
    }
    let v_obf = derive_and_project(projection_seed, embedding, DEFAULT_PROJ_DIM)
        .map_err(|e| EnrollError::Prove(alloc::format!("{e:?}")))?;
    let binding = proof_binding(owner_pubkey, challenge);
    let (proof, commitment) = pk
        .prove(&v_obf, &binding)
        .map_err(|e| EnrollError::Prove(alloc::format!("{e:?}")))?;
    let v_obf = v_obf_to_contract(&v_obf);
    let modality_id = modality.id();
    let attestation_challenge = attestation_challenge(
        app_address,
        modality_id,
        &commitment,
        &v_obf,
        &proof,
        &binding,
    );
    Ok(Enrollment {
        modality_id,
        commitment,
        v_obf,
        proof,
        binding,
        attestation_challenge,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) const CHALLENGE: [u8; 32] = [0x5a; 32];

    pub(crate) fn pk() -> ProverKey {
        ProverKey::load(
            &std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/../keep/pk.bin"))
                .expect("keep/pk.bin"),
        )
        .expect("keep/pk.bin is the pinned proving key")
    }

    fn vk() -> Vec<u8> {
        std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/../keep/vk.bin")).expect("keep/vk.bin")
    }

    fn embedding() -> Vec<f32> {
        (0..256).map(|i| libm::sinf(i as f32 * 0.37)).collect()
    }

    #[test]
    #[ignore = "needs keep/pk.bin, a local proving key not in the repo"]
    fn short_challenge_is_refused() {
        let r = seal(
            &[1; 4],
            &embedding(),
            Modality::Iris,
            &pk(),
            &[1; 32],
            &[2; 32],
            "0:ab",
        );
        assert_eq!(r.unwrap_err(), EnrollError::BadChallenge);
    }

    #[test]
    #[ignore = "needs keep/pk.bin, a local proving key not in the repo"]
    fn a_sealed_request_is_one_the_verifier_accepts() {
        let owner = [9u8; 32];
        let r = seal(
            &CHALLENGE,
            &embedding(),
            Modality::Fingerprint,
            &pk(),
            &[3; 32],
            &owner,
            " 0:AbC ",
        )
        .unwrap();
        assert_eq!(r.modality_id, Modality::Fingerprint.id());
        assert_eq!(r.v_obf.len(), crate::MAX_PROJ_DIM);
        assert_eq!(r.binding, proof_binding(&owner, &CHALLENGE));
        assert!(
            crate::verify_projected(&vk(), &r.proof, &r.commitment, &r.v_obf, &r.binding).unwrap()
        );
        assert_eq!(
            r.attestation_challenge,
            attestation_challenge(
                "0:abc",
                r.modality_id,
                &r.commitment,
                &r.v_obf,
                &r.proof,
                &r.binding
            )
        );
    }
}

//! Native Poseidon matching the circuits' in-circuit hasher: BN254, width
//! 3, rate 2, 8 full and 57 partial rounds (`pse-poseidon`, as halo2-base's
//! `PoseidonHasher` and DEX.DO use), and the domain tags that keep the
//! different HUS hashes apart.

use halo2_base::halo2_proofs::halo2curves::bn256::Fr;
use halo2_base::poseidon::hasher::spec::OptimizedPoseidonSpec;
use pse_poseidon::Poseidon;

pub const T: usize = 3;
pub const RATE: usize = 2;
pub const R_F: usize = 8;
pub const R_P: usize = 57;

/// Domain tags: an identity commitment, a nullifier and a Merkle node can
/// never be the same hash of the same inputs.
pub const TAG_IDENTITY: u64 = 0x4855_5349_4400_0001; // "HUSID" v1
pub const TAG_NULLIFIER: u64 = 0x4855_534e_4c00_0001; // "HUSNL" v1

pub fn hash(message: &[Fr]) -> Fr {
    let mut sponge = Poseidon::<Fr, T, RATE>::new(R_F, R_P);
    sponge.update(message);
    sponge.squeeze()
}

/// The in-circuit spec matching [`hash`].
pub fn spec() -> OptimizedPoseidonSpec<Fr, T, RATE> {
    OptimizedPoseidonSpec::<Fr, T, RATE>::new::<R_F, R_P, 0>()
}

/// A person's identity commitment: the leaf the registry stores.
pub fn identity_commitment(secret: Fr) -> Fr {
    hash(&[Fr::from(TAG_IDENTITY), secret])
}

/// The nullifier of `secret` in `scope` (an app, or an action within one).
pub fn nullifier(secret: Fr, scope: Fr) -> Fr {
    hash(&[Fr::from(TAG_NULLIFIER), secret, scope])
}

/// A Merkle node.
pub fn node(left: Fr, right: Fr) -> Fr {
    hash(&[left, right])
}

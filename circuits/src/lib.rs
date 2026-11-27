//! HUS zero-knowledge circuits, built on the exact stack Acki Nacki's
//! `ZKHALO2VERIFYWITHVK` opcode verifies: `halo2-base` (axiom halo2-lib
//! v0.4.1, gosh fork), KZG on BN254, SHPLONK multi-open, Blake2b transcript,
//! verifying key carried in a [`vkblob`] and read as a `BaseCircuitBuilder`.
//!
//! [`membership`]: a registered person proves they are in a registry's
//! Merkle tree of identity commitments and derives a per-scope nullifier,
//! without revealing which registration is theirs. An app keeps the
//! nullifiers it has seen, so one person gets one account per scope, and
//! nullifiers of different scopes can't be linked to each other.

pub mod membership;
pub mod poseidon;
pub mod proof;
pub mod vkblob;

pub use halo2_base::halo2_proofs::halo2curves::bn256::Fr;

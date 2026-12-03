//! The HUS membership proof: a **zero-knowledge STARK** that the prover
//! knows the secret behind one of a registry's identity commitments, with a
//! nullifier for one scope, and nothing else. No trusted setup: the only
//! assumptions are the hashes (Poseidon2 inside, Keccak-256 for the
//! commitments), which is also why it is plausibly post-quantum.
//!
//! Everything is over KoalaBear (p = 2³¹ − 2²⁴ + 1) with the standard
//! width-16 Poseidon2 permutation `P`. A digest is 8 elements (248 bits),
//! written as 8 × u32 little-endian, each canonical (< p): 32 bytes.
//!
//! ```text
//! identity  = P(secret ‖ 2 ‖ 0⁷)[..8]            stored in the registry's tree
//! nullifier = P(secret ‖ 1 ‖ scope₇)[..8]         one per person and scope
//! node(l,r) = P(l ‖ r)[..8]                       the tree, depth 20; empty leaf 0⁸
//! scope₇    = P(pack(scope bytes) ‖ 3 ‖ 0⁶)[..7]  the registry's scope as elements
//! ```
//!
//! The proof's public values are root (8), scope₇ (7), nullifier (8) and
//! signal (9 elements, the 32-byte signal packed 30 bits each, so the map is
//! one-to-one). The signal is in no constraint: it is bound by Fiat–Shamir,
//! so the proof is for that signal only.
//!
//! The AIR has one permutation per row ([`air`]): row 0 the nullifier, row 1
//! the identity (same secret), rows 2–21 the path (each row's input is the
//! previous output and a sibling, ordered by a hidden bit), row 21's output
//! the root; the other rows are padding. 128 rows: zero knowledge needs the
//! height (the hiding commitment masks each column with random values, and
//! 19 queries must not see past them).

#![no_std]
extern crate alloc;

pub mod air;
pub mod hash;
mod stark;

pub use hash::{
    digest_from_bytes, digest_to_bytes, identity, node, nullifier, path, root_of, scope_elements,
    signal_elements, zero, zeros, Digest, EMPTY, F,
};
pub use stark::{prove, verify, Public, LOG_BLOWUP, POW_BITS, QUERIES};

/// Tree depth: about a million people per registry.
pub const DEPTH: usize = 20;

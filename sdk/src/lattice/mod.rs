//! Lattice public-key encryption for record capsules.
//!
//! A capsule ([`capsule`]) carries the record key as two random halves, one
//! under each scheme below, so the key stays secret while either holds:
//!
//! - [`saber`]: module-LWR (structured), small and fast;
//! - [`frodo`]: plain LWE (unstructured), large but free of the algebraic
//!   structure that the 2026 quantum algorithm for module-LWE exploits.
//!
//! [`saber`] is the CPA public-key encryption of Saber (module learning with
//! rounding), with the FireSaber parameters. Its moduli are powers of two,
//! which is what makes it fit our MPC: decryption is a linear map of the
//! secret, which each node applies to its own shares, followed by one
//! rounding, which is a small addition on shares ([`crate::mpc::custody`]).
//! It is also believed secure against quantum computers.
//!
//! **Not wire-compatible with the Saber reference:** the public matrix and
//! the noise are expanded from seeds with SHAKE-128 in our own way, and
//! there is no Fujisaki–Okamoto transform (the capsule is CPA encryption of a
//! fresh random key, posted once and bound by the record commitment). The
//! parameters and the arithmetic are Saber's.

pub mod capsule;
pub mod frodo;
pub mod saber;

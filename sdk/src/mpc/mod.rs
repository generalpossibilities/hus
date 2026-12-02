//! Matching on secret shares: three operators compute a comparison without
//! any of them seeing the biometric data.
//!
//! The scheme is **replicated boolean secret sharing among three parties**
//! (Araki et al. 2016), the family Worldcoin's open-source iris-mpc uses: a
//! bit `x` is `x₀ ⊕ x₁ ⊕ x₂`, and operator `i` holds `xᵢ` and `xᵢ₊₁`. One
//! operator alone sees only random bits; **any two together could
//! reconstruct**, so the security assumption is an honest majority (at most
//! one of the three misbehaves or leaks). XOR and NOT cost nothing; an AND
//! costs each operator one bit sent to one neighbour and one round.
//!
//! [`rss`] has the sharing, gates and integer gadgets (adders, multipliers,
//! bit counts, comparisons), all bit-sliced: one gate call works on
//! thousands of lanes at once. On top of them:
//!
//! - [`iris`]: masked Hamming counts of iris codes at every shift;
//! - [`mcc`]: the fingerprint comparison of [`crate::fingerprint::mcc`];
//! - [`fusion`]: the evidence fusion of [`crate::fusion`], one shared
//!   "same person" bit per candidate;
//! - [`cipher`]: record bodies decrypted into shares (AES-128 or LowMC
//!   keystream on shares);
//! - [`custody`]: the registry's threshold key: generated on shares,
//!   decrypting capsules into shares, handed over between committees;
//! - [`malicious`]: verification of every AND gate, so a cheating operator
//!   makes the computation abort instead of changing its result;
//! - [`arith`]: replicated sharing over Z/2⁶⁴, where a whole dot product
//!   costs one ring element (two with its MAC), for the sums of products in
//!   matching; every product carries a MAC checked by
//!   [`malicious::verify_macs`].
//!
//! Nothing is opened along the way; the operators learn only the bits they
//! choose to open at the end.
//!
//! This is an in-process simulation: all three parties' shares live in one
//! process, but each party's computation reads only its own two shares
//! (see [`rss::Engine::and`]), and the engine counts the AND gates, rounds
//! and bits a networked deployment would send.

pub mod arith;
pub mod cipher;
pub mod custody;
pub mod dzk;
pub mod fusion;
pub mod gf64;
pub mod iris;
pub mod job;
pub mod malicious;
pub mod mcc;
pub mod reshare;
pub mod rss;
pub mod shuffle;
#[cfg(test)]
mod net_tests;

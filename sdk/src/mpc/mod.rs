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
//! [`rss`] has the sharing, gates and integer gadgets (adders, bit counts,
//! comparisons), all bit-sliced: one gate call works on thousands of lanes
//! at once. [`mcc`] builds the fingerprint comparison of
//! [`crate::fingerprint::mcc`] from them and returns one shared bit per
//! finger pair, so the operators learn nothing until they open the final
//! decision.
//!
//! This is an in-process simulation: all three parties' shares live in one
//! process, but each party's computation reads only its own two shares
//! (see [`rss::Engine::and`]), and the engine counts the AND gates, rounds
//! and bits a networked deployment would send.

pub mod mcc;
pub mod rss;

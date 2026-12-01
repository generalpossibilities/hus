//! The registry's threshold key, which no one holds: generated inside the
//! MPC, used only to decrypt capsules **into shares**, and handed over to
//! the next committee without ever existing in one place.
//!
//! The secret is the Saber secret `s` (`crate::lattice::saber`), shared
//! additively mod 2¹³ among three operators in replicated form: `s = x₀ + x₁
//! + x₂`, and operator `i` holds `xᵢ` and `xᵢ₊₁` (as for bits in [`super::rss`];
//! any two operators together could reconstruct). Every step is either a
//! linear map each operator applies to its own shares, or a 3-way addition
//! of small numbers done on bit shares:
//!
//! - [`dkg`]: each operator draws a small secret part `xᵢ` (centred binomial,
//!   μ = 2; three of them sum to FireSaber's μ = 6 exactly). `Aᵀ s + h` is
//!   linear in the parts, and its rounding to the public key `b` is done on
//!   shares: only `b` is opened.
//! - [`decrypt_into_shares`]: `v = b′ᵀ (s mod p)` is linear; the message bit
//!   is the top bit of `v − 2^{p−T} c_m + h₂`, a 10-bit 3-way sum. The
//!   result is the 256-bit record key **as bit shares**, ready for the
//!   cipher on shares ([`super::cipher`]).
//! - [`handover`]: each part is split again into three fresh parts for the
//!   next committee; the secret, and so the public key, stay the same.

use alloc::vec::Vec;

use super::rss::{compress, Bits, Engine};
use crate::lattice::saber::{self, Ciphertext, PolyVec, PublicKey, EP, EQ, L, N};

/// Coefficients shared additively mod 2¹⁶ (masked to the modulus in use):
/// value = parts[0] + parts[1] + parts[2]; operator `i` holds parts `i`
/// and `i + 1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArithShares {
    pub parts: [Vec<u16>; 3],
}

impl ArithShares {
    pub fn len(&self) -> usize {
        self.parts[0].len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Open (test only: in a deployment nothing secret is ever opened).
    pub fn open(&self, mask: u16) -> Vec<u16> {
        (0..self.len()).map(|k| self.parts[0][k].wrapping_add(self.parts[1][k]).wrapping_add(self.parts[2][k]) & mask).collect()
    }
}

/// The committee's secret: the shared Saber `s` (L polynomials of N
/// coefficients, laid out polynomial after polynomial).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedSecret {
    pub s: ArithShares,
}

fn part_vec(parts: &[Vec<u16>; 3], j: usize) -> PolyVec {
    core::array::from_fn(|i| core::array::from_fn(|c| parts[j][i * N + c]))
}

fn flatten(v: &PolyVec) -> Vec<u16> {
    v.iter().flatten().copied().collect()
}

/// Bit shares of `x mod 2^bits` from its additive shares: each part becomes
/// a boolean sharing held by the same two operators, and the three are
/// summed on bit shares.
pub fn to_bits(e: &mut Engine, x: &ArithShares, bits: usize) -> super::rss::Int {
    let lanes = x.len();
    let mut columns: Vec<Vec<Bits>> = alloc::vec![Vec::new(); bits];
    for j in 0..3 {
        for (t, col) in columns.iter_mut().enumerate() {
            let mut b = Bits::zero(lanes);
            for (l, &v) in x.parts[j].iter().enumerate() {
                if v >> t & 1 == 1 {
                    b.parts[j][l / 64] |= 1 << (l % 64);
                }
            }
            col.push(b);
        }
    }
    compress(e, lanes, columns, bits)
}

/// Distributed key generation. `contributions[i]` is operator `i`'s private
/// randomness (a networked operator uses only its own). Returns the public
/// key and the shared secret; only `b` is opened.
pub fn dkg(e: &mut Engine, seed_a: &[u8; 32], contributions: &[[u8; 32]; 3]) -> (PublicKey, SharedSecret) {
    let a = saber::gen_matrix(seed_a);
    let zero = [[0u16; N]; L];
    let parts: [PolyVec; 3] = match e.me() {
        None => core::array::from_fn(|i| saber::binomial(&contributions[i], b"dkg-part", 2)),
        // Operator `me` draws part `me` and sends it to operator `me − 1`,
        // which holds it too; it receives part `me + 1` from operator `me + 1`.
        Some(me) => {
            let own = saber::binomial(&contributions[me], b"dkg-part", 2);
            let got = e.exchange(flatten(&own).iter().flat_map(|c| c.to_le_bytes()).collect());
            let next: Vec<u16> = got.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
            let mut p = [zero, zero, zero];
            p[me] = own;
            p[(me + 1) % 3] = core::array::from_fn(|i| core::array::from_fn(|c| next[i * N + c]));
            p
        }
    };
    // Aᵀ s + h = Σ Aᵀ xᵢ, plus h on one part: each operator computes the
    // terms of the parts it holds.
    let mut terms: [Vec<u16>; 3] = core::array::from_fn(|i| flatten(&saber::mat_vec(&a, &parts[i], true)));
    for v in terms[0].iter_mut() {
        *v = v.wrapping_add(1 << (EQ - EP - 1));
    }
    let shared = ArithShares { parts: terms };
    let bits = to_bits(e, &shared, EQ as usize);
    // Open only the top 10 bits: b = (Aᵀ s + h mod q) >> 3.
    let top: Vec<Vec<bool>> = bits.planes[(EQ - EP) as usize..].iter().map(|p| p.reveal(e)).collect();
    e.rounds -= top.len() as u64 - 1;
    let b: PolyVec = core::array::from_fn(|i| {
        core::array::from_fn(|c| (0..EP as usize).map(|t| (top[t][i * N + c] as u16) << t).sum())
    });
    let s = ArithShares { parts: core::array::from_fn(|i| flatten(&parts[i])) };
    (PublicKey { seed_a: *seed_a, b }, SharedSecret { s })
}

/// Decrypt a capsule into bit shares of its 256-bit message (lane `i` is
/// message bit `i`). Nothing is opened.
pub fn decrypt_into_shares(e: &mut Engine, sk: &SharedSecret, ct: &Ciphertext) -> Bits {
    let pm: u16 = (1 << EP) - 1;
    let mut parts: [Vec<u16>; 3] = core::array::from_fn(|j| {
        let sj: PolyVec = part_vec(&sk.s.parts, j).map(|p| p.map(|c| c & pm));
        saber::inner(&ct.b_prime, &sj).to_vec()
    });
    // − 2^{p−T} c_m + h₂ is public: added to one part.
    for (i, v) in parts[0].iter_mut().enumerate() {
        *v = v.wrapping_sub(ct.cm[i] << (EP - saber::ET)).wrapping_add(saber::H2);
    }
    let x = to_bits(e, &ArithShares { parts }, EP as usize);
    x.planes[EP as usize - 1].clone()
}

/// Hand the secret over: each part is re-split into three fresh parts, one
/// per part of the new sharing. In a deployment the old holders of part `j`
/// both deal it (or one deals and the other checks a commitment), send the
/// new parts to the new operators, then delete their old shares.
pub fn handover(old: &SharedSecret, randomness: &mut impl rand::RngCore) -> SharedSecret {
    let n = old.s.len();
    let mut new: [Vec<u16>; 3] = core::array::from_fn(|_| alloc::vec![0u16; n]);
    for j in 0..3 {
        for k in 0..n {
            let (a, b) = (randomness.next_u32() as u16, randomness.next_u32() as u16);
            let c = old.s.parts[j][k].wrapping_sub(a).wrapping_sub(b);
            new[0][k] = new[0][k].wrapping_add(a);
            new[1][k] = new[1][k].wrapping_add(b);
            new[2][k] = new[2][k].wrapping_add(c);
        }
    }
    SharedSecret { s: ArithShares { parts: new } }
}

/// Record keys come out of the capsule as 256 bit shares; the cipher on
/// shares wants its 128-bit key as one shared bit per key bit.
pub fn cipher_key(message: &Bits) -> super::cipher::SharedKey {
    super::cipher::SharedKey { bits: (0..128).map(|t| message.slice(t, 1)).collect() }
}

pub const SECRET_COEFFICIENTS: usize = L * N;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cipher::lowmc::LowMc;
    use crate::mpc::cipher::{decrypt_into_shares as body_into_shares, lowmc_keystream};
    use rand::{Rng, SeedableRng};

    fn opened_bytes(e: &mut Engine, b: &Bits) -> Vec<u8> {
        b.reveal(e).chunks(8).map(|c| c.iter().enumerate().map(|(j, &x)| (x as u8) << j).sum()).collect()
    }

    #[test]
    fn the_shared_key_matches_a_single_party_key_and_decrypts() {
        let mut e = Engine::new([10; 32]);
        let (pk, sk) = dkg(&mut e, &[1; 32], &[[11; 32], [12; 32], [13; 32]]);
        let dkg_cost = (e.and_gates, e.rounds);
        // The public key is exactly the rounding of Aᵀ s for the summed secret.
        let s: PolyVec = part_vec(&[sk.s.open(0x1fff), alloc::vec![0; SECRET_COEFFICIENTS], alloc::vec![0; SECRET_COEFFICIENTS]], 0);
        let expected = saber::round_to_p(&saber::mat_vec(&saber::gen_matrix(&[1; 32]), &s, true));
        assert_eq!(pk.b, expected);

        // A phone encrypts a record key; the committee decrypts it into shares.
        let mut rng = rand::rngs::StdRng::seed_from_u64(30);
        let mut capsule_cost = (0, 0);
        for _ in 0..5 {
            let key: [u8; 32] = rng.gen();
            let ct = saber::encrypt(&pk, &key, &rng.gen());
            assert_eq!(saber::decrypt(&s, &ct), key, "plain decryption with the summed secret");
            let (g0, r0) = (e.and_gates, e.rounds);
            let shared = decrypt_into_shares(&mut e, &sk, &ct);
            let per_capsule = e.and_gates - g0;
            capsule_cost = (per_capsule, e.rounds - r0);
            assert_eq!(opened_bytes(&mut e, &shared), key.to_vec());
            assert!(per_capsule < 20_000, "{per_capsule}");
        }
        std::println!(
            "DKG: {} AND gates, {} rounds; one capsule into shares: {} AND gates, {} rounds",
            dkg_cost.0, dkg_cost.1, capsule_cost.0, capsule_cost.1
        );
    }

    #[test]
    fn handover_keeps_the_key_and_renews_every_share() {
        let mut e = Engine::new([14; 32]);
        let (pk, sk) = dkg(&mut e, &[2; 32], &[[21; 32], [22; 32], [23; 32]]);
        let mut rng = rand::rngs::StdRng::seed_from_u64(31);
        let next = handover(&sk, &mut rng);
        assert_eq!(next.s.open(0x1fff), sk.s.open(0x1fff), "same secret");
        for j in 0..3 {
            let same = next.s.parts[j].iter().zip(&sk.s.parts[j]).filter(|(a, b)| a == b).count();
            assert!(same < SECRET_COEFFICIENTS / 100, "part {j}: {same} coefficients unchanged");
        }
        let key: [u8; 32] = rng.gen();
        let ct = saber::encrypt(&pk, &key, &rng.gen());
        let shared = decrypt_into_shares(&mut e, &next, &ct);
        assert_eq!(opened_bytes(&mut e, &shared), key.to_vec());
        // Old and new shares don't mix: a part from each committee gives garbage.
        let mixed = SharedSecret { s: ArithShares { parts: [sk.s.parts[0].clone(), next.s.parts[1].clone(), next.s.parts[2].clone()] } };
        let garbled = decrypt_into_shares(&mut e, &mixed, &ct);
        assert_ne!(opened_bytes(&mut e, &garbled), key.to_vec());
    }

    #[test]
    fn a_record_on_chain_becomes_a_shared_template_without_anyone_seeing_it() {
        // Committee key, then a phone builds a record: capsule ‖ nonce ‖ body.
        let mut e = Engine::new([15; 32]);
        let (pk, sk) = dkg(&mut e, &[3; 32], &[[31; 32], [32; 32], [33; 32]]);
        let mut rng = rand::rngs::StdRng::seed_from_u64(32);
        let cipher = LowMc::prototype(25);
        let record_key: [u8; 32] = rng.gen();
        let nonce: [u8; 12] = rng.gen();
        let template: Vec<u8> = (0..300).map(|_| rng.gen()).collect();
        let capsule = saber::encrypt(&pk, &record_key, &rng.gen()).to_bytes();
        let body = cipher.ctr(&record_key[..16].try_into().unwrap(), &nonce, &template);

        // The committee, a later epoch after a handover.
        let sk = handover(&sk, &mut rng);
        let ct = Ciphertext::from_bytes(&capsule).unwrap();
        let key_bits = decrypt_into_shares(&mut e, &sk, &ct);
        let ks = lowmc_keystream(&mut e, &cipher, &cipher_key(&key_bits), &nonce, body.len().div_ceil(16));
        let shared_template = body_into_shares(&ks, &body);
        assert_eq!(opened_bytes(&mut e, &shared_template), template);
    }
}

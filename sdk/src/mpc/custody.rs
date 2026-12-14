//! The registry's threshold key, which no one holds: generated inside the
//! MPC, used only to decrypt capsules **into shares**, and handed over to
//! the next committee without ever existing in one place.
//!
//! The secret is two lattice secrets, one per half of the capsule
//! ([`crate::lattice::capsule`]): Saber's `s` and Frodo's `S`. Below, Saber's
//! is described; Frodo's is handled the same way (it is plain LWE, so its
//! public key is `A·S + E` with a jointly drawn error `E` and no rounding,
//! and a capsule's half is read from the top 4 bits of 64 sums). Saber's
//! `s` is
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
//!   is the top bit of `v − 2^{p−T} c_m + h₂`, a 10-bit 3-way sum. With
//!   Frodo's half (XOR, free) the result is the 256-bit record key **as
//!   bit shares**, ready for the cipher on shares ([`super::cipher`]).
//! - [`handover`]: each part is split again into three fresh parts for the
//!   next committee; the secret, and so the public key, stay the same.

use alloc::vec::Vec;

use super::rss::{compress, Bits, Engine};
use crate::lattice::capsule::{Ciphertext, PublicKey};
use crate::lattice::frodo;
use crate::lattice::saber::{self, PolyVec, EP, EQ, L, N};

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
        (0..self.len())
            .map(|k| {
                self.parts[0][k]
                    .wrapping_add(self.parts[1][k])
                    .wrapping_add(self.parts[2][k])
                    & mask
            })
            .collect()
    }
}

/// The committee's secret: the shared Saber `s` (L polynomials of N
/// coefficients, laid out polynomial after polynomial), then the shared
/// Frodo `S` (n × n̄, row-major): [`SECRET_COEFFICIENTS`] in all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedSecret {
    pub s: ArithShares,
}

/// The registry key's share is wiped from memory when dropped.
impl Drop for SharedSecret {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        for p in self.s.parts.iter_mut() {
            p.zeroize();
        }
    }
}

fn part_vec(parts: &[Vec<u16>; 3], j: usize) -> PolyVec {
    core::array::from_fn(|i| core::array::from_fn(|c| parts[j][i * N + c]))
}

/// Frodo's part `j` of `S`.
fn frodo_part(parts: &[Vec<u16>; 3], j: usize) -> &[u16] {
    &parts[j][SABER_COEFFICIENTS..]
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

/// Distributed key generation, secure against one cheating operator.
///
/// The secret `s` is drawn **inside** the computation: each coefficient is
/// FireSaber's centred binomial (μ = 6: three bits minus three bits) of
/// jointly random shared bits ([`Engine::random`]: every bit's third share
/// comes from a key the operator lacks), so no operator knows any part of
/// it, and none can choose or bias one. The bits become authenticated ring
/// values ([`super::arith::auth_from_bits`]); `Aᵀ s + h` is linear in them;
/// its rounding to `b` runs on bit shares with every AND gate logged. Before
/// `b` is opened, the MACs are checked and the gates proved
/// ([`super::dzk::verify_gates`]); `b` opens with every share checked. A
/// cheater only makes it abort.
///
/// (The first version had each operator draw a part (μ = 2) and send it to
/// its neighbour: a cheater could choose its part after seeing its
/// neighbour's, and every operator knew two of the three parts, leaving a
/// μ = 2 secret against it; nothing was verified.)
pub fn dkg(
    e: &mut Engine,
    seed_a: &[u8; 32],
    coin: [u8; 32],
) -> Result<(PublicKey, SharedSecret), super::malicious::Abort> {
    use super::arith::{auth_from_bits, Macs};
    let a = saber::gen_matrix(seed_a);
    let n = L * N;
    let half = saber::MU / 2;
    let outer_log = e.log.replace(Vec::new());
    let mut macs = Macs::new(e);

    // The secrets: lane (coefficient c, bit k), k < half added, k ≥ half
    // subtracted. Saber's s (μ = 6), then Frodo's S and E (η = 4 each).
    let fn_ = frodo::N * frodo::NBAR;
    let fh = frodo::ETA;
    let bits = e.random(2 * half * n);
    let fbits = e.random(2 * 2 * fh * fn_);
    let mut rings = auth_from_bits(e, &mut macs, &[&bits, &fbits]);
    let fring = rings.pop().unwrap();
    let ring = rings.pop().unwrap();
    let binomial = |v: &[u64], count: usize, half: usize, from: usize| -> Vec<u16> {
        (from..from + count)
            .map(|c| {
                let lane = |k: usize| v[c * 2 * half + k] as u16;
                let plus = (0..half).fold(0u16, |acc, k| acc.wrapping_add(lane(k)));
                (half..2 * half).fold(plus, |acc, k| acc.wrapping_sub(lane(k)))
            })
            .collect()
    };
    let saber_parts: [Vec<u16>; 3] =
        core::array::from_fn(|p| binomial(&ring.v.parts[p], n, half, 0));
    let frodo_s: [Vec<u16>; 3] = core::array::from_fn(|p| binomial(&fring.v.parts[p], fn_, fh, 0));
    let mut frodo_e: [Vec<u16>; 3] =
        core::array::from_fn(|p| binomial(&fring.v.parts[p], fn_, fh, fn_));
    let parts = saber_parts;
    let unflatten =
        |v: &[u16]| -> PolyVec { core::array::from_fn(|i| core::array::from_fn(|c| v[i * N + c])) };

    // Aᵀ s + h = Σ Aᵀ sᵢ, plus h on one part: each operator computes the
    // terms of the parts it holds.
    let mut terms: [Vec<u16>; 3] =
        core::array::from_fn(|i| flatten(&saber::mat_vec(&a, &unflatten(&parts[i]), true)));
    for v in terms[0].iter_mut() {
        *v = v.wrapping_add(1 << (EQ - EP - 1));
    }
    // Frodo: A·S + E = Σ (A·Sᵢ + Eᵢ), opened whole (16 bits) once checked.
    let fseed = frodo_seed(seed_a);
    for (i, t) in terms.iter_mut().enumerate() {
        t.extend(frodo::a_times(&fseed, &frodo_s[i], &frodo_e[i]));
    }
    for p in frodo_e.iter_mut() {
        use zeroize::Zeroize;
        p.zeroize();
    }
    // Both sums in one 16-bit addition (Saber's low 13 bits don't depend
    // on the higher ones).
    let bits = to_bits(e, &ArithShares { parts: terms }, 16);

    // Check, then open only the top 10 bits: b = (Aᵀ s + h mod q) >> 3.
    super::malicious::verify_macs(e, &mut macs, coin)?;
    super::dzk::verify_gates(e, coin)?;
    e.log = outer_log;
    let mut planes: Vec<Bits> = bits.planes[(EQ - EP) as usize..EQ as usize]
        .iter()
        .map(|p| p.slice(0, n))
        .collect();
    planes.extend(bits.planes.iter().map(|p| p.slice(n, fn_)));
    let opened = super::dzk::open_checked(e, &Bits::concat(&planes.iter().collect::<Vec<_>>()))?;
    let b: PolyVec = core::array::from_fn(|i| {
        core::array::from_fn(|c| {
            (0..EP as usize)
                .map(|t| (opened[t * n + i * N + c] as u16) << t)
                .sum()
        })
    });
    let at = EP as usize * n;
    let fb: Vec<u16> = (0..fn_)
        .map(|c| {
            (0..16)
                .map(|t| (opened[at + t * fn_ + c] as u16) << t)
                .sum()
        })
        .collect();
    let pk = PublicKey {
        saber: saber::PublicKey { seed_a: *seed_a, b },
        frodo: frodo::PublicKey {
            seed_a: frodo_seed(seed_a),
            b: fb,
        },
    };
    let parts: [Vec<u16>; 3] = core::array::from_fn(|p| {
        let mut v = parts[p].clone();
        v.extend_from_slice(&frodo_s[p]);
        v
    });
    Ok((
        pk,
        SharedSecret {
            s: ArithShares { parts },
        },
    ))
}

/// Frodo's matrix seed, from the registry's: its own domain, so the two
/// halves never share a matrix.
pub fn frodo_seed(seed_a: &[u8; 32]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest([b"HUS-FRODO-SEED-v1/".as_slice(), seed_a].concat()).into()
}

/// Decrypt a capsule into bit shares of the record key (lane `i` is key
/// bit `i`): Saber's half XOR Frodo's half. Nothing is opened. Both
/// halves' roundings run in one 16-bit addition: Saber's bit is bit 9 of
/// its 10-bit sum, which the higher bits don't change.
pub fn decrypt_into_shares(e: &mut Engine, sk: &SharedSecret, ct: &Ciphertext) -> Bits {
    let pm: u16 = (1 << EP) - 1;
    let fl = frodo::NBAR * frodo::NBAR;
    let mut parts: [Vec<u16>; 3] = core::array::from_fn(|j| {
        let sj: PolyVec = part_vec(&sk.s.parts, j).map(|p| p.map(|c| c & pm));
        let mut v = saber::inner(&ct.saber.b_prime, &sj).to_vec();
        // Frodo: −B′·Sⱼ.
        v.extend(
            frodo::b_prime_times(&ct.frodo.b_prime, frodo_part(&sk.s.parts, j))
                .iter()
                .map(|x| x.wrapping_neg()),
        );
        v
    });
    // The public terms go on one part: Saber's − 2^{p−T} c_m + h₂,
    // Frodo's C + 2^{11}.
    for (i, v) in parts[0][..N].iter_mut().enumerate() {
        *v = v
            .wrapping_sub(ct.saber.cm[i] << (EP - saber::ET))
            .wrapping_add(saber::H2)
            & pm;
    }
    for (k, v) in parts[0][N..].iter_mut().enumerate() {
        *v = v.wrapping_add(ct.frodo.c[k]).wrapping_add(frodo::HALF);
    }
    // Saber's other parts only matter mod 2^10.
    for p in parts[1..].iter_mut() {
        for v in p[..N].iter_mut() {
            *v &= pm;
        }
    }
    let x = to_bits(e, &ArithShares { parts }, 16);
    let saber_half = x.planes[EP as usize - 1].slice(0, N);
    // Frodo key bit 4k + t is bit 12 + t of entry k.
    let fb = frodo::B as usize;
    let frodo_planes = Bits::concat(
        &(0..fb)
            .map(|t| x.planes[16 - fb + t].slice(N, fl))
            .collect::<Vec<_>>()
            .iter()
            .collect::<Vec<_>>(),
    );
    let frodo_half =
        frodo_planes.gather(&(0..N).map(|i| (i % fb) * fl + i / fb).collect::<Vec<_>>());
    saber_half.xor(&frodo_half)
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
    SharedSecret {
        s: ArithShares { parts: new },
    }
}

/// Record keys come out of the capsule as 256 bit shares; the cipher on
/// shares wants one shared bit per key bit.
pub fn cipher_key(message: &Bits) -> super::cipher::SharedKey {
    super::cipher::SharedKey {
        bits: (0..256).map(|t| message.slice(t, 1)).collect(),
    }
}

pub const SABER_COEFFICIENTS: usize = L * N;
pub const SECRET_COEFFICIENTS: usize = SABER_COEFFICIENTS + frodo::N * frodo::NBAR;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cipher::RecordCipher;
    use crate::mpc::cipher::{decrypt_into_shares as body_into_shares, record_keystream};
    use rand::{Rng, SeedableRng};

    fn opened_bytes(e: &mut Engine, b: &Bits) -> Vec<u8> {
        b.reveal(e)
            .chunks(8)
            .map(|c| c.iter().enumerate().map(|(j, &x)| (x as u8) << j).sum())
            .collect()
    }

    #[test]
    fn the_shared_key_matches_a_single_party_key_and_decrypts() {
        let mut e = Engine::new([10; 32]);
        let (pk, sk) = dkg(&mut e, &[1; 32], [11; 32]).unwrap();
        let dkg_cost = (e.and_gates, e.rounds);
        // The public key is exactly the rounding of Aᵀ s for the summed secret.
        let s: PolyVec = part_vec(
            &[
                sk.s.open(0x1fff),
                alloc::vec![0; SECRET_COEFFICIENTS],
                alloc::vec![0; SECRET_COEFFICIENTS],
            ],
            0,
        );
        let expected = saber::round_to_p(&saber::mat_vec(&saber::gen_matrix(&[1; 32]), &s, true));
        assert_eq!(pk.saber.b, expected);
        // FireSaber's secret: centred binomial, μ = 6, so every coefficient is in −3..=3.
        let opened = sk.s.open(0xffff);
        let (so, fo) = opened.split_at(SABER_COEFFICIENTS);
        assert!(
            so.iter().all(|&c| c <= 3 || c >= 0xffff - 2),
            "a coefficient outside −3..=3"
        );
        assert!(so.iter().any(|&c| c != 0));
        // Frodo's: η = 4, so −4..=4; and its public key is A·S plus a small error.
        assert!(
            fo.iter().all(|&c| c <= 4 || c >= 0xffff - 3),
            "a Frodo coefficient outside −4..=4"
        );
        let fs = fo.to_vec();
        let no_error = frodo::a_times(&pk.frodo.seed_a, &fs, &alloc::vec![0; fs.len()]);
        let err: Vec<i16> = pk
            .frodo
            .b
            .iter()
            .zip(&no_error)
            .map(|(b, a)| b.wrapping_sub(*a) as i16)
            .collect();
        assert!(
            err.iter().all(|e| (-4..=4).contains(e)) && err.iter().any(|&e| e != 0),
            "E is not a small error"
        );

        // A cheating operator makes key generation abort instead of changing b:
        // a flipped AND gate in the rounding (the last calls of the run), or
        // a changed ring product in the bits' conversion (the first).
        use super::super::rss::Tamper;
        let total = {
            let mut honest = Engine::new([10; 32]);
            dkg(&mut honest, &[1; 32], [11; 32]).unwrap();
            honest.calls()
        };
        let mut cheats = Vec::new();
        for (party, back) in [(0usize, 0u64), (1, 2), (2, 4)] {
            cheats.push(Tamper::FlipAnd {
                party,
                call: total - back,
                lane: 5,
            });
        }
        // Calls 1–3 draw the MAC key and the two sets of bits (no messages);
        // 4–6 are the conversion's products. Lane 7 is in Saber's secret,
        // lane 6,149 in Frodo's.
        for (party, call, lane) in [
            (0usize, 4u64, 7usize),
            (1, 5, 7),
            (2, 6, 7),
            (1, 4, 6149),
            (2, 5, 6149),
        ] {
            cheats.push(Tamper::RingAdd {
                party,
                call,
                lane,
                delta: 1,
            });
        }
        for cheat in cheats {
            let mut bad = Engine::new([10; 32]);
            bad.tamper = Some(cheat);
            assert!(dkg(&mut bad, &[1; 32], [11; 32]).is_err(), "{cheat:?}");
        }

        // A phone encrypts a record key; the committee decrypts it into shares.
        let mut rng = rand::rngs::StdRng::seed_from_u64(30);
        let mut capsule_cost = (0, 0);
        for _ in 0..5 {
            let (key, ct) = crate::lattice::capsule::seal(&pk, &mut rng);
            assert_eq!(
                crate::lattice::capsule::open(&s, &fs, &ct),
                key,
                "plain decryption with the summed secrets"
            );
            let (g0, r0) = (e.and_gates, e.rounds);
            let shared = decrypt_into_shares(&mut e, &sk, &ct);
            let per_capsule = e.and_gates - g0;
            capsule_cost = (per_capsule, e.rounds - r0);
            assert_eq!(opened_bytes(&mut e, &shared), key.to_vec());
            assert!(per_capsule < 40_000, "{per_capsule}");
        }
        std::println!(
            "DKG: {} AND gates, {} rounds; one capsule into shares: {} AND gates, {} rounds",
            dkg_cost.0,
            dkg_cost.1,
            capsule_cost.0,
            capsule_cost.1
        );
    }

    #[test]
    fn handover_keeps_the_key_and_renews_every_share() {
        let mut e = Engine::new([14; 32]);
        let (pk, sk) = dkg(&mut e, &[2; 32], [21; 32]).unwrap();
        let mut rng = rand::rngs::StdRng::seed_from_u64(31);
        let next = handover(&sk, &mut rng);
        assert_eq!(next.s.open(0x1fff), sk.s.open(0x1fff), "same secret");
        for j in 0..3 {
            let same = next.s.parts[j]
                .iter()
                .zip(&sk.s.parts[j])
                .filter(|(a, b)| a == b)
                .count();
            assert!(
                same < SECRET_COEFFICIENTS / 100,
                "part {j}: {same} coefficients unchanged"
            );
        }
        let (key, ct) = crate::lattice::capsule::seal(&pk, &mut rng);
        let shared = decrypt_into_shares(&mut e, &next, &ct);
        assert_eq!(opened_bytes(&mut e, &shared), key.to_vec());
        // Old and new shares don't mix: a part from each committee gives garbage.
        let mixed = SharedSecret {
            s: ArithShares {
                parts: [
                    sk.s.parts[0].clone(),
                    next.s.parts[1].clone(),
                    next.s.parts[2].clone(),
                ],
            },
        };
        let garbled = decrypt_into_shares(&mut e, &mixed, &ct);
        assert_ne!(opened_bytes(&mut e, &garbled), key.to_vec());
    }

    #[test]
    fn a_record_on_chain_becomes_a_shared_template_without_anyone_seeing_it() {
        // Committee key, then a phone builds a record: capsule ‖ nonce ‖ body.
        let mut e = Engine::new([15; 32]);
        let (pk, sk) = dkg(&mut e, &[3; 32], [31; 32]).unwrap();
        let mut rng = rand::rngs::StdRng::seed_from_u64(32);
        let cipher = RecordCipher::RECORDS;
        let nonce: [u8; 12] = rng.gen();
        let template: Vec<u8> = (0..300).map(|_| rng.gen()).collect();
        let (record_key, ct) = crate::lattice::capsule::seal(&pk, &mut rng);
        let capsule = ct.to_bytes();
        let body = cipher.ctr(&record_key, &nonce, &template);

        // The committee, a later epoch after a handover.
        let sk = handover(&sk, &mut rng);
        let ct = Ciphertext::from_bytes(&capsule).unwrap();
        let key_bits = decrypt_into_shares(&mut e, &sk, &ct);
        let ks = record_keystream(
            &mut e,
            &cipher,
            &cipher_key(&key_bits),
            &nonce,
            body.len().div_ceil(16),
        );
        let shared_template = body_into_shares(&ks, &body);
        assert_eq!(opened_bytes(&mut e, &shared_template), template);
    }
}

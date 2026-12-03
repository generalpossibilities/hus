//! Proving and verifying, with Plonky3's uni-stark and the hiding FRI
//! commitment (zero knowledge).
//!
//! Parameters: blowup 64, 19 queries, 16 bits of grinding (about 130
//! conjectured bits, Plonky3's estimate `queries · log₂ blowup + grinding`;
//! proven bounds are lower), FRI folding by up to 16, final polynomial of 8
//! coefficients, a degree-4 extension for challenges. Proofs are about
//! 56 KB.

use alloc::vec;
use alloc::vec::Vec;

use p3_challenger::{HashChallenger, SerializingChallenger32};
use p3_commit::ExtensionMmcs;
use p3_field::extension::BinomialExtensionField;
use p3_field::{Field, PrimeCharacteristicRing};
use p3_fri::{FriParameters, HidingFriPcs};
use p3_keccak::{Keccak256Hash, KeccakF};
use p3_matrix::dense::RowMajorMatrix;
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_poseidon2_air::generate_trace_rows;
use p3_symmetric::{CompressionFunctionFromHasher, PaddingFreeSponge, SerializingHasher};
use p3_uni_stark::{Proof, StarkConfig};
use rand::rngs::StdRng;
use rand::SeedableRng;

use crate::air::{MembershipAir, HALF_FULL, PARTIAL, PERM_COLS, ROWS, WIDTH};
use crate::hash::{self, Digest, F, TAG_IDENTITY, TAG_NULLIFIER};
use crate::DEPTH;

pub const LOG_BLOWUP: usize = 6;
pub const QUERIES: usize = 19;
pub const POW_BITS: usize = 16;
const MAX_LOG_ARITY: usize = 4;
const LOG_FINAL_POLY_LEN: usize = 3;

type Challenge = BinomialExtensionField<F, 4>;
type U64Hash = PaddingFreeSponge<KeccakF, 25, 17, 4>;
type FieldHash = SerializingHasher<U64Hash>;
type Compress = CompressionFunctionFromHasher<U64Hash, 2, 4>;
type ValMmcs = MerkleTreeHidingMmcs<
    [F; p3_keccak::VECTOR_LEN],
    [u64; p3_keccak::VECTOR_LEN],
    FieldHash,
    Compress,
    StdRng,
    2,
    4,
    4,
>;
type ChallengeMmcs = ExtensionMmcs<F, Challenge, ValMmcs>;
type Challenger = SerializingChallenger32<F, HashChallenger<u8, Keccak256Hash, 32>>;
type Dft = p3_dft::Radix2DitParallel<F>;
type Pcs = HidingFriPcs<F, Dft, ValMmcs, ChallengeMmcs, StdRng>;
type Config = StarkConfig<Pcs, Challenge, Challenger>;

/// `seed` feeds the prover's masking randomness; the verifier draws nothing.
fn config(seed: [u8; 32]) -> Config {
    let mut s2 = seed;
    s2[0] ^= 0x5a;
    let field_hash = FieldHash::new(U64Hash::new(KeccakF {}));
    let compress = Compress::new(U64Hash::new(KeccakF {}));
    let val_mmcs = ValMmcs::new(field_hash, compress, 0, StdRng::from_seed(seed));
    let fri = FriParameters {
        log_blowup: LOG_BLOWUP,
        log_final_poly_len: LOG_FINAL_POLY_LEN,
        max_log_arity: MAX_LOG_ARITY,
        num_queries: QUERIES,
        commit_proof_of_work_bits: 0,
        batch_proof_of_work_bits: 0,
        query_proof_of_work_bits: POW_BITS,
        mmcs: ChallengeMmcs::new(val_mmcs.clone()),
    };
    let pcs = Pcs::new(Dft::default(), val_mmcs, fri, 4, StdRng::from_seed(s2));
    Config::new(pcs, Challenger::from_hasher(vec![], Keccak256Hash {}))
}

/// A sign-up's public statement, as 32-byte values (the registry's root,
/// its scope, the nullifier, the signal).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Public {
    pub root: [u8; 32],
    pub scope: [u8; 32],
    pub nullifier: [u8; 32],
    pub signal: [u8; 32],
}

impl Public {
    /// The proof's public values; `None` if root or nullifier isn't canonical.
    pub fn values(&self) -> Option<Vec<F>> {
        let mut v = Vec::with_capacity(crate::air::PUBLIC);
        v.extend(hash::digest_from_bytes(&self.root)?);
        v.extend(hash::scope_elements(&self.scope));
        v.extend(hash::digest_from_bytes(&self.nullifier)?);
        v.extend(hash::signal_elements(&self.signal));
        Some(v)
    }
}

/// Prove membership: `secret` behind the leaf at `index`, whose sibling at
/// level `i` is `siblings[i]`, for the registry `scope` and `signal`.
/// Returns the public statement (with the root the path leads to, and the
/// nullifier) and the proof bytes.
pub fn prove(
    secret: &Digest,
    index: u32,
    siblings: &[Digest; DEPTH],
    scope: &[u8; 32],
    signal: &[u8; 32],
    seed: [u8; 32],
) -> (Public, Vec<u8>) {
    let scope7 = hash::scope_elements(scope);
    let mut inputs: Vec<[F; 16]> = Vec::with_capacity(ROWS);
    let mut bits = vec![F::ZERO; ROWS];
    inputs.push(core::array::from_fn(|i| match i {
        0..=7 => secret[i],
        8 => F::from_u32(TAG_NULLIFIER),
        _ => scope7[i - 9],
    }));
    inputs.push(core::array::from_fn(|i| match i {
        0..=7 => secret[i],
        8 => F::from_u32(TAG_IDENTITY),
        _ => F::ZERO,
    }));
    let mut cur = hash::identity(secret);
    for (level, sib) in siblings.iter().enumerate() {
        let right = index >> level & 1 == 1;
        let (l, r) = if right { (sib, &cur) } else { (&cur, sib) };
        inputs.push(core::array::from_fn(
            |i| if i < 8 { l[i] } else { r[i - 8] },
        ));
        bits[2 + level] = if right { F::ONE } else { F::ZERO };
        cur = hash::node(l, r);
    }
    let public = Public {
        root: hash::digest_to_bytes(&cur),
        scope: *scope,
        nullifier: hash::digest_to_bytes(&hash::nullifier(secret, &scope7)),
        signal: *signal,
    };
    let pv = public.values().expect("hash outputs are canonical");
    (
        public,
        prove_trace(trace(inputs, &bits, DEPTH as u32 + 1), &pv, seed),
    )
}

/// The trace: one permutation per row (inputs padded with zeros), the bits,
/// and the flags with the counter starting at `k0` (honestly DEPTH + 1).
fn trace(mut inputs: Vec<[F; 16]>, bits: &[F], k0: u32) -> RowMajorMatrix<F> {
    inputs.resize(ROWS, [F::ZERO; 16]);
    let air = MembershipAir::new();
    let perm = generate_trace_rows::<
        F,
        p3_koala_bear::GenericPoseidon2LinearLayersKoalaBear,
        16,
        3,
        0,
        HALF_FULL,
        PARTIAL,
    >(inputs, air.round_constants(), 0);
    let mut values = Vec::with_capacity(ROWS * WIDTH);
    for (r, row) in perm.values.chunks(PERM_COLS).enumerate() {
        let k = F::from_u32(k0) - F::from_usize(r);
        let at_root = r as u32 == k0;
        values.extend_from_slice(row);
        values.push(bits[r]);
        values.push(F::from_bool(r == 0));
        values.push(F::from_bool(r == 1));
        values.push(k);
        values.push(F::from_bool(at_root));
        values.push(if at_root { F::ZERO } else { k.inverse() });
        values.push(F::from_bool(r as u32 <= k0));
    }
    RowMajorMatrix::new(values, WIDTH)
}

fn prove_trace(trace: RowMajorMatrix<F>, pv: &[F], seed: [u8; 32]) -> Vec<u8> {
    let proof = p3_uni_stark::prove(&config(seed), &MembershipAir::new(), trace, pv)
        .expect("the prover runs");
    postcard::to_allocvec(&proof).expect("serialisable")
}
/// Check a membership proof against its public statement.
pub fn verify(public: &Public, proof: &[u8]) -> bool {
    let Some(pv) = public.values() else {
        return false;
    };
    let Ok(proof) = postcard::from_bytes::<Proof<Config>>(proof) else {
        return false;
    };
    p3_uni_stark::verify(&config([0; 32]), &MembershipAir::new(), &proof, &pv).is_ok()
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use p3_field::integers::QuotientMap;

    fn digest(seed: u32) -> Digest {
        core::array::from_fn(|i| {
            F::from_canonical_checked(
                seed.wrapping_mul(2654435761).wrapping_add(i as u32 * 7919) % 0x7f000001,
            )
            .unwrap()
        })
    }

    /// A small tree: leaves 0..n set, the rest empty; the path to `index`.
    fn path(leaves: &[Digest], index: usize) -> ([Digest; DEPTH], Digest) {
        (hash::path(leaves, index), hash::root_of(leaves))
    }

    #[test]
    fn the_air_proves_the_native_permutation() {
        let input: [F; 16] = core::array::from_fn(|i| F::from_u32(i as u32 * 3 + 1));
        let air = MembershipAir::new();
        let t = generate_trace_rows::<
            F,
            p3_koala_bear::GenericPoseidon2LinearLayersKoalaBear,
            16,
            3,
            0,
            HALF_FULL,
            PARTIAL,
        >(vec![input; 4], air.round_constants(), 0);
        let row = &t.values[..PERM_COLS];
        let out = &row[PERM_COLS - 16..];
        assert_eq!(out, &hash::permute(input)[..]);
    }

    #[test]
    fn a_member_proves_and_nothing_else_verifies() {
        let secrets: Vec<Digest> = (0..5).map(digest).collect();
        let leaves: Vec<Digest> = secrets.iter().map(hash::identity).collect();
        let (sib, root) = path(&leaves, 3);
        let scope = [7u8; 32];
        let signal = [9u8; 32];
        let t = std::time::Instant::now();
        let (public, proof) = prove(&secrets[3], 3, &sib, &scope, &signal, [1; 32]);
        let prove_s = t.elapsed().as_secs_f64();
        assert_eq!(public.root, hash::digest_to_bytes(&root));
        let t = std::time::Instant::now();
        assert!(verify(&public, &proof));
        std::println!(
            "proof {} bytes, prove {:.3} s, verify {:.2} ms",
            proof.len(),
            prove_s,
            t.elapsed().as_secs_f64() * 1e3
        );
        // Each public value is bound.
        for k in 0..4 {
            let mut p = public;
            match k {
                0 => p.root[5] ^= 1,
                1 => p.scope[5] ^= 1,
                2 => p.nullifier[5] ^= 1,
                _ => p.signal[5] ^= 1,
            }
            assert!(!verify(&p, &proof), "public value {k} changed");
        }
        // A changed proof byte.
        let mut bad = proof.clone();
        let mid = bad.len() / 2;
        bad[mid] ^= 1;
        assert!(!verify(&public, &bad));
        // Another scope gives another nullifier; the same scope the same one.
        let (p2, _) = prove(&secrets[3], 3, &sib, &[8u8; 32], &signal, [2; 32]);
        assert_ne!(p2.nullifier, public.nullifier);
        let (p3, _) = prove(&secrets[3], 3, &sib, &scope, &[1u8; 32], [3; 32]);
        assert_eq!(p3.nullifier, public.nullifier);
        // A secret not in the tree leads to another root, which the registry
        // doesn't accept: the proof doesn't verify against the real root.
        let (p4, proof4) = prove(&digest(99), 3, &sib, &scope, &signal, [4; 32]);
        assert_ne!(p4.root, public.root);
        let mut forged = p4;
        forged.root = public.root;
        assert!(!verify(&forged, &proof4));
        // The wrong index with the right siblings doesn't reach the root either.
        let (p5, _) = prove(&secrets[3], 2, &sib, &scope, &signal, [5; 32]);
        assert_ne!(p5.root, public.root);
    }
}

#[cfg(test)]
mod cheating {
    //! A prover that writes its own trace: every permutation row is a real
    //! permutation, only the rules between rows are broken. Each must fail.
    extern crate std;
    use super::*;

    fn rejected(trace: RowMajorMatrix<F>, pv: Vec<F>, public: Public) -> bool {
        // A broken trace may make the prover itself give up (an error or a
        // panic); otherwise the proof it makes must not verify.
        match std::panic::catch_unwind(|| prove_trace(trace, &pv, [7; 32])) {
            Err(_) => true,
            Ok(proof) => !verify(&public, &proof),
        }
    }

    fn row(a: &Digest, tag: u32, rest: &[F]) -> [F; 16] {
        core::array::from_fn(|i| match i {
            0..=7 => a[i],
            8 => F::from_u32(tag),
            _ => rest.get(i - 9).copied().unwrap_or(F::ZERO),
        })
    }

    fn sec(x: u32) -> Digest {
        core::array::from_fn(|i| F::from_u32(x * 100 + i as u32))
    }

    /// Rows 2.. for a path from `leaf` with all-left bits and zero siblings.
    fn path_rows(leaf: Digest, levels: usize) -> (Vec<[F; 16]>, Digest) {
        let mut rows = Vec::new();
        let mut cur = leaf;
        for d in 0..levels {
            let z = hash::zero(d);
            rows.push(core::array::from_fn(
                |i| if i < 8 { cur[i] } else { z[i - 8] },
            ));
            cur = hash::node(&cur, &z);
        }
        (rows, cur)
    }

    fn public_for(root: &Digest, scope: &[u8; 32], null: &Digest) -> (Public, Vec<F>) {
        let p = Public {
            root: hash::digest_to_bytes(root),
            scope: *scope,
            nullifier: hash::digest_to_bytes(null),
            signal: [0; 32],
        };
        let pv = p.values().unwrap();
        (p, pv)
    }

    #[test]
    fn the_honest_hand_built_trace_verifies() {
        let scope = [4u8; 32];
        let s7 = hash::scope_elements(&scope);
        let s = sec(1);
        let (rows, root) = path_rows(hash::identity(&s), DEPTH);
        let mut inputs = vec![row(&s, TAG_NULLIFIER, &s7), row(&s, TAG_IDENTITY, &[])];
        inputs.extend(rows);
        let (p, pv) = public_for(&root, &scope, &hash::nullifier(&s, &s7));
        let proof = prove_trace(
            trace(inputs, &[F::ZERO; ROWS], DEPTH as u32 + 1),
            &pv,
            [1; 32],
        );
        assert!(verify(&p, &proof));
    }

    #[test]
    fn a_nullifier_from_another_secret_fails() {
        // Member B in the tree; the nullifier row uses a fresh secret A, so
        // B could sign up again and again.
        let scope = [4u8; 32];
        let s7 = hash::scope_elements(&scope);
        let (a, b) = (sec(1), sec(2));
        let (rows, root) = path_rows(hash::identity(&b), DEPTH);
        let mut inputs = vec![row(&a, TAG_NULLIFIER, &s7), row(&b, TAG_IDENTITY, &[])];
        inputs.extend(rows);
        let (p, pv) = public_for(&root, &scope, &hash::nullifier(&a, &s7));
        assert!(rejected(
            trace(inputs, &[F::ZERO; ROWS], DEPTH as u32 + 1),
            pv,
            p
        ));
    }

    #[test]
    fn a_shorter_path_fails() {
        // A path of 19 levels, with the flags moved to match it.
        let scope = [4u8; 32];
        let s7 = hash::scope_elements(&scope);
        let s = sec(3);
        let (rows, root) = path_rows(hash::identity(&s), DEPTH - 1);
        let mut inputs = vec![row(&s, TAG_NULLIFIER, &s7), row(&s, TAG_IDENTITY, &[])];
        inputs.extend(rows);
        let (p, pv) = public_for(&root, &scope, &hash::nullifier(&s, &s7));
        assert!(rejected(
            trace(inputs, &[F::ZERO; ROWS], DEPTH as u32),
            pv,
            p
        ));
    }

    #[test]
    fn a_broken_link_fails() {
        // From level 7 on, the path continues from a node of the prover's
        // choosing (as if it held a leaf of another tree).
        let scope = [4u8; 32];
        let s7 = hash::scope_elements(&scope);
        let s = sec(5);
        let (mut rows, _) = path_rows(hash::identity(&s), DEPTH);
        let (tail, root) = {
            let mut cur = sec(77);
            let mut t = Vec::new();
            for d in 7..DEPTH {
                let z = hash::zero(d);
                t.push(core::array::from_fn(
                    |i| if i < 8 { cur[i] } else { z[i - 8] },
                ));
                cur = hash::node(&cur, &z);
            }
            (t, cur)
        };
        rows.truncate(7);
        rows.extend(tail);
        let mut inputs = vec![row(&s, TAG_NULLIFIER, &s7), row(&s, TAG_IDENTITY, &[])];
        inputs.extend(rows);
        let (p, pv) = public_for(&root, &scope, &hash::nullifier(&s, &s7));
        assert!(rejected(
            trace(inputs, &[F::ZERO; ROWS], DEPTH as u32 + 1),
            pv,
            p
        ));
    }

    #[test]
    fn a_wrong_tag_fails() {
        // The identity row hashed as a nullifier (tag 1, scope 0): its
        // "commitment" would be someone's nullifier for the zero scope.
        let scope = [4u8; 32];
        let s7 = hash::scope_elements(&scope);
        let s = sec(6);
        let fake_leaf = hash::nullifier(&s, &[F::ZERO; 7]);
        let (rows, root) = path_rows(fake_leaf, DEPTH);
        let mut inputs = vec![row(&s, TAG_NULLIFIER, &s7), row(&s, TAG_NULLIFIER, &[])];
        inputs.extend(rows);
        let (p, pv) = public_for(&root, &scope, &hash::nullifier(&s, &s7));
        assert!(rejected(
            trace(inputs, &[F::ZERO; ROWS], DEPTH as u32 + 1),
            pv,
            p
        ));
    }
}

#[cfg(test)]
mod timing {
    extern crate std;
    use super::*;

    #[test]
    #[ignore = "measurement"]
    fn verify_timing() {
        let secret: Digest = [F::ONE; 8];
        let sib = [[F::ZERO; 8]; DEPTH];
        let (public, proof) = prove(&secret, 0, &sib, &[1; 32], &[2; 32], [3; 32]);
        for _ in 0..3 {
            let t = std::time::Instant::now();
            let _air = MembershipAir::new();
            let a = t.elapsed();
            let t = std::time::Instant::now();
            assert!(verify(&public, &proof));
            std::println!("air::new {:?}, verify {:?}", a, t.elapsed());
        }
        let air = MembershipAir::new();
        let layout = p3_uni_stark::AirLayout::from_air::<F>(&air);
        let t = std::time::Instant::now();
        let chunks = p3_uni_stark::get_log_num_quotient_chunks::<F, _>(&air, layout, ROWS, 1);
        std::println!("symbolic pass {:?} (log chunks {chunks})", t.elapsed());
    }
}

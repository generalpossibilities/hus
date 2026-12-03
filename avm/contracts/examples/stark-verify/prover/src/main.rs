//! The proof stark-verify checks: a zero-knowledge STARK of N Poseidon2 permutations (KoalaBear,
//! width 16), the shape of a HUS membership proof (identity, nullifier,
//! 20 tree levels ≈ 22–32 permutations). Prints proof size and times.
use p3_challenger::{HashChallenger, SerializingChallenger32};
use p3_commit::ExtensionMmcs;
use p3_field::extension::BinomialExtensionField;
use p3_fri::{FriParameters, HidingFriPcs};
use p3_keccak::{Keccak256Hash, KeccakF};
use p3_koala_bear::{
    GenericPoseidon2LinearLayersKoalaBear, KoalaBear, KOALABEAR_POSEIDON2_HALF_FULL_ROUNDS,
    KOALABEAR_POSEIDON2_PARTIAL_ROUNDS_16, KOALABEAR_S_BOX_DEGREE,
};
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_poseidon2_air::{RoundConstants, VectorizedPoseidon2Air};
use p3_symmetric::{CompressionFunctionFromHasher, PaddingFreeSponge, SerializingHasher};
use p3_uni_stark::{prove, verify, StarkConfig};
use rand::rngs::StdRng;
use rand::SeedableRng;

type Val = KoalaBear;
type Challenge = BinomialExtensionField<Val, 4>;
type U64Hash = PaddingFreeSponge<KeccakF, 25, 17, 4>;
type FieldHash = SerializingHasher<U64Hash>;
type MyCompress = CompressionFunctionFromHasher<U64Hash, 2, 4>;
type ValMmcs = MerkleTreeHidingMmcs<[Val; p3_keccak::VECTOR_LEN], [u64; p3_keccak::VECTOR_LEN], FieldHash, MyCompress, StdRng, 2, 4, 4>;
type ChallengeMmcs = ExtensionMmcs<Val, Challenge, ValMmcs>;
type Challenger = SerializingChallenger32<Val, HashChallenger<u8, Keccak256Hash, 32>>;
type Dft = p3_dft::Radix2DitParallel<Val>;
type Pcs = HidingFriPcs<Val, Dft, ValMmcs, ChallengeMmcs, StdRng>;
type MyConfig = StarkConfig<Pcs, Challenge, Challenger>;
type Air = VectorizedPoseidon2Air<Val, GenericPoseidon2LinearLayersKoalaBear, 16, KOALABEAR_S_BOX_DEGREE, 0, KOALABEAR_POSEIDON2_HALF_FULL_ROUNDS, KOALABEAR_POSEIDON2_PARTIAL_ROUNDS_16, 1>;

fn main() {
    let perms: usize = std::env::args().nth(1).map(|s| s.parse().unwrap()).unwrap_or(32);
    let log_blowup: usize = std::env::args().nth(2).map(|s| s.parse().unwrap()).unwrap_or(2);
    let queries: usize = std::env::args().nth(3).map(|s| s.parse().unwrap()).unwrap_or(50);
    let pow: usize = 16;
    let arity: usize = std::env::args().nth(4).map(|s| s.parse().unwrap()).unwrap_or(1);
    let final_len: usize = std::env::args().nth(5).map(|s| s.parse().unwrap()).unwrap_or(0);
    let field_hash = FieldHash::new(U64Hash::new(KeccakF {}));
    let compress = MyCompress::new(U64Hash::new(KeccakF {}));
    let val_mmcs = ValMmcs::new(field_hash, compress, 0, StdRng::seed_from_u64(1));
    let challenge_mmcs = ChallengeMmcs::new(val_mmcs.clone());
    let fri = FriParameters { log_blowup, log_final_poly_len: final_len, max_log_arity: arity, num_queries: queries,
        commit_proof_of_work_bits: 0, batch_proof_of_work_bits: 0, query_proof_of_work_bits: pow, mmcs: challenge_mmcs };
    let air: Air = VectorizedPoseidon2Air::new(RoundConstants::from_rng(&mut StdRng::seed_from_u64(1)));
    let t = std::time::Instant::now();
    let trace = air.generate_vectorized_trace_rows(perms, fri.log_blowup);
    let width = p3_matrix::Matrix::width(&trace);
    let pcs = Pcs::new(Dft::default(), val_mmcs, fri, 4, StdRng::seed_from_u64(2));
    let config = MyConfig::new(pcs, Challenger::from_hasher(vec![], Keccak256Hash {}));
    let proof = prove(&config, &air, trace, &[]).expect("prove");
    let prove_s = t.elapsed().as_secs_f64();
    let bytes = postcard::to_allocvec(&proof).unwrap();
    let t = std::time::Instant::now();
    verify(&config, &air, &proof, &[]).expect("verify");
    let verify_ms = t.elapsed().as_secs_f64() * 1e3;
    println!("perms {perms}, width {width}, log_blowup {log_blowup}, queries {queries}, pow {pow}, arity 2^{arity}, final 2^{final_len}: conjectured ~{} bits; proof {} bytes; prove {:.3} s; verify {:.2} ms",
        queries * log_blowup + pow, bytes.len(), prove_s, verify_ms);
    std::fs::write(format!("proof-{perms}-{log_blowup}-{queries}.bin"), &bytes).unwrap();
    // `cargo run --release -- 128 4 28` makes ../data/proof.bin's kind.
}

//! Measures a zero-knowledge, hash-based STARK verifier inside an AVM
//! contract: Plonky3's uni-stark with the hiding FRI commitment, over
//! KoalaBear, Keccak Merkle commitments, proving 128 Poseidon2 (width 16)
//! permutations: the shape of a HUS membership proof (identity, nullifier,
//! 20 tree levels, padded to the height zero knowledge needs).
//!
//! - `zk.verify(proof)`: the proof (postcard). Success leaves the state as
//!   it is; a proof that doesn't verify fails with `invalid_proof`.
//! - `zk.embedded(offset u32 ‖ mask u8)`: verifies the proof embedded in the
//!   code, with byte `offset` XORed with `mask` (mask 0: unchanged). The
//!   local stand's CLI takes call arguments inline, and an 86 KB proof is
//!   longer than one command-line argument may be.
//! - `zk.noop(bytes)`: does nothing, to price a large message on its own.
//!
//! No trusted setup: the only assumption is the hash.

use avm_contract_sdk::{Contract, MessageInput, MessageOutput, StateUpdate};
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
use p3_uni_stark::{verify, Proof, StarkConfig};
use rand::rngs::StdRng;
use rand::SeedableRng;

mod generated {
    include!(env!("AVM_CONTRACT_BINDINGS"));
}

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

/// The parameters the proofs are made with: blowup 16, 28 queries, 16 bits
/// of grinding (about 128 conjectured bits).
pub const LOG_BLOWUP: usize = 4;
pub const QUERIES: usize = 28;
pub const POW_BITS: usize = 16;

fn config() -> MyConfig {
    let field_hash = FieldHash::new(U64Hash::new(KeccakF {}));
    let compress = MyCompress::new(U64Hash::new(KeccakF {}));
    // The verifier draws nothing: the generators are only the types' prover side.
    let val_mmcs = ValMmcs::new(field_hash, compress, 0, StdRng::seed_from_u64(0));
    let fri = FriParameters {
        log_blowup: LOG_BLOWUP,
        log_final_poly_len: 0,
        max_log_arity: 1,
        num_queries: QUERIES,
        commit_proof_of_work_bits: 0,
        batch_proof_of_work_bits: 0,
        query_proof_of_work_bits: POW_BITS,
        mmcs: ChallengeMmcs::new(val_mmcs.clone()),
    };
    let pcs = Pcs::new(Dft::default(), val_mmcs, fri, 4, StdRng::seed_from_u64(0));
    MyConfig::new(pcs, Challenger::from_hasher(vec![], Keccak256Hash {}))
}

fn air() -> Air {
    VectorizedPoseidon2Air::new(RoundConstants::from_rng(&mut StdRng::seed_from_u64(1)))
}

const EMBEDDED: &[u8] = include_bytes!("../data/proof.bin");

fn verify_bytes(proof: &[u8]) -> bool {
    let Ok(proof) = postcard::from_bytes::<Proof<MyConfig>>(proof) else {
        return false;
    };
    verify(&config(), &air(), &proof, &[]).is_ok()
}

struct StarkVerify;

impl Contract for StarkVerify {
    fn init(input: MessageInput<'_>) -> MessageOutput {
        let Ok(deploy) = input.deploy() else {
            return MessageOutput::failure(generated::errors::INVALID_INPUT);
        };
        MessageOutput::success(StateUpdate::FullReplace(deploy.owner_id().to_vec()))
    }

    fn process_message(input: MessageInput<'_>) -> MessageOutput {
        let method = input.message.method_id();
        let Some(args) = bytes_argument(input.message.body()) else {
            return MessageOutput::failure(generated::errors::INVALID_INPUT);
        };
        let ok = if method == generated::methods::ZK_VERIFY {
            verify_bytes(args)
        } else if method == generated::methods::ZK_EMBEDDED {
            let Some((at, mask)) = args.get(..5).map(|a| (u32::from_le_bytes(a[..4].try_into().unwrap()) as usize, a[4])) else {
                return MessageOutput::failure(generated::errors::INVALID_INPUT);
            };
            let mut proof = EMBEDDED.to_vec();
            if let Some(b) = proof.get_mut(at) {
                *b ^= mask;
            }
            verify_bytes(&proof)
        } else if method == generated::methods::ZK_NOOP {
            true
        } else {
            return MessageOutput::failure(generated::errors::UNKNOWN_METHOD);
        };
        if !ok {
            return MessageOutput::failure(generated::errors::INVALID_PROOF);
        }
        MessageOutput::success(StateUpdate::FullReplace(input.state.to_vec()))
    }
}

fn bytes_argument(body: &[u8]) -> Option<&[u8]> {
    let length = u32::from_le_bytes(body.get(..4)?.try_into().ok()?) as usize;
    body.get(4..).filter(|bytes| bytes.len() == length)
}

avm_contract_sdk::export_message_contract!(StarkVerify);

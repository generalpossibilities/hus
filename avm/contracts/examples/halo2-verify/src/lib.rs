//! Verifies HUS's Halo2 membership proof (halo2-axiom, KZG on BN254,
//! SHPLONK, Blake2b; the flavour TVM's ZKHALO2VERIFYWITHVK checks) inside
//! an AVM contract, in plain WASM.
//!
//! `zk.verify(public ‖ proof)`: public = root, scope, nullifier, signal as
//! 4 × 32-byte little-endian field elements. On success the nullifier is
//! stored; an invalid proof fails with `invalid_proof`. The verifying key,
//! its circuit config and the KZG verifier points (test setup) are embedded.

use avm_contract_sdk::{Contract, MessageInput, MessageOutput, StateUpdate};
use halo2_base::gates::circuit::builder::BaseCircuitBuilder;
use halo2_base::gates::circuit::BaseCircuitParams;
use halo2_base::halo2_proofs::halo2curves::bn256::{Bn256, Fr, G1Affine};
use halo2_base::halo2_proofs::plonk::{verify_proof, VerifyingKey};
use halo2_base::halo2_proofs::poly::commitment::ParamsProver;
use halo2_base::halo2_proofs::poly::kzg::commitment::{KZGCommitmentScheme, ParamsKZG};
use halo2_base::halo2_proofs::poly::kzg::multiopen::VerifierSHPLONK;
use halo2_base::halo2_proofs::poly::kzg::strategy::SingleStrategy;
use halo2_base::halo2_proofs::transcript::{Blake2bRead, Challenge255, TranscriptReadBuffer};
use halo2_base::halo2_proofs::SerdeFormat;

mod generated {
    include!(env!("AVM_CONTRACT_BINDINGS"));
}

const CONFIG: &[u8] = include_bytes!("../data/config.json");
const VK: &[u8] = include_bytes!("../data/vk.bin");
const KZG: &[u8] = include_bytes!("../data/kzg.bin");
const PUBLIC_LEN: usize = 4 * 32;

/// Verifier-only KZG params from g[0] ‖ g2 ‖ [s]g2 (raw, 320 bytes), as
/// gosh-zk-snark-halo2-utils' `build_kzg_verifier_params_from_points` does.
fn verifier_params(k: u32, kzg: &[u8]) -> Option<ParamsKZG<Bn256>> {
    use halo2_base::halo2_proofs::halo2curves::serde::SerdeObject;
    if kzg.len() != 320 {
        return None;
    }
    let (g0, g2s) = kzg.split_at(64);
    let mut blob = Vec::with_capacity(388);
    blob.extend_from_slice(&0u32.to_le_bytes());
    blob.extend_from_slice(g0);
    blob.extend_from_slice(g0);
    blob.extend_from_slice(g2s);
    let dummy = ParamsKZG::<Bn256>::read_custom(&mut &blob[..], SerdeFormat::RawBytesUnchecked).ok()?;
    let g = G1Affine::from_raw_bytes_unchecked(g0);
    Some(dummy.from_parts(k, vec![g], Some(vec![]), dummy.g2(), dummy.s_g2()))
}

fn verify(public: &[u8], proof: &[u8]) -> bool {
    let Ok(config) = serde_json::from_slice::<BaseCircuitParams>(CONFIG) else { return false };
    let k = config.k as u32;
    let Ok(vk) = VerifyingKey::<G1Affine>::read::<_, BaseCircuitBuilder<Fr>>(&mut &VK[..], SerdeFormat::RawBytes, config) else {
        return false;
    };
    let Some(params) = verifier_params(k, KZG) else { return false };
    let mut inputs = Vec::with_capacity(public.len() / 32);
    for c in public.chunks_exact(32) {
        let Some(f) = Option::<Fr>::from(Fr::from_bytes(&c.try_into().unwrap())) else { return false };
        inputs.push(f);
    }
    let strategy = SingleStrategy::new(&params);
    let mut transcript = Blake2bRead::<_, G1Affine, Challenge255<_>>::init(proof);
    verify_proof::<KZGCommitmentScheme<Bn256>, VerifierSHPLONK<'_, Bn256>, Challenge255<G1Affine>, _, _>(
        params.verifier_params(),
        &vk,
        strategy,
        &[&[&inputs]],
        &mut transcript,
    )
    .is_ok()
}

struct Halo2Verify;

impl Contract for Halo2Verify {
    fn init(input: MessageInput<'_>) -> MessageOutput {
        let Ok(deploy) = input.deploy() else {
            return MessageOutput::failure(generated::errors::INVALID_INPUT);
        };
        MessageOutput::success(StateUpdate::FullReplace(deploy.owner_id().to_vec()))
    }

    fn process_message(input: MessageInput<'_>) -> MessageOutput {
        if input.message.method_id() != generated::methods::ZK_VERIFY {
            return MessageOutput::failure(generated::errors::UNKNOWN_METHOD);
        }
        let Some(args) = bytes_argument(input.message.body()).filter(|a| a.len() > PUBLIC_LEN) else {
            return MessageOutput::failure(generated::errors::INVALID_INPUT);
        };
        let (public, proof) = args.split_at(PUBLIC_LEN);
        if !verify(public, proof) {
            return MessageOutput::failure(generated::errors::INVALID_PROOF);
        }
        let mut state = input.state.get(..32).unwrap_or(&[0; 32]).to_vec();
        state.extend_from_slice(&public[64..96]); // the nullifier
        MessageOutput::success(StateUpdate::FullReplace(state))
    }
}

fn bytes_argument(body: &[u8]) -> Option<&[u8]> {
    let length = u32::from_le_bytes(body.get(..4)?.try_into().ok()?) as usize;
    body.get(4..).filter(|bytes| bytes.len() == length)
}

avm_contract_sdk::export_message_contract!(Halo2Verify);

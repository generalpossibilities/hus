//! HUS registry as an AVM contract. The logic is `hus-registry-core`; this
//! crate supplies the host side: Ed25519 through the runtime's precompile,
//! membership proofs through the halo2 verifier (KZG/SHPLONK on BN254, the
//! key embedded in `data/`, a local **test** setup for now), and state written
//! as patches (header + appended log) when the runtime requires them.

use avm_contract_sdk::{crypto, Contract, MessageInput, MessageOutput, StateOutputMode, StatePatch, StateUpdate};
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
use hus_registry_core as core;

mod generated {
    include!(env!("AVM_CONTRACT_BINDINGS"));
}

const CONFIG: &[u8] = include_bytes!("../data/config.json");
const VK: &[u8] = include_bytes!("../data/vk.bin");
const VK_REPR: &[u8] = include_bytes!("../data/vk_repr.bin");
const KZG: &[u8] = include_bytes!("../data/kzg.bin");

struct Host;

impl core::Env for Host {
    fn ed25519_verify(&self, key: &[u8; 32], sig: &[u8; 64], msg: &[u8]) -> bool {
        crypto::ed25519_verify(key, sig, msg)
    }

    fn verify_membership(&self, public: &[u8; 128], proof: &[u8]) -> bool {
        verify_membership(public, proof)
    }
}

/// Verifier-only KZG params from g[0] ‖ g2 ‖ [s]g2 (raw, 320 bytes).
fn verifier_params(k: u32) -> Option<ParamsKZG<Bn256>> {
    use halo2_base::halo2_proofs::halo2curves::serde::SerdeObject;
    let (g0, g2s) = KZG.split_at(64);
    let mut blob = Vec::with_capacity(388);
    blob.extend_from_slice(&0u32.to_le_bytes());
    blob.extend_from_slice(g0);
    blob.extend_from_slice(g0);
    blob.extend_from_slice(g2s);
    let dummy = ParamsKZG::<Bn256>::read_custom(&mut &blob[..], SerdeFormat::RawBytesUnchecked).ok()?;
    let g = G1Affine::from_raw_bytes_unchecked(g0);
    Some(dummy.from_parts(k, vec![g], Some(vec![]), dummy.g2(), dummy.s_g2()))
}

fn verify_membership(public: &[u8; 128], proof: &[u8]) -> bool {
    let Ok(config) = serde_json::from_slice::<BaseCircuitParams>(CONFIG) else { return false };
    let k = config.k as u32;
    let Some(repr) = VK_REPR.try_into().ok().and_then(|b| Option::<Fr>::from(Fr::from_bytes(&b))) else { return false };
    // The key is part of this contract's code: read it unchecked, with its
    // stored transcript representation.
    let Ok(vk) = VerifyingKey::<G1Affine>::read_with_transcript_repr::<_, BaseCircuitBuilder<Fr>>(
        &mut &VK[..],
        SerdeFormat::RawBytesUnchecked,
        config,
        repr,
    ) else {
        return false;
    };
    let Some(params) = verifier_params(k) else { return false };
    let mut inputs = Vec::with_capacity(4);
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

fn status(e: core::Error) -> u32 {
    use core::Error::*;
    use generated::errors as g;
    match e {
        InvalidInput => g::INVALID_INPUT,
        BadState => g::BAD_STATE,
        NotCanonical => g::NOT_CANONICAL,
        BadSignatures => g::BAD_SIGNATURES,
        Duplicate => g::DUPLICATE,
        TreeFull => g::TREE_FULL,
        NoSuchLeaf => g::NO_SUCH_LEAF,
        AlreadyRevoked => g::ALREADY_REVOKED,
        BadPath => g::BAD_PATH,
        WrongScope => g::WRONG_SCOPE,
        UnknownRoot => g::UNKNOWN_ROOT,
        NullifierUsed => g::NULLIFIER_USED,
        InvalidProof => g::INVALID_PROOF,
    }
}

fn write(input: &MessageInput<'_>, u: core::Update) -> MessageOutput {
    match input.required_state_output_mode {
        StateOutputMode::FullReplace => MessageOutput::success(StateUpdate::FullReplace(u.apply(input.state))),
        StateOutputMode::DataPatchList => {
            let mut patches = vec![StatePatch { offset: 0, old_len: core::HEADER_LEN as u32, new_bytes: u.header }];
            if !u.append.is_empty() {
                patches.push(StatePatch { offset: input.state.len() as u32, old_len: 0, new_bytes: u.append });
            }
            MessageOutput::success(StateUpdate::DataPatchList(patches))
        }
    }
}

/// The owner key slot's value: all zero, no owner.
const NO_OWNER: [u8; 32] = [0; 32];

fn unchanged(input: &MessageInput<'_>) -> MessageOutput {
    match input.required_state_output_mode {
        StateOutputMode::FullReplace => MessageOutput::success(StateUpdate::FullReplace(input.state.to_vec())),
        StateOutputMode::DataPatchList => MessageOutput::success(StateUpdate::DataPatchList(Vec::new())),
    }
}

struct Registry;

impl Contract for Registry {
    fn init(input: MessageInput<'_>) -> MessageOutput {
        let Ok(deploy) = input.deploy() else {
            return MessageOutput::failure(generated::errors::INVALID_INPUT);
        };
        let Some(data) = bytes_argument(deploy.init_data()) else {
            return MessageOutput::failure(generated::errors::INVALID_INPUT);
        };
        // No owner, ever: the key slot is zero, so the network refuses every
        // external call (`AccountKeyNotAllowed`) and the registry is reached
        // only by internal messages, from operators' and users' own
        // wallets. Every change is authorised inside: committee signatures
        // (enroll, revoke, rotate) or a membership proof (signup). Nothing
        // writes the slot afterwards, and no method upgrades the code.
        match core::init(&NO_OWNER, data) {
            Ok(state) => MessageOutput::success(StateUpdate::FullReplace(state)),
            Err(e) => MessageOutput::failure(status(e)),
        }
    }

    fn process_message(input: MessageInput<'_>) -> MessageOutput {
        // Funds for the registry's rent, from anyone (a wallet's or the
        // faucet's `wallet.receive`): accepted, nothing else changes.
        if input.message.method_id() == generated::methods::WALLET_RECEIVE {
            return unchanged(&input);
        }
        let Some(body) = bytes_argument(input.message.body()) else {
            return MessageOutput::failure(generated::errors::INVALID_INPUT);
        };
        let mut me = [0u8; 64];
        me[..32].copy_from_slice(&input.destination.dapp_id);
        me[32..].copy_from_slice(&input.destination.account_id);
        let m = input.message.method_id();
        let result = if m == generated::methods::REGISTRY_ENROLL {
            core::enroll(input.state, &me, body, &Host)
        } else if m == generated::methods::REGISTRY_REVOKE {
            core::revoke(input.state, &me, body, &Host)
        } else if m == generated::methods::REGISTRY_ROTATE {
            core::rotate(input.state, &me, body, &Host)
        } else if m == generated::methods::REGISTRY_SIGNUP {
            core::signup(input.state, body, &Host)
        } else {
            return MessageOutput::failure(generated::errors::UNKNOWN_METHOD);
        };
        match result {
            Ok(u) => write(&input, u),
            Err(e) => MessageOutput::failure(status(e)),
        }
    }
}

fn bytes_argument(body: &[u8]) -> Option<&[u8]> {
    let length = u32::from_le_bytes(body.get(..4)?.try_into().ok()?) as usize;
    body.get(4..).filter(|bytes| bytes.len() == length)
}

avm_contract_sdk::export_message_contract!(Registry);

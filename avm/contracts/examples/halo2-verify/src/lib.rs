//! Verifies HUS's Halo2 membership proof (halo2-axiom, KZG on BN254,
//! SHPLONK, Blake2b; the flavour TVM's ZKHALO2VERIFYWITHVK checks) inside
//! an AVM contract, in plain WASM.
//!
//! `zk.verify(public ‖ proof)`: public = root, scope, nullifier, signal as
//! 4 × 32-byte little-endian field elements. On success the nullifier is
//! stored; an invalid proof fails with `invalid_proof`. The verifying key,
//! its circuit config, its transcript representation and the KZG verifier
//! points (test setup) are embedded.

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

/// One embedded verifying key: circuit config, key (RawBytes), its
/// transcript representation and the KZG verifier points.
struct KeySet {
    config: &'static [u8],
    vk: &'static [u8],
    repr: &'static [u8],
    kzg: &'static [u8],
}

/// The membership circuit at k = 13 (13 advice columns) and k = 15 (4).
const K13: KeySet = KeySet {
    config: include_bytes!("../data/config.json"),
    vk: include_bytes!("../data/vk.bin"),
    repr: include_bytes!("../data/vk_repr.bin"),
    kzg: include_bytes!("../data/kzg.bin"),
};
const K15: KeySet = KeySet {
    config: include_bytes!("../data15/config.json"),
    vk: include_bytes!("../data15/vk.bin"),
    repr: include_bytes!("../data15/vk_repr.bin"),
    kzg: include_bytes!("../data15/kzg.bin"),
};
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

/// Read an embedded key. `fast`: with its stored transcript representation
/// (no debug-string hash). The key is part of the contract's code, so its
/// points are read unchecked.
fn read_vk(set: &KeySet, fast: bool) -> Option<(u32, VerifyingKey<G1Affine>)> {
    let config = serde_json::from_slice::<BaseCircuitParams>(set.config).ok()?;
    let k = config.k as u32;
    let format = SerdeFormat::RawBytesUnchecked;
    let vk = if fast {
        let repr = Option::<Fr>::from(Fr::from_bytes(&set.repr.try_into().ok()?))?;
        VerifyingKey::<G1Affine>::read_with_transcript_repr::<_, BaseCircuitBuilder<Fr>>(&mut &set.vk[..], format, config, repr).ok()?
    } else {
        VerifyingKey::<G1Affine>::read::<_, BaseCircuitBuilder<Fr>>(&mut &set.vk[..], format, config).ok()?
    };
    Some((k, vk))
}

fn verify(public: &[u8], proof: &[u8]) -> bool {
    verify_with(&K13, true, public, proof)
}

fn verify_with(set: &KeySet, fast: bool, public: &[u8], proof: &[u8]) -> bool {
    let Some((k, vk)) = read_vk(set, fast) else { return false };
    let Some(params) = verifier_params(k, set.kzg) else { return false };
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
        if input.message.method_id() == generated::methods::ZK_BENCH {
            return bench(&input);
        }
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

/// `zk.bench(set ‖ stage ‖ public ‖ proof)`: run one stage so the stand can
/// price it. set 0 = k 13, 1 = k 15. stage 0 nothing, 1 read the key with its
/// stored transcript representation, 2 read it computing the representation,
/// 3 verify (stored representation), 4 verify (computed representation);
/// 5–9 price the building blocks (see `primitives`).
fn bench(input: &MessageInput<'_>) -> MessageOutput {
    let Some(args) = bytes_argument(input.message.body()).filter(|a| a.len() >= 2) else {
        return MessageOutput::failure(generated::errors::INVALID_INPUT);
    };
    let set = if args[0] == 0 { &K13 } else { &K15 };
    let rest = &args[2..];
    let ok = match args[1] {
        0 => true,
        1 => read_vk(set, true).is_some(),
        2 => read_vk(set, false).is_some(),
        3 | 4 if rest.len() > PUBLIC_LEN => {
            let (public, proof) = rest.split_at(PUBLIC_LEN);
            verify_with(set, args[1] == 3, public, proof)
        }
        5..=9 => primitives::run(args[1]),
        _ => false,
    };
    if !ok {
        return MessageOutput::failure(generated::errors::INVALID_PROOF);
    }
    MessageOutput::success(StateUpdate::FullReplace(input.state.to_vec()))
}

/// Building blocks of KZG verification, priced one at a time.
mod primitives {
    use halo2_base::halo2_proofs::arithmetic::best_multiexp;
    use halo2_base::halo2_proofs::halo2curves::bn256::{Bn256, Fq, Fr, G1Affine, G2Affine, G2Prepared, G1};
    use halo2_base::halo2_proofs::halo2curves::group::{prime::PrimeCurveAffine, Curve, Group, GroupEncoding};
    use halo2_base::halo2_proofs::halo2curves::pairing::{Engine, MillerLoopResult, MultiMillerLoop};
    use halo2_base::halo2_proofs::halo2curves::ff::Field;

    fn bases(n: usize) -> Vec<G1Affine> {
        let mut p = G1::generator();
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            p = p.double() + G1::generator();
            out.push(p.to_affine());
        }
        out
    }

    /// 5: e(G1, G2) · e(−G1, G2) = 1; 6: a 50-point MSM with full-width
    /// scalars; 7: decompress 50 G1 points; 8: 1,000 Fq multiplications;
    /// 9: 1,000 Fr multiplications.
    pub fn run(stage: u8) -> bool {
        match stage {
            5 => {
                let g1 = G1Affine::generator();
                let g2 = G2Prepared::from(G2Affine::generator());
                let r = Bn256::multi_miller_loop(&[(&g1, &g2), (&(-g1), &g2)]).final_exponentiation();
                bool::from(r.is_identity())
            }
            6 => {
                let b = bases(50);
                let mut s = Fr::from(0x1234_5678_9abc_def1u64);
                let scalars: Vec<Fr> = (0..50).map(|_| { s = s.square() + Fr::one(); s }).collect();
                !bool::from(best_multiexp(&scalars, &b).is_identity())
            }
            7 => {
                let encoded: Vec<_> = bases(50).iter().map(|p| p.to_bytes()).collect();
                encoded.iter().all(|e| bool::from(G1Affine::from_bytes(e).is_some()))
            }
            8 => {
                let mut x = Fq::from(7u64);
                let y = Fq::from(0x1234_5678u64);
                for _ in 0..1000 { x *= y; }
                x != Fq::zero()
            }
            9 => {
                let mut x = Fr::from(7u64);
                let y = Fr::from(0x1234_5678u64);
                for _ in 0..1000 { x *= y; }
                x != Fr::zero()
            }
            _ => false,
        }
    }
}

fn bytes_argument(body: &[u8]) -> Option<&[u8]> {
    let length = u32::from_le_bytes(body.get(..4)?.try_into().ok()?) as usize;
    body.get(4..).filter(|bytes| bytes.len() == length)
}

avm_contract_sdk::export_message_contract!(Halo2Verify);

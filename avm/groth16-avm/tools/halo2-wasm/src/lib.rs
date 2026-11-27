//! Compile probe: the SHPLONK + Blake2b verifier as ZKHALO2VERIFYWITHVK runs it.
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

/// SHPLONK + Blake2b verification of `proof` for `public` (N × 32-byte LE
/// Fr) under the key `vk_bytes` (RawBytes) of a BaseCircuitBuilder circuit
/// with `config_json`, against the KZG setup given by its three points.
pub fn verify(config_json: &[u8], vk_bytes: &[u8], kzg: &[u8], proof: &[u8], public: &[u8]) -> bool {
    let Ok(config) = serde_json::from_slice::<BaseCircuitParams>(config_json) else { return false };
    let k = config.k as u32;
    let Ok(vk) = VerifyingKey::<G1Affine>::read::<_, BaseCircuitBuilder<Fr>>(&mut &vk_bytes[..], SerdeFormat::RawBytes, config) else { return false };
    let Some(params) = verifier_params(k, kzg) else { return false };
    if public.len() % 32 != 0 {
        return false;
    }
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

pub const CONFIG: &[u8] = include_bytes!("../data/config.json");
pub const VK: &[u8] = include_bytes!("../data/vk.bin");
pub const KZG: &[u8] = include_bytes!("../data/kzg.bin");
pub const PROOF: &[u8] = include_bytes!("../data/proof.bin");
pub const PUBLIC: &[u8] = include_bytes!("../data/public.bin");

/// 0: parse the key only; 1: verify the embedded proof (1 = valid);
/// 2: verify it against a changed signal (must give 0).
#[no_mangle]
pub extern "C" fn run(stage: u32) -> u32 {
    match stage {
        0 => {
            let config: BaseCircuitParams = serde_json::from_slice(CONFIG).unwrap();
            VerifyingKey::<G1Affine>::read::<_, BaseCircuitBuilder<Fr>>(&mut &VK[..], SerdeFormat::RawBytes, config).is_ok() as u32
        }
        1 => verify(CONFIG, VK, KZG, PROOF, PUBLIC) as u32,
        2 => {
            let mut p = PUBLIC.to_vec();
            p[3 * 32] ^= 1;
            verify(CONFIG, VK, KZG, PROOF, &p) as u32
        }
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn verifies_the_real_proof_and_rejects_a_changed_input() {
        assert_eq!(super::run(0), 1);
        assert_eq!(super::run(1), 1);
        assert_eq!(super::run(2), 0);
    }
}

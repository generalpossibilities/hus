//! Keys, proving and verification with exactly the flavour
//! `ZKHALO2VERIFYWITHVK` checks: KZG on BN254, SHPLONK, Blake2b transcript,
//! one instance column.

use halo2_base::gates::circuit::builder::BaseCircuitBuilder;
use halo2_base::gates::circuit::{BaseCircuitParams, CircuitBuilderStage};
use halo2_base::halo2_proofs::halo2curves::bn256::{Bn256, Fr, G1Affine};
use halo2_base::halo2_proofs::plonk::{create_proof, keygen_pk, keygen_vk, verify_proof, Error, ProvingKey, VerifyingKey};
use halo2_base::halo2_proofs::poly::commitment::ParamsProver;
use halo2_base::halo2_proofs::poly::kzg::commitment::{KZGCommitmentScheme, ParamsKZG};
use halo2_base::halo2_proofs::poly::kzg::multiopen::{ProverSHPLONK, VerifierSHPLONK};
use halo2_base::halo2_proofs::poly::kzg::strategy::SingleStrategy;
use halo2_base::halo2_proofs::transcript::{
    Blake2bRead, Blake2bWrite, Challenge255, TranscriptReadBuffer, TranscriptWriterBuffer,
};
use halo2_base::gates::flex_gate::MultiPhaseThreadBreakPoints;
use rand::rngs::OsRng;

use crate::membership::{self, Public, Witness};

/// Rows kept free for blinding factors.
const MINIMUM_ROWS: usize = 20;

/// Everything needed to prove (and, via `pk.get_vk()`, verify).
pub struct Keys {
    pub config: BaseCircuitParams,
    pub break_points: MultiPhaseThreadBreakPoints,
    pub pk: ProvingKey<G1Affine>,
}

/// Generate keys for the membership circuit at size 2^k. `params` must be
/// an SRS of at least that size (Hermez Perpetual Powers of Tau in
/// production; a local one only for tests).
pub fn keygen(params: &ParamsKZG<Bn256>, k: u32, sample: &Witness) -> Result<Keys, Error> {
    let mut builder = BaseCircuitBuilder::<Fr>::from_stage(CircuitBuilderStage::Keygen)
        .use_k(k as usize)
        .use_instance_columns(1);
    membership::synthesize(&mut builder, sample);
    let config = builder.calculate_params(Some(MINIMUM_ROWS));
    let vk = keygen_vk(params, &builder)?;
    let pk = keygen_pk(params, vk, &builder)?;
    let break_points = builder.break_points();
    Ok(Keys { config, break_points, pk })
}

/// Prove membership for `w`. Returns the proof bytes and the public inputs
/// it proves.
pub fn prove(params: &ParamsKZG<Bn256>, keys: &Keys, w: &Witness) -> Result<(Vec<u8>, Public), Error> {
    let mut builder = BaseCircuitBuilder::<Fr>::prover(keys.config.clone(), keys.break_points.clone());
    let public = membership::synthesize(&mut builder, w);
    let instances = public.to_vec();
    let mut transcript = Blake2bWrite::<_, G1Affine, Challenge255<_>>::init(vec![]);
    create_proof::<KZGCommitmentScheme<Bn256>, ProverSHPLONK<'_, Bn256>, Challenge255<_>, _, _, _>(
        params,
        &keys.pk,
        &[builder],
        &[&[&instances]],
        OsRng,
        &mut transcript,
    )?;
    Ok((transcript.finalize(), public))
}

/// Verify a proof against public inputs, as the opcode does.
pub fn verify(params: &ParamsKZG<Bn256>, vk: &VerifyingKey<G1Affine>, proof: &[u8], public: &Public) -> bool {
    let instances = public.to_vec();
    let verifier_params = params.verifier_params();
    let strategy = SingleStrategy::new(params);
    let mut transcript = Blake2bRead::<_, G1Affine, Challenge255<_>>::init(proof);
    verify_proof::<KZGCommitmentScheme<Bn256>, VerifierSHPLONK<'_, Bn256>, Challenge255<G1Affine>, _, _>(
        verifier_params,
        vk,
        strategy,
        &[&[&instances]],
        &mut transcript,
    )
    .is_ok()
}

/// Public inputs as the opcode's `public_inputs_cell` wants them: N × 32
/// bytes, each little-endian `Fr`.
pub fn public_inputs_bytes(public: &Public) -> Vec<u8> {
    public.to_vec().iter().flat_map(|f| f.to_bytes()).collect()
}

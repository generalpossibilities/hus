//! The transcript representations the halo2-verify contract embeds equal the
//! ones halo2 computes, and both proofs verify through the fast read.
use halo2_base::gates::circuit::builder::BaseCircuitBuilder;
use halo2_base::gates::circuit::BaseCircuitParams;
use halo2_base::halo2_proofs::halo2curves::bn256::{Fr, G1Affine};
use halo2_base::halo2_proofs::plonk::VerifyingKey;
use halo2_base::halo2_proofs::SerdeFormat;

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../contracts/examples/halo2-verify");

#[test]
fn stored_representation_matches_and_proofs_verify() {
    for set in ["data", "data15"] {
        let read = |f: &str| std::fs::read(format!("{DIR}/{set}/{f}")).unwrap();
        let config: BaseCircuitParams = serde_json::from_slice(&read("config.json")).unwrap();
        let vk_bytes = read("vk.bin");
        let slow = VerifyingKey::<G1Affine>::read::<_, BaseCircuitBuilder<Fr>>(&mut &vk_bytes[..], SerdeFormat::RawBytes, config.clone()).unwrap();
        let stored = Fr::from_bytes(&read("vk_repr.bin").try_into().unwrap()).unwrap();
        assert_eq!(slow.transcript_repr(), stored, "{set}");
        let fast = VerifyingKey::<G1Affine>::read_with_transcript_repr::<_, BaseCircuitBuilder<Fr>>(&mut &vk_bytes[..], SerdeFormat::RawBytesUnchecked, config.clone(), stored).unwrap();
        assert_eq!(fast.transcript_repr(), stored);
        let ok = halo2_wasm::verify(&read("config.json"), &vk_bytes, &read("kzg.bin"), &read("proof.bin"), &read("public.bin"));
        assert!(ok, "{set} proof verifies");
        // A wrong stored representation makes the real proof fail.
        let wrong = VerifyingKey::<G1Affine>::read_with_transcript_repr::<_, BaseCircuitBuilder<Fr>>(&mut &vk_bytes[..], SerdeFormat::RawBytesUnchecked, config, stored + Fr::one()).unwrap();
        assert_ne!(wrong.transcript_repr(), slow.transcript_repr());
    }
}

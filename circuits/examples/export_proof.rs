//! Write a membership proof and everything a verifier needs to a directory:
//! config.json (BaseCircuitParams), vk.bin (VerifyingKey, RawBytes),
//! kzg.bin (g[0] 64 B ‖ g2 128 B ‖ [s]g2 128 B, raw), proof.bin, public.bin
//! (4 × 32-byte LE Fr), vkblob.bin (the TVM opcode's VkBlob), vk_repr.bin (the
//! key's transcript representation, 32-byte LE Fr).
//! Uses a local test SRS: for measuring verifiers, never for production.
//!
//!     cargo run --release --example export_proof -- <dir> [k]

use halo2_base::halo2_proofs::halo2curves::bn256::Bn256;
use halo2_base::halo2_proofs::halo2curves::serde::SerdeObject;
use halo2_base::halo2_proofs::poly::commitment::{Params, ParamsProver};
use halo2_base::halo2_proofs::poly::kzg::commitment::ParamsKZG;
use halo2_base::halo2_proofs::SerdeFormat;
use hus_circuits::membership::{Tree, Witness};
use hus_circuits::{poseidon, proof, vkblob, Fr};
use rand::rngs::StdRng;
use rand::SeedableRng;
use std::path::PathBuf;

fn main() {
    let dir = PathBuf::from(std::env::args().nth(1).expect("output directory"));
    std::fs::create_dir_all(&dir).unwrap();
    let k: u32 = std::env::args().nth(2).map(|v| v.parse().expect("k")).unwrap_or(13);
    let params = ParamsKZG::<Bn256>::setup(k, StdRng::seed_from_u64(7));
    let mut tree = Tree::new();
    for i in 0..9u64 {
        tree.push(poseidon::identity_commitment(Fr::from(1000 + i)));
    }
    let (siblings, is_right) = tree.path(6);
    let w = Witness { secret: Fr::from(1006), siblings, is_right, scope: Fr::from(77), signal: Fr::from(99) };
    let keys = proof::keygen(&params, k, &w).unwrap();
    let t = std::time::Instant::now();
    let (bytes, public) = proof::prove(&params, &keys, &w).unwrap();
    let prove_time = t.elapsed();
    assert!(proof::verify(&params, keys.pk.get_vk(), &bytes, &public));

    let mut vk = Vec::new();
    keys.pk.get_vk().write(&mut vk, SerdeFormat::RawBytes).unwrap();
    let mut kzg = params.get_g()[0].to_raw_bytes();
    kzg.extend(params.g2().to_raw_bytes());
    kzg.extend(params.s_g2().to_raw_bytes());
    assert_eq!(kzg.len(), 320);
    std::fs::write(dir.join("config.json"), serde_json::to_vec(&keys.config).unwrap()).unwrap();
    std::fs::write(dir.join("vk.bin"), &vk).unwrap();
    std::fs::write(dir.join("kzg.bin"), &kzg).unwrap();
    std::fs::write(dir.join("proof.bin"), &bytes).unwrap();
    std::fs::write(dir.join("public.bin"), proof::public_inputs_bytes(&public)).unwrap();
    std::fs::write(dir.join("vkblob.bin"), vkblob::encode(&keys.config, keys.pk.get_vk())).unwrap();
    std::fs::write(dir.join("vk_repr.bin"), keys.pk.get_vk().transcript_repr().to_bytes()).unwrap();
    println!("k = {k}, advice columns {:?}, vk {} B, proof {} B, proved in {prove_time:.2?}", keys.config.num_advice_per_phase, vk.len(), bytes.len());
    let _ = params.k();
}

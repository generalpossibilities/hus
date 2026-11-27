use halo2_base::gates::circuit::builder::BaseCircuitBuilder;
use halo2_base::gates::circuit::CircuitBuilderStage;
use halo2_base::halo2_proofs::dev::MockProver;
use halo2_base::halo2_proofs::poly::kzg::commitment::ParamsKZG;
use hus_circuits::membership::{self, public_of, Public, Tree, Witness, DEPTH};
use hus_circuits::{poseidon, proof, vkblob, Fr};
use rand::rngs::StdRng;
use rand::SeedableRng;

const K: u32 = 13;

/// A registry with a few people; returns the tree and the witness for one.
fn registry(n: u64, who: u64, scope: u64, signal: u64) -> (Tree, Witness) {
    let mut tree = Tree::new();
    for i in 0..n {
        tree.push(poseidon::identity_commitment(Fr::from(1000 + i)));
    }
    let (siblings, is_right) = tree.path(who as usize);
    let w = Witness { secret: Fr::from(1000 + who), siblings, is_right, scope: Fr::from(scope), signal: Fr::from(signal) };
    (tree, w)
}

fn mock(w: &Witness, public: &Public) -> Result<(), String> {
    let mut builder = BaseCircuitBuilder::<Fr>::from_stage(CircuitBuilderStage::Mock).use_k(K as usize).use_instance_columns(1);
    membership::synthesize(&mut builder, w);
    builder.calculate_params(Some(20));
    MockProver::run(K, &builder, vec![public.to_vec()]).unwrap().verify().map_err(|e| format!("{e:?}"))
}

#[test]
fn native_tree_and_witness_agree() {
    let (tree, w) = registry(5, 3, 7, 9);
    let p = public_of(&w);
    assert_eq!(p.root, tree.root());
    assert_eq!(p.nullifier, poseidon::nullifier(w.secret, w.scope));
    assert_ne!(poseidon::identity_commitment(w.secret), poseidon::nullifier(w.secret, Fr::zero()));
    assert_eq!(DEPTH, 20);
}

#[test]
fn a_member_proves_membership_and_wrong_claims_fail() {
    let (tree, w) = registry(5, 3, 7, 9);
    let good = public_of(&w);
    assert_eq!(good.root, tree.root());
    mock(&w, &good).expect("valid membership must satisfy the circuit");

    // The in-circuit Poseidon equals the native one (otherwise `good` fails above),
    // and every public input is bound:
    for bad in [
        Public { root: good.root + Fr::one(), ..good },
        Public { nullifier: poseidon::nullifier(w.secret, Fr::from(8)), ..good },
        Public { scope: Fr::from(8), ..good },
        Public { signal: Fr::from(10), ..good },
    ] {
        assert!(mock(&w, &bad).is_err(), "accepted {bad:?}");
    }

    // Someone not in the tree can't reach its root.
    let mut outsider = w.clone();
    outsider.secret = Fr::from(424242);
    assert!(mock(&outsider, &good).is_err());
    // Nor with a tampered path.
    let mut tampered = w.clone();
    tampered.siblings[4] += Fr::one();
    assert!(mock(&tampered, &good).is_err());
}

#[test]
fn nullifiers_differ_by_scope_and_person() {
    let a = poseidon::nullifier(Fr::from(1), Fr::from(100));
    assert_ne!(a, poseidon::nullifier(Fr::from(1), Fr::from(101)));
    assert_ne!(a, poseidon::nullifier(Fr::from(2), Fr::from(100)));
    assert_eq!(a, poseidon::nullifier(Fr::from(1), Fr::from(100)));
}

#[test]
fn a_real_shplonk_proof_verifies_through_the_vkblob() {
    // A local SRS is fine for tests; production uses Hermez Perpetual Powers of Tau.
    let params = ParamsKZG::<halo2_base::halo2_proofs::halo2curves::bn256::Bn256>::setup(K, StdRng::seed_from_u64(7));
    let (_, sample) = registry(1, 0, 1, 1);
    let keys = proof::keygen(&params, K, &sample).unwrap();

    let (tree, w) = registry(9, 6, 77, 99);
    let t = std::time::Instant::now();
    let (bytes, public) = proof::prove(&params, &keys, &w).unwrap();
    println!("proof: {} bytes in {:?} (k = {K}, {:?})", bytes.len(), t.elapsed(), keys.config);
    assert_eq!(public.root, tree.root());
    assert!(proof::verify(&params, keys.pk.get_vk(), &bytes, &public));
    assert!(!proof::verify(&params, keys.pk.get_vk(), &bytes, &Public { signal: Fr::from(98), ..public }));
    assert!(!proof::verify(&params, keys.pk.get_vk(), &bytes[..bytes.len() - 32], &public));

    let blob = vkblob::encode(&keys.config, keys.pk.get_vk());
    assert_eq!(&blob[..8], b"VKBLOB\0\0");
    println!("VkBlob: {} bytes", blob.len());
    let (config, vk) = vkblob::decode(&blob).unwrap();
    assert_eq!(serde_json::to_string(&config).unwrap(), serde_json::to_string(&keys.config).unwrap());
    assert!(proof::verify(&params, &vk, &bytes, &public), "the key read back from the blob verifies the proof");
    assert_eq!(proof::public_inputs_bytes(&public).len(), 4 * 32);
    let mut bad = blob.clone();
    bad[8] = 2;
    assert_eq!(vkblob::decode(&bad).err(), Some("bad version"));
    let mut trailing = blob;
    trailing.push(0);
    assert_eq!(vkblob::decode(&trailing).err(), Some("trailing bytes"));
}

//! Test fixtures for the registry contract on the local stand: a 2-of-3 test
//! committee (fixed seeds, never for real use), the init data, and signed
//! bodies for every call the stand script makes. The identities are
//! identity_commitment(1000..1009), the tree circuits/examples/export_proof.rs
//! proves membership in (scope 77), so its proof signs up here.
//!
//!     cargo run --example fixtures -- init                   # init data, hex
//!     cargo run --example fixtures -- bodies <dapp:account> <halo2 data dir>  # JSON

use ed25519_dalek::{Signer, SigningKey};
use hus_registry_core::field::Fr;
use hus_registry_core::*;

fn committee() -> Vec<SigningKey> {
    (0..3u8).map(|i| SigningKey::from_bytes(&[0x51 + i; 32])).collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn sign(keys: &[SigningKey], who: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut s = vec![who.len() as u8];
    for &i in who {
        s.push(i);
        s.extend_from_slice(&keys[i as usize].sign(msg).to_bytes());
    }
    s
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let keys = committee();
    let scope = Fr::from_u64(77).to_le();
    match args.get(1).map(String::as_str) {
        Some("init") => {
            let mut d = scope.to_vec();
            d.extend([2u8, 3]);
            for k in &keys {
                d.extend_from_slice(k.verifying_key().as_bytes());
            }
            print!("{}", hex(&d));
        }
        Some("bodies") => {
            let (dapp, account) = args[2].split_once(':').expect("dapp:account");
            let mut me = [0u8; 64];
            me[..32].copy_from_slice(&unhex(dapp));
            me[32..].copy_from_slice(&unhex(account));
            let data = std::path::PathBuf::from(&args[3]);
            let enroll = |index: u32, secret: u64, who: &[u8]| {
                let identity = identity_commitment(&Fr::from_u64(secret));
                let record = [secret as u8; 32];
                let mut b = identity.to_vec();
                b.extend_from_slice(&record);
                b.extend(sign(&keys, who, &enroll_message(&me, index, &identity, &record)));
                hex(&b)
            };
            let enrolls: Vec<String> = (0..9u32).map(|i| enroll(i, 1000 + i as u64, &[0, 1])).collect();
            let leaves: Vec<[u8; 32]> = (0..9u64).map(|i| identity_commitment(&Fr::from_u64(1000 + i))).collect();
            let mut public = std::fs::read(data.join("public.bin")).unwrap();
            assert_eq!(public[..32], root_of(&leaves), "the proof's tree is the registry's");
            let proof = std::fs::read(data.join("proof.bin")).unwrap();
            let mut signup = public.clone();
            signup.extend_from_slice(&proof);
            public[96] ^= 1; // another signal: the proof no longer verifies
            let mut forged = public.clone();
            forged.extend_from_slice(&proof);
            let mut revoke = 3u32.to_le_bytes().to_vec();
            for s in path(&leaves, 3) {
                revoke.extend_from_slice(&s);
            }
            revoke.extend(sign(&keys, &[1, 2], &revoke_message(&me, 0, 3)));
            let out = serde_json::json!({
                "enroll": enrolls,
                "enroll_duplicate": enroll(9, 1000, &[0, 1]),
                "enroll_one_signature": enroll(9, 2000, &[2]),
                "enroll_replayed_index": enroll(3, 2000, &[0, 1]),
                "enroll_after_revoke": enroll(9, 2000, &[0, 2]),
                "signup": hex(&signup),
                "signup_forged_signal": hex(&forged),
                "revoke_3": hex(&revoke),
                "root_after_9": hex(&root_of(&leaves)),
                "root_after_revoke": hex(&{
                    let mut l = leaves.clone();
                    l[3] = [0; 32];
                    l.push(identity_commitment(&Fr::from_u64(2000)));
                    root_of(&l)
                }),
            });
            println!("{out}");
        }
        _ => eprintln!("usage: fixtures init | fixtures bodies <dapp:account> <halo2 data dir>"),
    }
}

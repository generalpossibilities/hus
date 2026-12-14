//! Test fixtures for the node registry on the local stand: five test nodes
//! (fixed seeds, **never for real use**), init data, and the bodies of every
//! call the stand script makes.
//!
//!     cargo run --example fixtures -- init <block time>           # init data, hex
//!     cargo run --example fixtures -- bodies <dapp:account>       # JSON

use hus_hybrid_sig::Signer as SigningKey;
use njd_node_registry_core::*;
use sha2::Digest;

pub const NODES: u8 = 5;

pub fn params() -> Params {
    Params {
        currency: 0,
        min_stake: 1_000,
        nonreveal_penalty: 100,
        epoch_seconds: 100,
        commit_seconds: 40,
        reveal_seconds: 40,
        committee_size: 3,
        threshold: 2,
        unbonding_epochs: 1,
    }
}

fn key(i: u8) -> SigningKey {
    SigningKey::from_secret(&[0x40 + i; 32])
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

struct Sha;
impl Env for Sha {
    fn ed25519_verify(&self, _: &[u8; 32], _: &[u8; 64], _: &[u8]) -> bool {
        unreachable!()
    }
    fn sha256(&self, data: &[u8]) -> [u8; 32] {
        sha2::Sha256::digest(data).into()
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("init") => print!("{}", hex(&params().encode(&[7; 32]))),
        Some("bodies") => {
            let (dapp, account) = args[2].split_once(':').expect("dapp:account");
            let mut me = [0u8; 64];
            me[..32].copy_from_slice(&unhex(dapp));
            me[32..].copy_from_slice(&unhex(account));
            let joins: Vec<String> = (0..NODES)
                .map(|i| {
                    let mut b = key(i).public().to_vec();
                    b.extend([0x50 + i; 32]);
                    hex(&b)
                })
                .collect();
            // Epoch 0 and epoch 1 commitments; node i reveals [i ‖ epoch; 32].
            let value = |i: u8, e: u64| [i.wrapping_mul(16).wrapping_add(e as u8); 32];
            let commits: Vec<Vec<String>> = (0..2u64)
                .map(|e| {
                    (0..NODES)
                        .map(|i| hex(&commitment(&Sha, &me, e, i as u32, &value(i, e))))
                        .collect()
                })
                .collect();
            let reveals: Vec<Vec<String>> = (0..2u64)
                .map(|e| (0..NODES).map(|i| hex(&value(i, e))).collect())
                .collect();
            // Node 1 signs two different enrolments for slot 5 of a registry.
            let registry = [0x52u8; 64];
            let mut slash = 1u32.to_le_bytes().to_vec();
            slash.extend_from_slice(&registry);
            slash.extend(5u32.to_le_bytes());
            for (id, rec) in [([1u8; 32], [2u8; 32]), ([4u8; 32], [3u8; 32])] {
                slash.extend_from_slice(&id);
                slash.extend_from_slice(&rec);
                slash.extend(key(1).sign(&enroll_message(&registry, 5, &id, &rec)));
            }
            let mut forged = slash.clone();
            forged[0] = 2; // the same evidence blamed on node 2
            let out = serde_json::json!({
                "joins": joins,
                "commits": commits,
                "reveals": reveals,
                "slash_node_1": hex(&slash),
                "slash_wrong_node": hex(&forged),
                "header_len": HEADER_LEN,
                "node_len": NODE_LEN,
                "signing_keys": (0..NODES).map(|i| hex(&key(i).public())).collect::<Vec<_>>(),
            });
            print!("{out}");
        }
        _ => eprintln!("usage: fixtures init | bodies <dapp:account>"),
    }
}

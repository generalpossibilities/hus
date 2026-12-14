//! Test fixtures for the record store on the local stand: a 2-of-3 test
//! committee and its successor (fixed seeds, **never for real use**), init
//! data, records and signed bodies.
//!
//!     cargo run --example fixtures -- init <capacity> <record length>          # init data, hex
//!     cargo run --example fixtures -- bodies <dapp:account> <capacity> <record length>  # JSON

use hus_hybrid_sig::Signer as SigningKey;
use hus_record_store_core::*;
use sha2::Digest;

/// The registry these records belong to (a fixed test address).
const REGISTRY: Address = [0x52; 64];

fn committee(seed: u8) -> Vec<SigningKey> {
    (0..3u8)
        .map(|i| SigningKey::from_secret(&[seed + i; 32]))
        .collect()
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

fn sign(keys: &[SigningKey], who: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut s = vec![who.len() as u8];
    for &i in who {
        s.push(i);
        s.extend(keys[i as usize].sign(msg));
    }
    s
}

/// A record that looks like the real thing: scheme 1, then bytes as random
/// as ciphertext (SHA-256 in counter mode).
fn record(i: u32, len: usize) -> Vec<u8> {
    let mut r = vec![1u8];
    let mut block = 0u64;
    while r.len() < len {
        let mut h = sha2::Sha256::new();
        h.update(b"fixture record");
        h.update(i.to_le_bytes());
        h.update(block.to_le_bytes());
        r.extend_from_slice(&h.finalize());
        block += 1;
    }
    r.truncate(len);
    r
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
    let keys = committee(0x61);
    let next = committee(0x71);
    match args.get(1).map(String::as_str) {
        Some("init") => {
            let capacity: u32 = args[2].parse().unwrap();
            let len: u32 = args[3].parse().unwrap();
            let mut d = REGISTRY.to_vec();
            d.extend(0u32.to_le_bytes());
            d.extend(len.to_le_bytes());
            d.extend(capacity.to_le_bytes());
            d.extend([2u8, 3]);
            for k in &keys {
                d.extend_from_slice(&k.public());
            }
            print!("{}", hex(&d));
        }
        Some("bodies") => {
            let (dapp, account) = args[2].split_once(':').expect("dapp:account");
            let mut me = [0u8; 64];
            me[..32].copy_from_slice(&unhex(dapp));
            me[32..].copy_from_slice(&unhex(account));
            let capacity: u32 = args[3].parse().unwrap();
            let len: usize = args[4].parse().unwrap();
            let records: Vec<String> = (0..=capacity).map(|i| hex(&record(i, len))).collect();
            let commitments: Vec<String> = (0..capacity)
                .map(|i| hex(&record_commitment(&Sha, &REGISTRY, &record(i, len))))
                .collect();
            let revoke = |slot: u32, signers: &[SigningKey], who: &[u8]| {
                let mut b = slot.to_le_bytes().to_vec();
                b.extend(sign(signers, who, &revoke_message(&me, slot)));
                hex(&b)
            };
            let next_keys: Vec<[u8; KEY]> = next.iter().map(|k| k.public()).collect();
            let mut rotate = 1u64.to_le_bytes().to_vec();
            rotate.extend([2u8, 3]);
            for k in &next_keys {
                rotate.extend_from_slice(k);
            }
            rotate.extend(sign(&keys, &[0, 2], &rotate_message(&me, 1, 2, &next_keys)));
            let out = serde_json::json!({
                "records": records,
                "commitments": commitments,
                "short_record": hex(&record(0, len - 1)),
                "revoke_3_one_signature": revoke(3, &keys, &[1]),
                "revoke_3": revoke(3, &keys, &[0, 1]),
                "rotate": hex(&rotate),
                "revoke_5_old_committee": revoke(5, &keys, &[0, 1]),
                "revoke_5_new_committee": revoke(5, &next, &[1, 2]),
                "header_len": HEADER_LEN,
                "slot_head": SLOT_HEAD,
            });
            print!("{out}");
        }
        _ => eprintln!(
            "usage: fixtures init <capacity> <len> | bodies <dapp:account> <capacity> <len>"
        ),
    }
}

//! Test fixtures for the registry contract on the local stand: a 2-of-3 test
//! committee with hybrid Ed25519 + SLH-DSA keys (fixed seeds, never for real use), the init data, and signed
//! bodies for every call the stand script makes. The identities are
//! identity_commitment(secret(1000..1009)); the sign-up is a fresh
//! membership proof (`hus-membership`) for the member at index 5.
//!
//!     cargo run --release --example fixtures -- init                    # init data, hex
//!     cargo run --release --example fixtures -- bodies <dapp:account>   # JSON
//!     cargo run --release --example fixtures -- upgrade <dapp:account> <nonce> <code id ‖ hash>
//!     cargo run --release --example fixtures -- init-contract           # a contract-bound registry
//!     cargo run --release --example fixtures -- links <registry> <consumer> <wallet> <wallet>

use hus_hybrid_sig::Signer as SigningKey;
use hus_registry_core::membership::{digest_from_bytes, Digest};
use hus_registry_core::*;

/// A test secret (never a real one): `x` in the first element.
fn secret(x: u64) -> Digest {
    let mut b = [0u8; 32];
    b[..4].copy_from_slice(&(x as u32).to_le_bytes());
    b[4] = 0x5e;
    digest_from_bytes(&b).unwrap()
}

fn committee() -> Vec<SigningKey> {
    (0..3u8)
        .map(|i| SigningKey::from_secret(&[0x51 + i; 32]))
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

fn address(s: &str) -> Address {
    unhex(&s.replace(':', "")).try_into().expect("dapp:account")
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let keys = committee();
    match args.get(1).map(String::as_str) {
        Some("init") => {
            // The app binding (a test app), then the committee.
            let name = b"org.example.app";
            let mut d = vec![PLATFORM_ANDROID, name.len() as u8];
            d.extend_from_slice(name);
            d.extend_from_slice(&[0xC5; 32]);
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
            let enroll = |index: u32, secret: u64, who: &[u8]| {
                let identity = identity_commitment(&self::secret(secret));
                let record = [secret as u8; 32];
                let mut b = identity.to_vec();
                b.extend_from_slice(&record);
                b.extend(sign(
                    &keys,
                    who,
                    &enroll_message(&me, index, &identity, &record),
                ));
                hex(&b)
            };
            let enrolls: Vec<String> = (0..9u32)
                .map(|i| enroll(i, 1000 + i as u64, &[0, 1]))
                .collect();
            let leaves: Vec<[u8; 32]> = (0..9u64)
                .map(|i| identity_commitment(&self::secret(1000 + i)))
                .collect();
            let sib = path(&leaves, 5).map(|b| digest_from_bytes(&b).unwrap());
            let (p, proof) = membership::prove(
                &self::secret(1005),
                5,
                &sib,
                &scope_of(&me),
                &[0x51; 32],
                [0x77; 32],
            );
            assert_eq!(
                p.root,
                root_of(&leaves),
                "the proof's tree is the registry's"
            );
            let mut public = [p.root, p.scope, p.nullifier, p.signal].concat();
            assert!(verify_proof(public.as_slice().try_into().unwrap(), &proof));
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
            // Rotation after the revocation (nonce 1) to a new committee,
            // then enrolments by the new and the old committee.
            let new: Vec<SigningKey> = (0..3u8)
                .map(|i| SigningKey::from_secret(&[0x61 + i; 32]))
                .collect();
            let rotate_body = |keys_to: &[[u8; KEY]]| {
                let mut b = vec![2u8, keys_to.len() as u8];
                keys_to.iter().for_each(|k| b.extend_from_slice(k));
                b.extend(sign(&keys, &[0, 1], &rotate_message(&me, 1, 2, keys_to)));
                hex(&b)
            };
            let new_keys: Vec<[u8; KEY]> = new.iter().map(|k| k.public()).collect();
            let dup_keys = [new_keys[0], new_keys[0], new_keys[2]];
            let enroll_by = |signers: &[SigningKey], index: u32, secret: u64| {
                let identity = identity_commitment(&self::secret(secret));
                let record = [secret as u8; 32];
                let mut b = identity.to_vec();
                b.extend_from_slice(&record);
                b.extend(sign(
                    signers,
                    &[0, 1],
                    &enroll_message(&me, index, &identity, &record),
                ));
                hex(&b)
            };
            let out = serde_json::json!({
                "rotate": rotate_body(&new_keys),
                "rotate_duplicate_keys": rotate_body(&dup_keys),
                "enroll_by_new_committee": enroll_by(&new, 10, 3000),
                "enroll_by_old_committee": enroll_by(&keys, 10, 3001),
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
                    l.push(identity_commitment(&self::secret(2000)));
                    root_of(&l)
                }),
            });
            println!("{out}");
        }
        // Committee messages about upgrades, signed at the given counter by
        // the committee `bodies` rotates to.
        Some("upgrade") => {
            let me = address(&args[2]);
            let nonce: u64 = args[3].parse().unwrap();
            let code: [u8; 64] = unhex(&args[4]).try_into().unwrap();
            let new: Vec<SigningKey> = (0..3u8)
                .map(|i| SigningKey::from_secret(&[0x61 + i; 32]))
                .collect();
            let msg = propose_upgrade_message(&me, nonce, &code);
            let propose = |who: &[u8]| hex(&[code.to_vec(), sign(&new, who, &msg)].concat());
            println!(
                "{}",
                serde_json::json!({
                    "propose": propose(&[0, 1]),
                    "propose_one_signature": propose(&[0]),
                    "cancel": hex(&sign(&new, &[0, 1], &cancel_upgrade_message(&me, nonce))),
                    "lock": hex(&sign(&new, &[0, 1], &lock_message(&me, nonce))),
                })
            );
        }
        Some("init-contract") => {
            let mut d = vec![KIND_CONTRACT, 2, 3];
            for k in &keys {
                d.extend_from_slice(&k.public());
            }
            print!("{}", hex(&d));
        }
        // Two people enrolled in a contract-bound registry; the first links
        // one wallet, then moves to the other.
        Some("links") => {
            let (me, consumer) = (address(&args[2]), address(&args[3]));
            let (w1, w2) = (address(&args[4]), address(&args[5]));
            let ids = [1000u64, 1001].map(|x| identity_commitment(&secret(x)));
            let enrolls: Vec<String> = ids
                .iter()
                .enumerate()
                .map(|(i, id)| {
                    let mut b = [*id, [7; 32]].concat();
                    let msg = enroll_message(&me, i as u32, id, &[7; 32]);
                    b.extend(sign(&keys, &[0, 1], &msg));
                    hex(&b)
                })
                .collect();
            let link = |person: usize, account: &Address, seq: u32| {
                let sib = path(&ids, person).map(|b| digest_from_bytes(&b).unwrap());
                let (p, proof) = membership::prove(
                    &secret(1000 + person as u64),
                    person as u32,
                    &sib,
                    &scope_of(&me),
                    &link_signal(account, seq),
                    [0x70 + seq as u8; 32],
                );
                let mut b = [p.root, p.scope, p.nullifier, p.signal].concat();
                b.extend_from_slice(account);
                b.extend_from_slice(&seq.to_le_bytes());
                b.extend_from_slice(&proof);
                b
            };
            let first = link(0, &w1, 1);
            let mut stolen = first.clone();
            stolen[128..192].copy_from_slice(&w2);
            let mut bind = consumer.to_vec();
            let msg = bind_consumer_message(&me, 0, &consumer);
            bind.extend(sign(&keys, &[0, 1], &msg));
            let say = |account: &Address, seq: u32| {
                let mut b = first[64..96].to_vec();
                b.extend_from_slice(account);
                b.extend_from_slice(&seq.to_le_bytes());
                hex(&b)
            };
            println!(
                "{}",
                serde_json::json!({
                    "enroll": enrolls,
                    "bind": hex(&bind),
                    "first": hex(&first),
                    "stolen": hex(&stolen),
                    "move": hex(&link(0, &w2, 2)),
                    "second_person_same_wallet": hex(&link(1, &w2, 1)),
                    "announce": say(&w2, 2),
                    "announce_old": say(&w1, 1),
                    "nullifier": hex(&first[64..96]),
                    // A notice as the registry sends it, for forging.
                    "notice": hex(&Notice {
                        nullifier: [5; 32],
                        account: w1,
                        seq: 1,
                        time: 1_800_000_000,
                    }.to_bytes()),
                })
            );
        }
        _ => eprintln!("usage: see the top of this file"),
    }
}

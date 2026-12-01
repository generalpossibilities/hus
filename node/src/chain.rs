//! What a node reads from and writes to the chain: the record store's
//! records, the HUS registry's enrolments and next index, and the registry
//! enrolment it submits.
//!
//! The only backend here is the local AVM stand (`avm-local-stand`, SDK
//! 0.6.6), which runs on node1. On a network, reads go to an RPC endpoint
//! and the enrolment goes through a forwarder (external calls are
//! owner-signed on AVM); the layouts below stay the same.

use std::process::Command;

use serde_json::Value;
use sha2::{Digest, Sha256};

type Res<T> = Result<T, String>;

/// `chain.json`: `{"stand_bin", "state", "profile", "registry", "store"}`.
pub struct Chain {
    bin: String,
    state: String,
    profile: String,
    pub registry: String,
    pub store: String,
}

// Record store layout (avm/contracts/record-store/core).
const STORE_HEADER: usize = 640;
const STORE_SLOT_HEAD: usize = 33;
const STORE_RECORD_LEN: usize = 108;
const STORE_COUNT: usize = 116;
// Registry layout (avm/contracts/registry/core).
const REG_COUNT: usize = 80;
const REG_HEADER: usize = 2296;
const REG_ENTRY: usize = 65;
const TAG_ENROLL: u8 = 1;

pub struct StoreSlot {
    pub revoked: bool,
    pub commitment: [u8; 32],
    pub record: Vec<u8>,
}

fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}

pub fn address_bytes(a: &str) -> Res<[u8; 64]> {
    let (d, acc) = a.split_once(':').ok_or("address is dapp:account")?;
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&hex::decode(d).map_err(|e| e.to_string())?);
    out[32..].copy_from_slice(&hex::decode(acc).map_err(|e| e.to_string())?);
    Ok(out)
}

/// `SHA-256("HUS-RECORD-v2" ‖ registry ‖ record)`, as the record store computes it.
pub fn record_commitment(registry: &[u8; 64], record: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"HUS-RECORD-v2");
    h.update(registry);
    h.update(record);
    h.finalize().into()
}

/// The HUS registry's enrolment message (`registry/core::enroll_message`).
pub fn enroll_message(registry: &[u8; 64], index: u32, identity: &[u8; 32], record: &[u8; 32]) -> Vec<u8> {
    let mut m = b"HUS-REGISTRY-v1/enroll".to_vec();
    m.extend_from_slice(registry);
    m.extend_from_slice(&index.to_le_bytes());
    m.extend_from_slice(identity);
    m.extend_from_slice(record);
    m
}

/// A record store's slots, from its raw state.
pub fn parse_store(s: &[u8]) -> Res<Vec<StoreSlot>> {
    if s.len() < STORE_HEADER {
        return Err("record store state too short".into());
    }
    let (len, count) = (u32_at(s, STORE_RECORD_LEN) as usize, u32_at(s, STORE_COUNT) as usize);
    if s.len() < STORE_HEADER + count * (STORE_SLOT_HEAD + len) {
        return Err("record store state shorter than its count".into());
    }
    Ok((0..count)
        .map(|i| {
            let at = STORE_HEADER + i * (STORE_SLOT_HEAD + len);
            StoreSlot {
                revoked: s[at] != 0,
                commitment: s[at + 1..at + 33].try_into().unwrap(),
                record: s[at + 33..at + 33 + len].to_vec(),
            }
        })
        .collect())
}

/// A registry's next index and its enrolments, from its raw state.
pub fn parse_registry(s: &[u8]) -> Res<(u32, Vec<([u8; 32], [u8; 32])>)> {
    if s.len() < REG_HEADER {
        return Err("registry state too short".into());
    }
    let enrolled = s[REG_HEADER..]
        .chunks_exact(REG_ENTRY)
        .filter(|e| e[0] == TAG_ENROLL)
        .map(|e| (e[1..33].try_into().unwrap(), e[33..65].try_into().unwrap()))
        .collect();
    Ok((u32_at(s, REG_COUNT), enrolled))
}

impl Chain {
    pub fn open(path: &str) -> Res<Self> {
        let v: Value = serde_json::from_str(&std::fs::read_to_string(path).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        let s = |k: &str| v[k].as_str().map(str::to_string).ok_or(format!("chain.json: {k}"));
        Ok(Chain { bin: s("stand_bin")?, state: s("state")?, profile: s("profile")?, registry: s("registry")?, store: s("store")? })
    }

    /// One stand command. The stand takes an exclusive lease on its state
    /// file, so operators sharing it (all three on one machine) wait their turn.
    fn stand(&self, args: &[&str]) -> Res<Value> {
        for attempt in 0.. {
            let out = Command::new(&self.bin)
                .arg(args[0])
                .args(["--state", &self.state, "--wasmtime-profile", &self.profile])
                .args(&args[1..])
                .output()
                .map_err(|e| e.to_string())?;
            let v: Value = serde_json::from_slice(&out.stdout)
                .map_err(|_| format!("stand {}: {}", args[0], String::from_utf8_lossy(&out.stderr)))?;
            match v["error"].as_str() {
                Some(e) if e.contains("local-state lease") && attempt < 200 => {
                    std::thread::sleep(std::time::Duration::from_millis(50 + 25 * (attempt % 8)))
                }
                Some(e) if v["status"] == "error" => return Err(format!("stand {}: {e}", args[0])),
                _ => return Ok(v),
            }
        }
        unreachable!()
    }

    pub fn raw_state(&self, address: &str) -> Res<Vec<u8>> {
        let v = self.stand(&["inspect", "--account", address])?;
        hex::decode(v["raw_state"].as_str().ok_or("no raw_state")?).map_err(|e| e.to_string())
    }

    pub fn store_slots(&self) -> Res<Vec<StoreSlot>> {
        parse_store(&self.raw_state(&self.store)?)
    }

    /// The registry's next index and the (identity, record commitment)
    /// pairs it has enrolled.
    pub fn registry_enrolments(&self) -> Res<(u32, Vec<([u8; 32], [u8; 32])>)> {
        parse_registry(&self.raw_state(&self.registry)?)
    }

    /// Submit an enrolment (on the stand, signed by the registry's owner
    /// identity; on a network, through a forwarder).
    pub fn submit_enroll(&self, body: &[u8], block_time: u64) -> Res<Value> {
        let t = block_time.to_string();
        let (c, x) = ((block_time - 1).to_string(), (block_time + 3600).to_string());
        let args = serde_json::to_string(&format!("0x{}", hex::encode(body))).unwrap();
        self.stand(&[
            "call", "--address", &self.registry, "--method", "registry.enroll", "--args-json", &args,
            "--identity", "package-owner", "--extra-currencies", "", "--block-time", &t, "--created-at", &c,
            "--expire-at", &x, "--fuel-fee-shells", "1100",
        ])
    }
}

#[cfg(test)]
mod tests {
    //! The layouts above, checked against the contracts' own state machines.
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use hus_record_store_core as store;
    use hus_registry_core as reg;

    struct Env;
    impl store::Env for Env {
        fn ed25519_verify(&self, key: &[u8; 32], sig: &[u8; 64], msg: &[u8]) -> bool {
            ed25519_dalek::VerifyingKey::from_bytes(key)
                .and_then(|k| k.verify_strict(msg, &ed25519_dalek::Signature::from_bytes(sig)))
                .is_ok()
        }
        fn sha256(&self, data: &[u8]) -> [u8; 32] {
            Sha256::digest(data).into()
        }
    }
    impl reg::Env for Env {
        fn ed25519_verify(&self, key: &[u8; 32], sig: &[u8; 64], msg: &[u8]) -> bool {
            store::Env::ed25519_verify(self, key, sig, msg)
        }
        fn verify_membership(&self, _: &[u8; 128], _: &[u8]) -> bool {
            false
        }
    }

    #[test]
    fn layouts_match_the_contracts() {
        let keys: Vec<SigningKey> = (1..=3u8).map(|i| SigningKey::from_bytes(&[i; 32])).collect();
        let mut committee = vec![2u8, 3];
        keys.iter().for_each(|k| committee.extend_from_slice(k.verifying_key().as_bytes()));
        let owner = [9u8; 32];
        let mut registry = [0u8; 64];
        registry[..32].copy_from_slice(&[0x21; 32]);
        registry[32..].copy_from_slice(&[0x28; 32]);
        assert_eq!(reg::ENTRY, REG_ENTRY);
        assert_eq!(reg::HEADER_LEN, REG_HEADER);
        assert_eq!(reg::TAG_ENROLL, TAG_ENROLL);
        assert_eq!(store::HEADER_LEN, STORE_HEADER);
        assert_eq!(store::SLOT_HEAD, STORE_SLOT_HEAD);

        // Record store: three records, the middle one revoked.
        let len = 100usize;
        let mut init = registry.to_vec();
        init.extend_from_slice(&0u32.to_le_bytes());
        init.extend_from_slice(&(len as u32).to_le_bytes());
        init.extend_from_slice(&8u32.to_le_bytes());
        init.extend_from_slice(&committee);
        let mut st = store::init(&owner, &init).unwrap();
        let records: Vec<Vec<u8>> = (0..3u8).map(|i| vec![i + 1; len]).collect();
        for r in &records {
            st = store::append(&st, r, &Env).unwrap().apply(&st);
        }
        let msg = store::revoke_message(&registry, 1);
        let mut body = 1u32.to_le_bytes().to_vec();
        body.push(2);
        for i in 0..2 {
            body.push(i as u8);
            body.extend_from_slice(&keys[i].sign(&msg).to_bytes());
        }
        st = store::revoke(&st, &registry, &body, &Env).unwrap().apply(&st);
        let slots = parse_store(&st).unwrap();
        assert_eq!(slots.len(), 3);
        for (i, sl) in slots.iter().enumerate() {
            assert_eq!(sl.revoked, i == 1);
            assert_eq!(sl.record, records[i]);
            assert_eq!(sl.commitment, store::record_commitment(&Env, &registry, &records[i]));
            assert_eq!(sl.commitment, record_commitment(&registry, &records[i]));
        }

        // Registry: two enrolments signed as the node signs them.
        let mut init = [0u8; 32].to_vec();
        init[0] = 77;
        init.extend_from_slice(&committee);
        let mut rs = reg::init(&owner, &init).unwrap();
        for k in 0..2u32 {
            let mut identity = [0u8; 32];
            identity[0] = 5 + k as u8;
            let commitment = slots[k as usize * 2].commitment;
            let (index, _) = parse_registry(&rs).unwrap();
            assert_eq!(index, k);
            let msg = enroll_message(&registry, index, &identity, &commitment);
            assert_eq!(msg, reg::enroll_message(&registry, index, &identity, &commitment));
            let mut body = identity.to_vec();
            body.extend_from_slice(&commitment);
            body.push(2);
            for i in [0usize, 2] {
                body.push(i as u8);
                body.extend_from_slice(&keys[i].sign(&msg).to_bytes());
            }
            rs = reg::enroll(&rs, &registry, &body, &Env).unwrap().apply(&rs);
        }
        let (next, enrolled) = parse_registry(&rs).unwrap();
        assert_eq!(next, 2);
        assert_eq!(enrolled.len(), 2);
        assert_eq!(enrolled[1].1, slots[2].commitment);
        assert_eq!(enrolled[1].0[0], 6);
    }
}

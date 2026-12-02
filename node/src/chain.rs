//! What a node reads from and writes to the chain: the HUS registry's
//! enrolments (identity, record commitment) and next index, and the
//! enrolment it submits. The records themselves live on the nodes
//! ([`crate::store`]); the registry's commitments are their fingerprints.
//!
//! Two backends, chosen by `chain.json`:
//!
//! - **the local AVM stand** (`avm-local-stand`, SDK 0.6.6) on this machine:
//!   `{"stand_bin", "state", "profile", "registry"}`;
//! - **an RPC endpoint**: `{"rpc": "http://host:port", "registry"}`. Today
//!   that is `njd-node chain-serve` in front of node1's stand, so operators
//!   on other machines share one chain; on the AVM network it becomes the
//!   network's API for reads and the forwarder for submissions (external
//!   calls are owner-signed on AVM). The layouts below stay the same.
//!
//! RPC: `GET /state?address=…` → `{"raw_state": hex}`;
//! `POST /call` `{"address", "method", "body": hex, "block_time"}` → the
//! stand's result.

use std::process::Command;

use serde_json::Value;
use sha2::{Digest, Sha256};

type Res<T> = Result<T, String>;

enum Backend {
    Stand { bin: String, state: String, profile: String },
    Rpc { url: String },
    /// Acki Nacki's public AVM test network: reads from the Block Manager,
    /// sends to the node, signed with the registry's owner key.
    Shellnet { node: String, reader: String, stand_bin: String, profile: String, owner_key: String, acab: String },
}

/// `chain.json`: the stand's files, or an RPC URL; the HUS registry; and
/// optionally the node registry whose committee runs the jobs.
pub struct Chain {
    backend: Backend,
    pub registry: String,
    pub node_registry: Option<String>,
    /// Registry calls go to this forwarder (`njd-node forwarder`), which
    /// holds the owner key, instead of being signed here.
    pub forwarder: Option<String>,
}
// Registry layout (avm/contracts/registry/core).
const REG_COUNT: usize = 80;
const REG_HEADER: usize = 2296;
const REG_ENTRY: usize = 65;
const TAG_ENROLL: u8 = 1;
const TAG_REVOKE: u8 = 2;
const REG_NONCE: usize = 72;

fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}

pub fn address_bytes(a: &str) -> Res<[u8; 64]> {
    let (d, acc) = a.split_once(':').ok_or("address is dapp:account")?;
    let part = |h: &str| -> Res<[u8; 32]> {
        hex::decode(h).ok().and_then(|b| b.try_into().ok()).ok_or_else(|| format!("address part {h} is not 32 bytes of hex"))
    };
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&part(d)?);
    out[32..].copy_from_slice(&part(acc)?);
    Ok(out)
}

/// `SHA-256("HUS-RECORD-v2" ‖ registry ‖ record)`: a record's fingerprint,
/// as the registry holds it (and the on-chain record store computes it).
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

/// A Shellnet account's data (the contract's state), from the Block
/// Manager's `GET /v2/account`: the payload `02000000`, then fixed-width
/// little-endian fields (avm-sdk docs/network.md), the data last.
fn shellnet_data(reader: &str, address: &str) -> Res<Vec<u8>> {
    use base64::Engine;
    let (dapp, account) = address.split_once(':').ok_or("address is dapp:account")?;
    let url = format!("{reader}/v2/account?account_id={account}&dapp_id={dapp}");
    let out = Command::new("curl").args(["-sS", "--max-time", "30", "-w", "\n%{http_code}", &url]).output().map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&out.stdout);
    let (body, code) = text.rsplit_once('\n').ok_or("shellnet read: no answer")?;
    if code.trim() != "200" {
        return Err(format!("shellnet read {address}: HTTP {}", code.trim()));
    }
    let v: Value = serde_json::from_str(body).map_err(|e| format!("shellnet read: {e}"))?;
    let b = base64::engine::general_purpose::STANDARD.decode(v["boc"].as_str().ok_or("shellnet read: no boc")?).map_err(|e| e.to_string())?;
    let mut at = 0usize;
    let mut take = |n: usize| -> Res<&[u8]> {
        let s = b.get(at..at + n).ok_or("shellnet read: truncated account")?;
        at += n;
        Ok(s)
    };
    if take(4)? != [2, 0, 0, 0] {
        return Err("shellnet read: not an AVM account".into());
    }
    take(32 + 32 + 4 + 4)?; // account hash, id, storage used, last paid
    if take(1)?[0] == 1 {
        take(16)?; // storage due
    }
    take(8)?; // last transaction lt
    let n = u64::from_le_bytes(take(8)?.try_into().unwrap()) as usize;
    take(n * 20)?; // balances
    if take(1)?[0] == 1 {
        take(32)?; // init code hash
    }
    let state = u32::from_le_bytes(take(4)?.try_into().unwrap());
    if state == 2 {
        take(32)?;
    }
    if state != 1 {
        return Err(format!("shellnet read {address}: account not active (state {state})"));
    }
    if take(1)?[0] == 1 {
        take(32)?; // code hash
    }
    if take(1)?[0] == 1 {
        take(32)?; // data hash
    }
    if take(1)?[0] != 1 {
        return Err("shellnet read: no data".into());
    }
    let len = u64::from_le_bytes(take(8)?.try_into().unwrap()) as usize;
    Ok(take(len)?.to_vec())
}

/// A registry's state as the committee needs it.
pub struct RegistryView {
    /// The next enrolment index (revocations don't reuse indices).
    pub count: u32,
    /// For revoke signatures.
    pub nonce: u64,
    /// Enrolled and not revoked: `(registry index, identity, record commitment)`.
    pub active: Vec<(u32, [u8; 32], [u8; 32])>,
    /// Record commitments of removed (revoked) enrolments. They are still
    /// compared, and their records and shares kept: removing a slot never
    /// lets its person enrol again.
    pub revoked: Vec<[u8; 32]>,
    /// Every enrolment in index order, removed ones included.
    pub all: Vec<([u8; 32], [u8; 32])>,
    pub raw: Vec<u8>,
}

impl RegistryView {
    /// `(identity, record commitment)` of every enrolment, removed ones
    /// included, in index order: what a new record is compared against.
    pub fn enrolled(&self) -> Vec<([u8; 32], [u8; 32])> {
        self.all.clone()
    }
}

pub fn parse_registry_view(s: &[u8]) -> Res<RegistryView> {
    if s.len() < REG_HEADER {
        return Err("registry state too short".into());
    }
    let mut all: Vec<([u8; 32], [u8; 32], bool)> = Vec::new();
    for e in s[REG_HEADER..].chunks_exact(REG_ENTRY) {
        match e[0] {
            TAG_ENROLL => all.push((e[1..33].try_into().unwrap(), e[33..65].try_into().unwrap(), false)),
            TAG_REVOKE => {
                let i = u32_at(e, 1) as usize;
                all.get_mut(i).ok_or("a revocation names no enrolment")?.2 = true;
            }
            _ => {}
        }
    }
    let active = all.iter().enumerate().filter(|(_, x)| !x.2).map(|(k, x)| (k as u32, x.0, x.1)).collect();
    let revoked = all.iter().filter(|x| x.2).map(|x| x.1).collect();
    let nonce = u64::from_le_bytes(s[REG_NONCE..REG_NONCE + 8].try_into().unwrap());
    let all = all.iter().map(|x| (x.0, x.1)).collect();
    Ok(RegistryView { count: u32_at(s, REG_COUNT), nonce, active, revoked, all, raw: s.to_vec() })
}

/// A registry's next index and its active enrolments, from its raw state.
pub fn parse_registry(s: &[u8]) -> Res<(u32, Vec<([u8; 32], [u8; 32])>)> {
    let v = parse_registry_view(s)?;
    Ok((v.count, v.enrolled()))
}

/// The registry's revoke message (`registry/core::revoke_message`).
pub fn revoke_message(registry: &[u8; 64], nonce: u64, index: u32) -> Vec<u8> {
    hus_registry_core::revoke_message(registry, nonce, index)
}

/// The 20 siblings of leaf `index` (leaf upwards, 32 bytes each), as the
/// registry's revoke checks them against its root.
pub fn revoke_path(raw: &[u8], index: u32) -> Res<Vec<u8>> {
    use hus_registry_core::field::Fr;
    use hus_registry_core::poseidon::{node, Spec};
    use hus_registry_core::tree::{zero, DEPTH};
    let leaves = hus_registry_core::leaves(raw).map_err(|e| format!("registry leaves: {e:?}"))?;
    if index as usize >= leaves.len() {
        return Err("no such leaf".into());
    }
    let sp = Spec::new();
    let mut level: Vec<Fr> = leaves.iter().map(Fr::from_le).collect();
    let mut idx = index as usize;
    let mut out = Vec::with_capacity(32 * DEPTH);
    for h in 0..DEPTH {
        let sib = level.get(idx ^ 1).copied().unwrap_or_else(|| zero(h));
        out.extend_from_slice(&sib.to_le());
        level = level.chunks(2).map(|c| node(&sp, &c[0], c.get(1).unwrap_or(&zero(h)))).collect();
        idx >>= 1;
    }
    Ok(out)
}

impl Chain {
    pub fn open(path: &str) -> Res<Self> {
        let v: Value = serde_json::from_str(&std::fs::read_to_string(path).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        let s = |k: &str| v[k].as_str().map(str::to_string).ok_or(format!("chain.json: {k}"));
        let backend = if let Some(sn) = v.get("shellnet") {
            let f = |k: &str| sn[k].as_str().map(str::to_string).ok_or(format!("chain.json: shellnet.{k}"));
            // Signing fields only where calls are signed here (the forwarder).
            let o = |k: &str| sn[k].as_str().unwrap_or_default().to_string();
            Backend::Shellnet {
                node: f("node")?,
                reader: f("reader")?.trim_end_matches('/').to_string(),
                stand_bin: o("stand_bin"),
                profile: o("profile"),
                owner_key: o("owner_key"),
                acab: o("acab"),
            }
        } else {
            match v["rpc"].as_str() {
                Some(url) => Backend::Rpc { url: url.trim_end_matches('/').to_string() },
                None => Backend::Stand { bin: s("stand_bin")?, state: s("state")?, profile: s("profile")? },
            }
        };
        Ok(Chain {
            backend,
            registry: v["registry"].as_str().unwrap_or_default().to_string(),
            node_registry: v["node_registry"].as_str().map(str::to_string),
            forwarder: v["forwarder"].as_str().map(|u| u.trim_end_matches('/').to_string()),
        })
    }

    /// The HUS registry's committee: threshold and keys in signature order.
    pub fn hus_committee(&self) -> Res<(usize, Vec<[u8; 32]>)> {
        hus_registry_core::committee_of(&self.raw_state(&self.registry)?).map_err(|e| format!("registry committee: {e:?}"))
    }

    /// The node registry's current epoch, threshold and committee signing
    /// keys in drawn order; `None` without a node registry.
    pub fn node_committee(&self) -> Res<Option<(u64, u8, Vec<[u8; 32]>)>> {
        let Some(nr) = &self.node_registry else { return Ok(None) };
        let (epoch, t, members) =
            njd_node_registry_core::committee(&self.raw_state(nr)?).map_err(|e| format!("node registry: {e:?}"))?;
        Ok(Some((epoch, t, members.into_iter().map(|m| m.1).collect())))
    }

    /// Whether this is a stand on this machine (what `chain-serve` serves).
    pub fn is_stand(&self) -> bool {
        matches!(self.backend, Backend::Stand { .. })
    }

    /// One stand command. The stand takes an exclusive lease on its state
    /// file, so operators sharing it (all three on one machine) wait their turn.
    fn stand(&self, args: &[&str]) -> Res<Value> {
        let Backend::Stand { bin, state, profile } = &self.backend else {
            return Err("not a stand backend".into());
        };
        for attempt in 0.. {
            let out = Command::new(bin)
                .arg(args[0])
                .args(["--state", state, "--wasmtime-profile", profile])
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
        let v = match &self.backend {
            Backend::Stand { .. } => self.stand(&["inspect", "--account", address])?,
            Backend::Shellnet { reader, .. } => return shellnet_data(reader, address),
            Backend::Rpc { url } => ureq::get(&format!("{url}/state"))
                .query("address", address)
                .call()
                .map_err(|e| format!("chain rpc: {e}"))?
                .into_json()
                .map_err(|e| format!("chain rpc: {e}"))?,
        };
        hex::decode(v["raw_state"].as_str().ok_or("no raw_state")?).map_err(|e| e.to_string())
    }

    /// A call to `method` of `address` with a byte body: through the stand
    /// (as the owner identity) or the RPC endpoint.
    pub fn call(&self, address: &str, method: &str, body: &[u8], block_time: u64) -> Res<Value> {
        if let (Some(url), Some(m)) = (&self.forwarder, method.strip_prefix("registry.")) {
            if address != self.registry {
                return Err("the forwarder relays only this registry's calls".into());
            }
            return match ureq::post(&format!("{url}/registry/{m}")).send_string(&hex::encode(body)) {
                Ok(r) => r.into_json().map_err(|e| format!("forwarder: {e}")),
                Err(ureq::Error::Status(_, r)) => Ok(r.into_json().unwrap_or_else(|e| serde_json::json!({"status": "refused", "error": e.to_string()}))),
                Err(e) => Err(format!("forwarder: {e}")),
            };
        }
        match &self.backend {
            Backend::Stand { .. } => {
                let t = block_time.to_string();
                let (c, x) = ((block_time - 1).to_string(), (block_time + 3600).to_string());
                let args = serde_json::to_string(&format!("0x{}", hex::encode(body))).unwrap();
                self.stand(&[
                    "call", "--address", address, "--method", method, "--args-json", &args, "--identity", "package-owner",
                    "--extra-currencies", "", "--block-time", &t, "--created-at", &c, "--expire-at", &x, "--fuel-fee-shells", "1100",
                ])
            }
            Backend::Shellnet { node, stand_bin, profile, owner_key, acab, .. } => {
                if owner_key.is_empty() {
                    return Err("no owner key here: name a forwarder in chain.json".into());
                }
                // Owner-signed external call; then wait until the finalized
                // state shows it, since callers read the registry right after.
                let before = self.raw_state(address).ok();
                let args = serde_json::to_string(&format!("0x{}", hex::encode(body))).unwrap();
                let out = Command::new(stand_bin)
                    .args(["network-call", "--endpoint", node, "--wasmtime-profile", profile, "--key", owner_key, "--address", address])
                    .args(["--acab", acab, "--method", method, "--args-json", &args, "--fuel-fee-shells", "100000"])
                    .output()
                    .map_err(|e| e.to_string())?;
                let mut v: Value = serde_json::from_slice(&out.stdout)
                    .map_err(|_| format!("network-call: {}", String::from_utf8_lossy(&out.stderr)))?;
                let consumed = v["outcome"]["status"] == "consumed";
                let mut applied = false;
                for _ in 0..60 {
                    if !consumed {
                        break;
                    }
                    if self.raw_state(address).ok() != before {
                        applied = true;
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_secs(2));
                }
                v["applied"] = Value::Bool(applied);
                v["status"] = Value::String(if applied { "ok" } else { "not applied" }.into());
                Ok(v)
            }
            Backend::Rpc { url } => ureq::post(&format!("{url}/call"))
                .send_json(serde_json::json!({"address": address, "method": method, "body": hex::encode(body), "block_time": block_time}))
                .map_err(|e| format!("chain rpc: {e}"))?
                .into_json()
                .map_err(|e| format!("chain rpc: {e}")),
        }
    }

    /// The registry's next index and the (identity, record commitment)
    /// pairs it has enrolled.
    pub fn registry_enrolments(&self) -> Res<(u32, Vec<([u8; 32], [u8; 32])>)> {
        parse_registry(&self.raw_state(&self.registry)?)
    }

    pub fn registry_view(&self) -> Res<RegistryView> {
        parse_registry_view(&self.raw_state(&self.registry)?)
    }

    /// Submit a revocation: `index ‖ 20 siblings ‖ signatures`.
    pub fn submit_revoke(&self, body: &[u8], block_time: u64) -> Res<Value> {
        self.call(&self.registry, "registry.revoke", body, block_time)
    }

    /// Submit an enrolment (on the stand, signed by the registry's owner
    /// identity; on a network, through a forwarder).
    pub fn submit_enroll(&self, body: &[u8], block_time: u64) -> Res<Value> {
        self.call(&self.registry, "registry.enroll", body, block_time)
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

        // Record commitments as the on-chain record store computes them.
        let records: Vec<Vec<u8>> = (0..3u8).map(|i| vec![i + 1; 100]).collect();
        let commitments: Vec<[u8; 32]> = records.iter().map(|r| record_commitment(&registry, r)).collect();
        for (r, c) in records.iter().zip(&commitments) {
            assert_eq!(*c, store::record_commitment(&Env, &registry, r));
        }

        // Registry: two enrolments signed as the node signs them.
        let mut init = [0u8; 32].to_vec();
        init[0] = 77;
        init.extend_from_slice(&committee);
        let mut rs = reg::init(&owner, &init).unwrap();
        for k in 0..3u32 {
            let mut identity = [0u8; 32];
            identity[0] = 5 + k as u8;
            let commitment = commitments[[0, 2, 1][k as usize]];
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
        assert_eq!(next, 3);
        assert_eq!(enrolled.len(), 3);
        assert_eq!(enrolled[1].1, commitments[2]);
        assert_eq!(enrolled[1].0[0], 6);

        // Revoke index 1 with the path the node computes: the registry's own
        // state machine must accept it, and the view must drop it.
        let view = parse_registry_view(&rs).unwrap();
        let msg = revoke_message(&registry, view.nonce, 1);
        let mut body = 1u32.to_le_bytes().to_vec();
        body.extend(revoke_path(&view.raw, 1).unwrap());
        body.push(2);
        for i in [1usize, 2] {
            body.push(i as u8);
            body.extend_from_slice(&keys[i].sign(&msg).to_bytes());
        }
        rs = reg::revoke(&rs, &registry, &body, &Env).unwrap().apply(&rs);
        let view = parse_registry_view(&rs).unwrap();
        assert_eq!(view.count, 3, "indices aren't reused");
        assert_eq!(view.active.iter().map(|a| a.0).collect::<Vec<_>>(), vec![0, 2]);
        assert_eq!(view.revoked, vec![commitments[2]]);
        assert_eq!(view.enrolled().len(), 3, "the removed one is still compared");
        // A stale path (index 2's, given for index 0) is refused.
        let msg = revoke_message(&registry, view.nonce, 0);
        let mut bad = 0u32.to_le_bytes().to_vec();
        bad.extend(revoke_path(&view.raw, 2).unwrap());
        bad.push(2);
        for i in [0usize, 1] {
            bad.push(i as u8);
            bad.extend_from_slice(&keys[i].sign(&msg).to_bytes());
        }
        assert!(reg::revoke(&rs, &registry, &bad, &Env).is_err());
    }
}

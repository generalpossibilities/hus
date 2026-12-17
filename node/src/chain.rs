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
//!   on other machines share one chain;
//! - **Shellnet**, Acki Nacki's public AVM test network.
//!
//! **No one holds a key over the registries.** Their owner key slot is zero,
//! so the network refuses every external call to them. An operator submits
//! a committee-signed call from **its own wallet** (`"wallet"` in
//! `chain.json`), which sends it to the registry as an internal message
//! and pays the fee; the registry checks the committee's signatures itself.
//!
//! RPC: `GET /state?address=…` → `{"raw_state": hex}`;
//! `POST /call` `{"address", "method", "body": hex, "block_time"}` → the
//! stand's result.

use std::process::Command;

use serde_json::Value;
use sha2::{Digest, Sha256};

type Res<T> = Result<T, String>;

enum Backend {
    Stand {
        bin: String,
        state: String,
        profile: String,
    },
    Rpc {
        url: String,
    },
    /// Acki Nacki's public AVM test network: reads from the Block Manager,
    /// sends to the node.
    Shellnet {
        node: String,
        reader: String,
        stand_bin: String,
        profile: String,
    },
}

/// This operator's own wallet (the SDK's example wallet): its address and,
/// on a network, the file of its owner key and the wallet's ABI. On the
/// stand the stand's `user` identity signs.
pub struct Wallet {
    pub address: String,
    key: String,
    acab: String,
}

/// Registry method ids (from the contract's ABI; the names' hashes).
fn method_id(method: &str) -> Res<u64> {
    Ok(match method {
        "registry.enroll" => 0x408531d241c4df13,
        "registry.revoke" => 0x1d03c17636abaac4,
        "registry.rotate" => 0x9bfbad8c5d162604,
        "registry.signup" => 0xdb5c5cf4420b7e5a,
        "registry.bind_consumer" => 0xd2b0031e9ee3e84a,
        "registry.propose_upgrade" => 0xaa004fdd4caf646a,
        "registry.cancel_upgrade" => 0xef6823dbdbe1ec54,
        "registry.lock" => 0x59e0194514a0c7d8,
        // The network's own id for a code upgrade (the SDK's
        // CODE_UPGRADE_METHOD_ID), not a name's hash.
        "registry.upgrade" => 0xc2c6c51bc610249d,
        _ => return Err(format!("no method id for {method}")),
    })
}

/// `wallet.send`'s argument: destination ‖ method id ‖ the internal
/// message's FUEL reserve ‖ callback ‖ no extra currencies ‖ the call's ABI
/// bytes (length-prefixed body).
fn wallet_send_args(dest: &str, method: &str, body: &[u8]) -> Res<String> {
    let mut a = address_bytes(dest)?.to_vec();
    a.extend_from_slice(&method_id(method)?.to_le_bytes());
    a.extend_from_slice(&100_000u128.to_le_bytes());
    a.push(1);
    a.push(0);
    a.extend_from_slice(&(body.len() as u32).to_le_bytes());
    a.extend_from_slice(body);
    Ok(serde_json::to_string(&format!("0x{}", hex::encode(a))).unwrap())
}

/// `chain.json`: the stand's files, or an RPC URL; the HUS registry; and
/// optionally the node registry whose committee runs the jobs.
pub struct Chain {
    backend: Backend,
    pub registry: String,
    pub node_registry: Option<String>,
    pub wallet: Option<Wallet>,
}
// Registry layout (avm/contracts/registry/core).
const REG_COUNT: usize = 80;
const REG_HEADER: usize = 2942;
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
        hex::decode(h)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| format!("address part {h} is not 32 bytes of hex"))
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
pub fn enroll_message(
    registry: &[u8; 64],
    index: u32,
    identity: &[u8; 32],
    record: &[u8; 32],
) -> Vec<u8> {
    let mut m = b"HUS-REGISTRY-v1/enroll".to_vec();
    m.extend_from_slice(registry);
    m.extend_from_slice(&index.to_le_bytes());
    m.extend_from_slice(identity);
    m.extend_from_slice(record);
    m
}

/// A Shellnet account's data (the contract's state), from the Block
/// Manager's `GET /v2/account`, decoded as the HUS app decodes it
/// (`hus_sdk::app::account_data`).
fn shellnet_data(reader: &str, address: &str) -> Res<Vec<u8>> {
    use base64::Engine;
    let (dapp, account) = address.split_once(':').ok_or("address is dapp:account")?;
    let url = format!("{reader}/v2/account?account_id={account}&dapp_id={dapp}");
    let out = Command::new("curl")
        .args(["-sS", "--max-time", "30", "-w", "\n%{http_code}", &url])
        .output()
        .map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&out.stdout);
    let (body, code) = text.rsplit_once('\n').ok_or("shellnet read: no answer")?;
    if code.trim() != "200" {
        return Err(format!("shellnet read {address}: HTTP {}", code.trim()));
    }
    let v: Value = serde_json::from_str(body).map_err(|e| format!("shellnet read: {e}"))?;
    let b = base64::engine::general_purpose::STANDARD
        .decode(v["boc"].as_str().ok_or("shellnet read: no boc")?)
        .map_err(|e| e.to_string())?;
    hus_sdk::app::account_data(&b).map_err(|e| format!("shellnet read {address}: {e}"))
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
    for e in s[REG_HEADER..].as_chunks::<REG_ENTRY>().0 {
        match e[0] {
            TAG_ENROLL => all.push((
                e[1..33].try_into().unwrap(),
                e[33..65].try_into().unwrap(),
                false,
            )),
            TAG_REVOKE => {
                let i = u32_at(e, 1) as usize;
                all.get_mut(i).ok_or("a revocation names no enrolment")?.2 = true;
            }
            _ => {}
        }
    }
    let active = all
        .iter()
        .enumerate()
        .filter(|(_, x)| !x.2)
        .map(|(k, x)| (k as u32, x.0, x.1))
        .collect();
    let revoked = all.iter().filter(|x| x.2).map(|x| x.1).collect();
    let nonce = u64::from_le_bytes(s[REG_NONCE..REG_NONCE + 8].try_into().unwrap());
    let all = all.iter().map(|x| (x.0, x.1)).collect();
    Ok(RegistryView {
        count: u32_at(s, REG_COUNT),
        nonce,
        active,
        revoked,
        all,
        raw: s.to_vec(),
    })
}

/// What a registry call is meant to do, checked on the registry's state:
/// a submission counts as landed only when its own effect is there.
#[derive(Debug, Clone, PartialEq)]
pub enum Intent {
    /// This enrolment at this index.
    Enroll {
        index: u32,
        identity: [u8; 32],
        record: [u8; 32],
    },
    /// The slot holding this record, removed.
    Revoke { index: u32, record: [u8; 32] },
    /// Exactly this committee and threshold, with the nonce moved past `nonce`.
    Rotate {
        nonce: u64,
        t: u8,
        keys: Vec<[u8; hus_hybrid_sig::KEY]>,
    },
    /// This nullifier signed up, bound to this signal; never landed if the
    /// nullifier had already signed up before (the registry refuses it).
    Signup {
        nullifier: [u8; 32],
        signal: [u8; 32],
        used_before: bool,
    },
    /// An approved change to the registry itself (`crate::approve`): the
    /// consumer, or a step of a code upgrade. `what` is what it names.
    Admin {
        method: String,
        nonce: u64,
        what: Vec<u8>,
    },
}

impl Intent {
    /// The intent of `method` with `body`, against the state it was signed on.
    pub fn of(method: &str, body: &[u8], before: &[u8]) -> Res<Intent> {
        let view = parse_registry_view(before)?;
        let a32 = |b: &[u8], at: usize| -> Res<[u8; 32]> {
            b.get(at..at + 32)
                .and_then(|x| x.try_into().ok())
                .ok_or_else(|| "short body".into())
        };
        match method {
            "registry.enroll" => Ok(Intent::Enroll {
                index: view.count,
                identity: a32(body, 0)?,
                record: a32(body, 32)?,
            }),
            "registry.revoke" => {
                let index =
                    u32::from_le_bytes(body.get(..4).ok_or("short body")?.try_into().unwrap());
                let record = view
                    .all
                    .get(index as usize)
                    .ok_or("revoke: no such slot")?
                    .1;
                Ok(Intent::Revoke { index, record })
            }
            "registry.rotate" => {
                let (&t, rest) = body.split_first().ok_or("short body")?;
                let n = *rest.first().ok_or("short body")? as usize;
                const K: usize = hus_hybrid_sig::KEY;
                let keys = (0..n)
                    .map(|k| {
                        rest.get(1 + K * k..1 + K * (k + 1))
                            .and_then(|x| x.try_into().ok())
                            .ok_or_else(|| "short body".into())
                    })
                    .collect::<Res<Vec<[u8; K]>>>()?;
                Ok(Intent::Rotate {
                    nonce: view.nonce,
                    t,
                    keys,
                })
            }
            // root ‖ scope ‖ nullifier ‖ signal ‖ proof
            "registry.signup" => {
                let nullifier = a32(body, 64)?;
                let used = hus_registry_core::signups(before)
                    .map_err(|e| format!("registry sign-ups: {e:?}"))?;
                Ok(Intent::Signup {
                    nullifier,
                    signal: a32(body, 96)?,
                    used_before: used.iter().any(|s| s.0 == nullifier),
                })
            }
            "registry.bind_consumer" | "registry.propose_upgrade" | "registry.upgrade" => {
                Ok(Intent::Admin {
                    method: method.into(),
                    nonce: view.nonce,
                    what: body.get(..64).ok_or("short body")?.to_vec(),
                })
            }
            "registry.cancel_upgrade" | "registry.lock" => Ok(Intent::Admin {
                method: method.into(),
                nonce: view.nonce,
                what: Vec::new(),
            }),
            m => Err(format!("no intent for {m}")),
        }
    }

    /// Whether `raw` (the registry's state) shows this intent done.
    pub fn landed(&self, raw: &[u8]) -> bool {
        let Ok(view) = parse_registry_view(raw) else {
            return false;
        };
        match self {
            Intent::Enroll {
                index,
                identity,
                record,
            } => view.all.get(*index as usize) == Some(&(*identity, *record)),
            Intent::Revoke { index, record } => {
                view.all.get(*index as usize).map(|e| e.1) == Some(*record)
                    && !view.active.iter().any(|a| a.0 == *index)
            }
            Intent::Rotate { nonce, t, keys } => {
                view.nonce > *nonce
                    && hus_registry_core::committee_of(raw).ok()
                        == Some((*t as usize, keys.clone()))
            }
            Intent::Admin {
                method,
                nonce,
                what,
            } => {
                use hus_registry_core as reg;
                let pending = reg::pending_upgrade(raw)
                    .ok()
                    .flatten()
                    .map(|p| [p.code_id, p.code_hash].concat());
                let approved = view.nonce > *nonce;
                match method.as_str() {
                    "registry.bind_consumer" => {
                        approved
                            && reg::consumer(raw).ok().flatten().map(|c| c.to_vec())
                                == Some(what.clone())
                    }
                    "registry.propose_upgrade" => approved && pending == Some(what.clone()),
                    "registry.cancel_upgrade" => approved && pending.is_none(),
                    "registry.lock" => approved && reg::locked(raw) == Ok(true),
                    // The proposal it ran is gone, without a cancellation.
                    "registry.upgrade" => view.nonce == *nonce && pending.is_none(),
                    _ => false,
                }
            }
            Intent::Signup {
                nullifier,
                signal,
                used_before,
            } => {
                !used_before
                    && hus_registry_core::signups(raw)
                        .map(|s| s.contains(&(*nullifier, *signal)))
                        .unwrap_or(false)
            }
        }
    }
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
    let leaves = hus_registry_core::leaves(raw).map_err(|e| format!("registry leaves: {e:?}"))?;
    if index as usize >= leaves.len() {
        return Err("no such leaf".into());
    }
    Ok(hus_registry_core::path(&leaves, index as usize).concat())
}

impl Chain {
    pub fn open(path: &str) -> Res<Self> {
        let v: Value =
            serde_json::from_str(&std::fs::read_to_string(path).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
        let s = |k: &str| {
            v[k].as_str()
                .map(str::to_string)
                .ok_or(format!("chain.json: {k}"))
        };
        let backend = if let Some(sn) = v.get("shellnet") {
            let f = |k: &str| {
                sn[k]
                    .as_str()
                    .map(str::to_string)
                    .ok_or(format!("chain.json: shellnet.{k}"))
            };
            Backend::Shellnet {
                node: f("node")?,
                reader: f("reader")?.trim_end_matches('/').to_string(),
                stand_bin: sn["stand_bin"].as_str().unwrap_or_default().to_string(),
                profile: sn["profile"].as_str().unwrap_or_default().to_string(),
            }
        } else {
            match v["rpc"].as_str() {
                Some(url) => Backend::Rpc {
                    url: url.trim_end_matches('/').to_string(),
                },
                None => Backend::Stand {
                    bin: s("stand_bin")?,
                    state: s("state")?,
                    profile: s("profile")?,
                },
            }
        };
        Ok(Chain {
            backend,
            registry: v["registry"].as_str().unwrap_or_default().to_string(),
            node_registry: v["node_registry"].as_str().map(str::to_string),
            wallet: v["wallet"]["address"].as_str().map(|a| Wallet {
                address: a.to_string(),
                key: v["wallet"]["key"].as_str().unwrap_or_default().to_string(),
                acab: v["wallet"]["acab"].as_str().unwrap_or_default().to_string(),
            }),
        })
    }

    /// The HUS registry's committee: threshold and keys in signature order.
    pub fn hus_committee(&self) -> Res<(usize, Vec<[u8; hus_hybrid_sig::KEY]>)> {
        hus_registry_core::committee_of(&self.raw_state(&self.registry)?)
            .map_err(|e| format!("registry committee: {e:?}"))
    }

    /// The node registry's current epoch, threshold and committee signing
    /// keys in drawn order; `None` without a node registry.
    pub fn node_committee(&self) -> Res<Option<(u64, u8, Vec<[u8; hus_hybrid_sig::KEY]>)>> {
        let Some(nr) = &self.node_registry else {
            return Ok(None);
        };
        let raw = self.raw_state(nr)?;
        let (epoch, t, members) =
            njd_node_registry_core::committee(&raw).map_err(|e| format!("node registry: {e:?}"))?;
        // A shortfall keeps the previous holders; no job or hand-over runs on
        // a committee short of its size.
        let short =
            njd_node_registry_core::shortfall(&raw).map_err(|e| format!("node registry: {e:?}"))?;
        if short > 0 {
            return Err(format!("the node registry's committee is {short} member(s) short; waiting for eligible nodes"));
        }
        Ok(Some((epoch, t, members.into_iter().map(|m| m.1).collect())))
    }

    /// Whether this is a stand on this machine (what `chain-serve` serves).
    pub fn is_stand(&self) -> bool {
        matches!(self.backend, Backend::Stand { .. })
    }

    /// One stand command. The stand takes an exclusive lease on its state
    /// file, so operators sharing it (all three on one machine) wait their turn.
    fn stand(&self, args: &[&str]) -> Res<Value> {
        let Backend::Stand {
            bin,
            state,
            profile,
        } = &self.backend
        else {
            return Err("not a stand backend".into());
        };
        for attempt in 0.. {
            let out = Command::new(bin)
                .arg(args[0])
                .args(["--state", state, "--wasmtime-profile", profile])
                .args(&args[1..])
                .output()
                .map_err(|e| e.to_string())?;
            let v: Value = serde_json::from_slice(&out.stdout).map_err(|_| {
                format!(
                    "stand {}: {}",
                    args[0],
                    String::from_utf8_lossy(&out.stderr)
                )
            })?;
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

    /// A call to `method` of `address` with a byte body, sent by this
    /// operator's wallet as an internal message (on the stand or a network),
    /// or through the RPC endpoint, which sends it with its own. Waits until
    /// the registry's state shows it, since callers read it right after.
    /// Submit a registry call and report whether its own effect is on chain
    /// (`Intent`): not merely some change, and a failed read is no change.
    pub fn call(&self, address: &str, method: &str, body: &[u8], block_time: u64) -> Res<Value> {
        if let Backend::Rpc { url } = &self.backend {
            let intent = Intent::of(method, body, &self.raw_state(address)?)?;
            let mut v: Value = ureq::post(&format!("{url}/call"))
                .send_json(serde_json::json!({"address": address, "method": method, "body": hex::encode(body), "block_time": block_time}))
                .map_err(|e| format!("chain rpc: {e}"))?
                .into_json()
                .map_err(|e| format!("chain rpc: {e}"))?;
            let landed = self
                .raw_state(address)
                .map(|r| intent.landed(&r))
                .unwrap_or(false);
            v["applied"] = Value::Bool(landed);
            v["status"] = Value::String(if landed { "ok" } else { "not applied" }.into());
            return Ok(v);
        }
        let w = self
            .wallet
            .as_ref()
            .ok_or("no wallet in chain.json: an operator submits from its own wallet")?;
        let args = wallet_send_args(address, method, body)?;
        let intent = Intent::of(method, body, &self.raw_state(address)?)?;
        let mut v = match &self.backend {
            Backend::Stand { .. } => {
                let t = block_time.to_string();
                let (c, x) = (
                    (block_time - 1).to_string(),
                    (block_time + 3600).to_string(),
                );
                self.stand(&[
                    "call",
                    "--address",
                    &w.address,
                    "--method",
                    "wallet.send",
                    "--args-json",
                    &args,
                    "--identity",
                    "user",
                    "--extra-currencies",
                    "",
                    "--block-time",
                    &t,
                    "--created-at",
                    &c,
                    "--expire-at",
                    &x,
                    "--fuel-fee-shells",
                    "100000",
                ])?
            }
            Backend::Shellnet {
                node,
                stand_bin,
                profile,
                ..
            } => {
                if w.key.is_empty() || w.acab.is_empty() {
                    return Err(
                        "chain.json: wallet.key and wallet.acab are needed on a network".into(),
                    );
                }
                let out = Command::new(stand_bin)
                    .args([
                        "network-call",
                        "--endpoint",
                        node,
                        "--wasmtime-profile",
                        profile,
                        "--key",
                        &w.key,
                        "--address",
                        &w.address,
                    ])
                    .args([
                        "--acab",
                        &w.acab,
                        "--method",
                        "wallet.send",
                        "--args-json",
                        &args,
                        "--fuel-fee-shells",
                        "100000",
                    ])
                    .output()
                    .map_err(|e| e.to_string())?;
                serde_json::from_slice(&out.stdout).map_err(|_| {
                    format!("network-call: {}", String::from_utf8_lossy(&out.stderr))
                })?
            }
            Backend::Rpc { .. } => unreachable!(),
        };
        let polls = if matches!(self.backend, Backend::Shellnet { .. }) {
            60
        } else {
            1
        };
        let mut applied = false;
        for _ in 0..polls {
            if self
                .raw_state(address)
                .map(|r| intent.landed(&r))
                .unwrap_or(false)
            {
                applied = true;
                break;
            }
            if polls > 1 {
                std::thread::sleep(std::time::Duration::from_secs(2));
            }
        }
        v["applied"] = Value::Bool(applied);
        v["status"] = Value::String(if applied { "ok" } else { "not applied" }.into());
        Ok(v)
    }

    /// The registry's next index and the (identity, record commitment)
    /// pairs it has enrolled.
    pub fn registry_enrolments(&self) -> Res<(u32, Vec<([u8; 32], [u8; 32])>)> {
        parse_registry(&self.raw_state(&self.registry)?)
    }

    pub fn registry_view(&self) -> Res<RegistryView> {
        parse_registry_view(&self.raw_state(&self.registry)?)
    }
}

#[cfg(test)]
mod tests {
    //! The layouts above, checked against the contracts' own state machines.
    use super::*;
    use ed25519_dalek::Signer;
    use hus_record_store_core as store;
    use hus_registry_core as reg;

    /// A test operator: a real Ed25519 key, and a stand-in for the slow
    /// SLH-DSA half (SHA-256(pq key ‖ message) repeated), checked by
    /// `Env::pq_verify` below. The registry tests cover real SLH-DSA.
    struct SigningKey {
        ed: ed25519_dalek::SigningKey,
        pq: [u8; 32],
    }

    fn stand_in(pq: &[u8; 32], msg: &[u8]) -> Vec<u8> {
        let d: [u8; 32] = Sha256::new()
            .chain_update(pq)
            .chain_update(msg)
            .finalize()
            .into();
        d.iter()
            .copied()
            .cycle()
            .take(hus_hybrid_sig::PQ_SIG)
            .collect()
    }

    impl SigningKey {
        fn from_bytes(seed: &[u8; 32]) -> Self {
            SigningKey {
                ed: ed25519_dalek::SigningKey::from_bytes(seed),
                pq: Sha256::digest(seed).into(),
            }
        }
        fn public(&self) -> [u8; hus_hybrid_sig::KEY] {
            let mut k = [0u8; hus_hybrid_sig::KEY];
            k[..32].copy_from_slice(self.ed.verifying_key().as_bytes());
            k[32..].copy_from_slice(&self.pq);
            k
        }
        fn sign(&self, msg: &[u8]) -> Vec<u8> {
            let mut s = self.ed.sign(msg).to_bytes().to_vec();
            s.extend(stand_in(&self.pq, msg));
            s
        }
    }

    struct Env;
    impl store::Env for Env {
        fn ed25519_verify(&self, key: &[u8; 32], sig: &[u8; 64], msg: &[u8]) -> bool {
            ed25519_dalek::VerifyingKey::from_bytes(key)
                .and_then(|k| k.verify_strict(msg, &ed25519_dalek::Signature::from_bytes(sig)))
                .is_ok()
        }
        fn pq_verify(&self, key: &[u8; 32], sig: &[u8], msg: &[u8]) -> bool {
            sig == stand_in(key, msg)
        }
        fn sha256(&self, data: &[u8]) -> [u8; 32] {
            Sha256::digest(data).into()
        }
    }
    impl reg::Env for Env {
        fn ed25519_verify(&self, key: &[u8; 32], sig: &[u8; 64], msg: &[u8]) -> bool {
            store::Env::ed25519_verify(self, key, sig, msg)
        }
        fn pq_verify(&self, key: &[u8; 32], sig: &[u8], msg: &[u8]) -> bool {
            sig == stand_in(key, msg)
        }
        fn verify_membership(&self, _: &[u8; 128], _: &[u8]) -> bool {
            false
        }
    }

    #[test]
    fn layouts_match_the_contracts() {
        let keys: Vec<SigningKey> = (1..=3u8)
            .map(|i| SigningKey::from_bytes(&[i; 32]))
            .collect();
        let mut committee = vec![2u8, 3];
        keys.iter()
            .for_each(|k| committee.extend_from_slice(&k.public()));
        let owner = [9u8; 32];
        let mut registry = [0u8; 64];
        registry[..32].copy_from_slice(&[0x21; 32]);
        registry[32..].copy_from_slice(&[0x28; 32]);
        assert_eq!(reg::ENTRY, REG_ENTRY);
        assert_eq!(reg::HEADER_LEN, REG_HEADER);
        assert_eq!(reg::TAG_ENROLL, TAG_ENROLL);

        // Record commitments as the on-chain record store computes them.
        let records: Vec<Vec<u8>> = (0..3u8).map(|i| vec![i + 1; 100]).collect();
        let commitments: Vec<[u8; 32]> = records
            .iter()
            .map(|r| record_commitment(&registry, r))
            .collect();
        for (r, c) in records.iter().zip(&commitments) {
            assert_eq!(*c, store::record_commitment(&Env, &registry, r));
        }

        // Registry: two enrolments signed as the node signs them.
        let app = b"org.example.app";
        let mut init = vec![reg::PLATFORM_ANDROID, app.len() as u8];
        init.extend_from_slice(app);
        init.extend_from_slice(&[0xC5; 32]);
        init.extend_from_slice(&committee);
        let mut rs = reg::init(&owner, &init).unwrap();
        for k in 0..3u32 {
            let mut identity = [0u8; 32];
            identity[0] = 5 + k as u8;
            let commitment = commitments[[0, 2, 1][k as usize]];
            let (index, _) = parse_registry(&rs).unwrap();
            assert_eq!(index, k);
            let msg = enroll_message(&registry, index, &identity, &commitment);
            assert_eq!(
                msg,
                reg::enroll_message(&registry, index, &identity, &commitment)
            );
            let mut body = identity.to_vec();
            body.extend_from_slice(&commitment);
            body.push(2);
            for i in [0usize, 2] {
                body.push(i as u8);
                body.extend(keys[i].sign(&msg));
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
            body.extend(keys[i].sign(&msg));
        }
        rs = reg::revoke(&rs, &registry, &body, &Env).unwrap().apply(&rs);
        let view = parse_registry_view(&rs).unwrap();
        assert_eq!(view.count, 3, "indices aren't reused");
        assert_eq!(
            view.active.iter().map(|a| a.0).collect::<Vec<_>>(),
            vec![0, 2]
        );
        assert_eq!(view.revoked, vec![commitments[2]]);
        assert_eq!(
            view.enrolled().len(),
            3,
            "the removed one is still compared"
        );
        // A stale path (index 2's, given for index 0) is refused.
        let msg = revoke_message(&registry, view.nonce, 0);
        let mut bad = 0u32.to_le_bytes().to_vec();
        bad.extend(revoke_path(&view.raw, 2).unwrap());
        bad.push(2);
        for i in [0usize, 1] {
            bad.push(i as u8);
            bad.extend(keys[i].sign(&msg));
        }
        assert!(reg::revoke(&rs, &registry, &bad, &Env).is_err());

        // Intents: each call is judged by its own effect, not by any change.
        let before = rs.clone();
        let mut id = [0u8; 32];
        id[0] = 40;
        let enroll = |rs: &[u8], id: [u8; 32], rc: [u8; 32], who: [usize; 2]| {
            let (index, _) = parse_registry(rs).unwrap();
            let msg = enroll_message(&registry, index, &id, &rc);
            let mut body = id.to_vec();
            body.extend_from_slice(&rc);
            body.push(2);
            for i in who {
                body.push(i as u8);
                body.extend(keys[i].sign(&msg));
            }
            body
        };
        let mine = enroll(&before, id, [0x51; 32], [0, 1]);
        let intent = Intent::of("registry.enroll", &mine, &before).unwrap();
        assert!(!intent.landed(&before));
        // Someone else's enrolment changes the state, but isn't this one.
        let mut other_id = id;
        other_id[0] = 41;
        let other = enroll(&before, other_id, [0x52; 32], [1, 2]);
        let after_other = reg::enroll(&before, &registry, &other, &Env)
            .unwrap()
            .apply(&before);
        assert!(
            !intent.landed(&after_other),
            "an unrelated change is not success"
        );
        assert!(
            !intent.landed(b"garbage"),
            "an unreadable state is not success"
        );
        let after_mine = reg::enroll(&before, &registry, &mine, &Env)
            .unwrap()
            .apply(&before);
        assert!(intent.landed(&after_mine));

        // Rotation: exactly the new committee, with the nonce moved on.
        let new: Vec<SigningKey> = (4..=6u8)
            .map(|i| SigningKey::from_bytes(&[i; 32]))
            .collect();
        let new_keys: Vec<[u8; hus_hybrid_sig::KEY]> = new.iter().map(|k| k.public()).collect();
        let nonce = parse_registry_view(&after_mine).unwrap().nonce;
        let msg = reg::rotate_message(&registry, nonce, 2, &new_keys);
        let mut body = vec![2u8, 3];
        new_keys.iter().for_each(|k| body.extend_from_slice(k));
        body.push(2);
        for i in [0usize, 2] {
            body.push(i as u8);
            body.extend(keys[i].sign(&msg));
        }
        let rot = Intent::of("registry.rotate", &body, &after_mine).unwrap();
        assert_eq!(
            rot,
            Intent::Rotate {
                nonce,
                t: 2,
                keys: new_keys.clone()
            }
        );
        assert!(!rot.landed(&after_mine));
        let rotated = reg::rotate(&after_mine, &registry, &body, &Env)
            .unwrap()
            .apply(&after_mine);
        assert!(rot.landed(&rotated));
        let wrong = Intent::Rotate {
            nonce,
            t: 2,
            keys: vec![new_keys[1], new_keys[0], new_keys[2]],
        };
        assert!(
            !wrong.landed(&rotated),
            "another order is another committee"
        );

        // Sign-up: landed only when this nullifier shows with this signal.
        // (The proof is the registry tests' business; here any proof passes.)
        struct AnyProof;
        impl reg::Env for AnyProof {
            fn ed25519_verify(&self, _: &[u8; 32], _: &[u8; 64], _: &[u8]) -> bool {
                false
            }
            fn verify_membership(&self, _: &[u8; 128], _: &[u8]) -> bool {
                true
            }
        }
        let signup = |nullifier: u8, signal: u8| {
            let mut body = reg::root(&rotated).unwrap().to_vec();
            body.extend_from_slice(&reg::scope_of(&registry));
            let mut n = [0u8; 32];
            n[0] = nullifier;
            body.extend_from_slice(&n);
            body.extend_from_slice(&[signal; 32]);
            body.push(1);
            body
        };
        let mine = signup(7, 9);
        let su = Intent::of("registry.signup", &mine, &rotated).unwrap();
        assert!(!su.landed(&rotated));
        let other = reg::signup(&rotated, &registry, &signup(8, 9), 1, &AnyProof)
            .unwrap()
            .apply(&rotated);
        assert!(
            !su.landed(&other),
            "another person's sign-up is not this one"
        );
        let done = reg::signup(&rotated, &registry, &mine, 1, &AnyProof)
            .unwrap()
            .apply(&rotated);
        assert!(su.landed(&done));
        // The same sign-up again: the registry refuses it, and the earlier
        // entry must not count as this one landing.
        let again = Intent::of("registry.signup", &mine, &done).unwrap();
        assert!(reg::signup(&done, &registry, &mine, 1, &AnyProof).is_err());
        assert!(!again.landed(&done), "an earlier sign-up is not this one");
    }
}

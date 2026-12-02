//! Admission: no record is matched, or enrolled, unless the station that
//! made it vouched for it.
//!
//! A record arrives with **evidence** for its station challenge
//! (`hus_sdk::station::station_challenge`, which names the registry and the
//! record commitment):
//!
//! - a **device attestation** (`hus_attest`: Android key attestation or
//!   Apple App Attest) from the attested HUS app on the station's device;
//! - and/or the **supervising agent's** Ed25519 signature, with a key on
//!   the registry's agent list.
//!
//! The registry's admission policy says which are required; at least one
//! always is. Every operator checks the evidence itself before matching, so
//! one corrupt operator can't get an unvouched record enrolled: the registry
//! needs the signatures of two. The upload endpoint checks it too, to turn
//! junk away at the door.
//!
//! Evidence (`<commitment>.att` beside the record):
//! `{"attestation": <hus_attest::Attestation> | null, "agent": {"key": hex, "sig": hex} | null}`.
//!
//! Policy (JSON): `{"device": <hus_attest::Policy> | null, "agents": [hex],
//! "require_agent": bool, "revocations_file": path | null}`. Android
//! attestations need Google's revocation list, fetched by
//! `njd-node fetch-revocations`; the policy bounds its age.

use std::path::{Path, PathBuf};

use ed25519_dalek::{Signature, VerifyingKey};
use serde::Deserialize;
use serde_json::{json, Value};

type Res<T> = Result<T, String>;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    #[serde(default)]
    device: Option<Value>,
    #[serde(default)]
    agents: Vec<String>,
    #[serde(default)]
    require_agent: bool,
    #[serde(default)]
    revocations_file: Option<PathBuf>,
}

pub struct Policy {
    device: Option<hus_attest::Policy>,
    agents: Vec<[u8; 32]>,
    require_agent: bool,
    revocations_file: Option<PathBuf>,
}

impl Policy {
    pub fn from_json(s: &str) -> Res<Self> {
        let f: PolicyFile = serde_json::from_str(s).map_err(|e| format!("admission policy: {e}"))?;
        let device = f
            .device
            .map(|d| hus_attest::Policy::from_json(&d.to_string()).map_err(|e| format!("admission policy: {e}")))
            .transpose()?;
        let agents = f
            .agents
            .iter()
            .map(|k| -> Res<[u8; 32]> { hex::decode(k).ok().and_then(|b| b.try_into().ok()).ok_or(format!("agent key {k}")) })
            .collect::<Res<Vec<_>>>()?;
        if device.is_none() && !f.require_agent {
            return Err("admission policy: require a device attestation, an agent's signature, or both".into());
        }
        if f.require_agent && agents.is_empty() {
            return Err("admission policy: an agent is required but no agent key is listed".into());
        }
        if device.as_ref().is_some_and(|d| d.android.is_some()) && f.revocations_file.is_none() {
            return Err("admission policy: Android attestation needs revocations_file".into());
        }
        Ok(Policy { device, agents, require_agent: f.require_agent, revocations_file: f.revocations_file })
    }

    pub fn open(path: &Path) -> Res<Self> {
        Policy::from_json(&std::fs::read_to_string(path).map_err(|e| format!("admission policy {}: {e}", path.display()))?)
    }
}

/// Evidence as stored and sent.
pub fn evidence_json(attestation: Option<&hus_attest::Attestation>, agent: Option<(&[u8; 32], &[u8; 64])>) -> Value {
    json!({
        "attestation": attestation,
        "agent": agent.map(|(k, s)| json!({"key": hex::encode(k), "sig": hex::encode(s)})),
    })
}

/// Check `evidence` for the record with `commitment` in `registry`; what
/// vouched for it, or why it is refused.
pub fn admit(policy: &Policy, registry: &[u8; 64], commitment: &[u8; 32], evidence: Option<&Value>, now: i64) -> Res<Value> {
    let challenge = hus_sdk::station::station_challenge(registry, commitment);
    let empty = json!({});
    let ev = evidence.unwrap_or(&empty);
    let mut vouched = json!({});

    // The device attestation.
    let att = match &ev["attestation"] {
        Value::Null => None,
        v => Some(serde_json::from_value::<hus_attest::Attestation>(v.clone()).map_err(|e| format!("attestation: {e}"))?),
    };
    match (&policy.device, att) {
        (Some(p), Some(a)) => {
            let revocations = match &policy.revocations_file {
                Some(f) => {
                    let body = std::fs::read(f).map_err(|e| format!("revocation list {}: {e}", f.display()))?;
                    let at = std::fs::metadata(f)
                        .and_then(|m| m.modified())
                        .ok()
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .map(|d| d.as_secs() as i64)
                        .unwrap_or(0);
                    hus_attest::RevocationList::from_json(&body, at).map_err(|e| e.to_string())?
                }
                None => hus_attest::RevocationList::from_json(br#"{"entries":{}}"#, now).map_err(|e| e.to_string())?,
            };
            let v = hus_attest::verify(&a, &challenge, p, &hus_attest::TrustAnchors::google(), &revocations, now)
                .map_err(|e| format!("device attestation: {e}"))?;
            vouched["device"] = json!(hex::encode(v.attestation_hash));
        }
        (Some(_), None) => return Err("no device attestation".into()),
        (None, _) => {}
    }

    // The agent's signature: required, or checked whenever present.
    match &ev["agent"] {
        Value::Null if policy.require_agent => return Err("no agent signature".into()),
        Value::Null => {}
        a => {
            let key: [u8; 32] =
                hex::decode(a["key"].as_str().unwrap_or("")).ok().and_then(|b| b.try_into().ok()).ok_or("agent key")?;
            if !policy.agents.contains(&key) {
                return Err("the agent isn't on this registry's list".into());
            }
            let sig = hex::decode(a["sig"].as_str().unwrap_or("")).ok().and_then(|b| Signature::from_slice(&b).ok()).ok_or("agent signature")?;
            VerifyingKey::from_bytes(&key)
                .map_err(|_| "agent key")?
                .verify_strict(&challenge, &sig)
                .map_err(|_| "the agent's signature is for another record or registry")?;
            vouched["agent"] = json!(hex::encode(key));
        }
    }
    Ok(vouched)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn agent_policy(keys: &[&SigningKey]) -> Policy {
        let agents: Vec<String> = keys.iter().map(|k| hex::encode(k.verifying_key().to_bytes())).collect();
        Policy::from_json(&json!({"agents": agents, "require_agent": true}).to_string()).unwrap()
    }

    #[test]
    fn only_vouched_records_are_admitted() {
        let (agent, stranger) = (SigningKey::from_bytes(&[5; 32]), SigningKey::from_bytes(&[6; 32]));
        let p = agent_policy(&[&agent]);
        let (reg, rc) = ([1u8; 64], [2u8; 32]);
        let sign = |k: &SigningKey, reg: &[u8; 64], rc: &[u8; 32]| {
            let ch = hus_sdk::station::station_challenge(reg, rc);
            evidence_json(None, Some((&k.verifying_key().to_bytes(), &k.sign(&ch).to_bytes())))
        };
        // The listed agent, for this record and registry.
        let ok = admit(&p, &reg, &rc, Some(&sign(&agent, &reg, &rc)), 0).unwrap();
        assert_eq!(ok["agent"], hex::encode(agent.verifying_key().to_bytes()));
        // No evidence; an agent not on the list; a signature for another
        // record; one for another registry.
        assert!(admit(&p, &reg, &rc, None, 0).is_err());
        assert!(admit(&p, &reg, &rc, Some(&sign(&stranger, &reg, &rc)), 0).is_err());
        assert!(admit(&p, &reg, &rc, Some(&sign(&agent, &reg, &[3; 32])), 0).is_err());
        assert!(admit(&p, &reg, &rc, Some(&sign(&agent, &[9; 64], &rc)), 0).is_err());
        // A device attestation that isn't one is refused, where one is required.
        let dev = Policy::from_json(
            &json!({"device": {"apple": {"app_ids": ["ABCDE12345.com.notjustdex.hus"]}}, "require_agent": false}).to_string(),
        )
        .unwrap();
        let fake = json!({"attestation": {"format": "apple-app-attest", "object": "AAAA"}, "agent": null});
        assert!(admit(&dev, &reg, &rc, Some(&fake), 1_800_000_000).is_err());
        assert!(admit(&dev, &reg, &rc, None, 0).is_err(), "no attestation");
    }

    #[test]
    fn a_policy_always_requires_something() {
        assert!(Policy::from_json(r#"{"agents": [], "require_agent": false}"#).is_err(), "nothing required");
        assert!(Policy::from_json(r#"{"agents": [], "require_agent": true}"#).is_err(), "no agent listed");
        let android = r#"{"device": {"android": {"package_names": ["com.x"], "signing_cert_sha256": ["0000000000000000000000000000000000000000000000000000000000000000"]}}}"#;
        assert!(Policy::from_json(android).is_err(), "Android without a revocation list");
    }
}

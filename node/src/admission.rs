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
//! "require_agent": bool, "revocations_file": path | null}`. Agent and
//! remover signatures are still Ed25519 alone: a policy may list a 32-byte
//! Ed25519 key or a key file's 64-byte hybrid `public`, of which only the
//! Ed25519 half counts. Android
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
    /// Keys that may remove an enrolment for cause (fault, fraud, fake).
    #[serde(default)]
    removers: Vec<String>,
}

pub struct Policy {
    device: Option<hus_attest::Policy>,
    agents: Vec<[u8; 32]>,
    require_agent: bool,
    revocations_file: Option<PathBuf>,
    removers: Vec<[u8; 32]>,
}

impl Policy {
    pub fn from_json(s: &str) -> Res<Self> {
        let f: PolicyFile =
            serde_json::from_str(s).map_err(|e| format!("admission policy: {e}"))?;
        let device = f
            .device
            .map(|d| {
                hus_attest::Policy::from_json(&d.to_string())
                    .map_err(|e| format!("admission policy: {e}"))
            })
            .transpose()?;
        let keys = |list: &[String], what: &str| {
            list.iter()
                .map(|k| -> Res<[u8; 32]> {
                    let b = hex::decode(k).map_err(|_| format!("{what} key {k}"))?;
                    match b.len() {
                        32 | 64 => Ok(b[..32].try_into().unwrap()),
                        _ => Err(format!("{what} key {k}")),
                    }
                })
                .collect::<Res<Vec<_>>>()
        };
        let agents = keys(&f.agents, "agent")?;
        let removers = keys(&f.removers, "remover")?;
        if device.is_none() && !f.require_agent {
            return Err(
                "admission policy: require a device attestation, an agent's signature, or both"
                    .into(),
            );
        }
        if f.require_agent && agents.is_empty() {
            return Err("admission policy: an agent is required but no agent key is listed".into());
        }
        if device.as_ref().is_some_and(|d| d.android.is_some()) && f.revocations_file.is_none() {
            return Err("admission policy: Android attestation needs revocations_file".into());
        }
        Ok(Policy {
            device,
            agents,
            require_agent: f.require_agent,
            revocations_file: f.revocations_file,
            removers,
        })
    }

    pub fn open(path: &Path) -> Res<Self> {
        Policy::from_json(
            &std::fs::read_to_string(path)
                .map_err(|e| format!("admission policy {}: {e}", path.display()))?,
        )
    }
}

/// Evidence as stored and sent.
pub fn evidence_json(
    attestation: Option<&hus_attest::Attestation>,
    agent: Option<(&[u8; 32], &[u8; 64])>,
) -> Value {
    json!({
        "attestation": attestation,
        "agent": agent.map(|(k, s)| json!({"key": hex::encode(k), "sig": hex::encode(s)})),
    })
}

/// Check `evidence` for the record with `commitment` in `registry`; what
/// vouched for it, or why it is refused.
pub fn admit(
    policy: &Policy,
    registry: &[u8; 64],
    commitment: &[u8; 32],
    evidence: Option<&Value>,
    now: i64,
) -> Res<Value> {
    admit_challenge(
        policy,
        &hus_sdk::station::station_challenge(registry, commitment),
        evidence,
        now,
    )
}

/// The longest a self-removal consent may be valid for.
pub const CONSENT_MAX_SECS: i64 = 24 * 3600;

/// A person's consent to remove their own slot `index` (holding `slot`):
/// the request names the fresh scan and an expiry, and its `consent` is the
/// station's attestation and/or an agent's signature over
/// `hus_sdk::station::self_removal_challenge`, checked as the registry's
/// admission policy checks an enrolment, and at least one of them present.
pub fn check_self_removal(
    policy: &Policy,
    registry: &[u8; 64],
    index: u32,
    slot: &[u8; 32],
    req: &Value,
    now: i64,
) -> Res<Value> {
    let scan: [u8; 32] = hex::decode(req["scan"].as_str().unwrap_or(""))
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or("scan")?;
    let expires = req["expires"]
        .as_i64()
        .ok_or("a self-removal request needs \"expires\"")?;
    if expires < now {
        return Err("the consent has expired".into());
    }
    if expires > now + CONSENT_MAX_SECS {
        return Err("a consent may be valid for a day at most".into());
    }
    let consent = req
        .get("consent")
        .filter(|c| !c.is_null())
        .ok_or("no consent: a self-removal needs the station's or an agent's signature for it")?;
    let challenge =
        hus_sdk::station::self_removal_challenge(registry, index, slot, &scan, expires as u64);
    let vouched = admit_challenge(policy, &challenge, Some(consent), now)
        .map_err(|e| format!("consent: {e}"))?;
    if vouched.as_object().is_none_or(|o| o.is_empty()) {
        return Err(
            "no consent: a self-removal needs the station's or an agent's signature for it".into(),
        );
    }
    Ok(vouched)
}

/// Evidence over `challenge`, as the policy requires.
fn admit_challenge(
    policy: &Policy,
    challenge: &[u8; 32],
    evidence: Option<&Value>,
    now: i64,
) -> Res<Value> {
    let challenge = *challenge;
    let empty = json!({});
    let ev = evidence.unwrap_or(&empty);
    let mut vouched = json!({});

    // The device attestation.
    let att = match &ev["attestation"] {
        Value::Null => None,
        v => Some(
            serde_json::from_value::<hus_attest::Attestation>(v.clone())
                .map_err(|e| format!("attestation: {e}"))?,
        ),
    };
    match (&policy.device, att) {
        (Some(p), Some(a)) => {
            let revocations = match &policy.revocations_file {
                Some(f) => {
                    let body = std::fs::read(f)
                        .map_err(|e| format!("revocation list {}: {e}", f.display()))?;
                    let at = std::fs::metadata(f)
                        .and_then(|m| m.modified())
                        .ok()
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .map(|d| d.as_secs() as i64)
                        .unwrap_or(0);
                    hus_attest::RevocationList::from_json(&body, at).map_err(|e| e.to_string())?
                }
                None => hus_attest::RevocationList::from_json(br#"{"entries":{}}"#, now)
                    .map_err(|e| e.to_string())?,
            };
            let v = hus_attest::verify(
                &a,
                &challenge,
                p,
                &hus_attest::TrustAnchors::google(),
                &revocations,
                now,
            )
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
            let key: [u8; 32] = hex::decode(a["key"].as_str().unwrap_or(""))
                .ok()
                .and_then(|b| b.try_into().ok())
                .ok_or("agent key")?;
            if !policy.agents.contains(&key) {
                return Err("the agent isn't on this registry's list".into());
            }
            let sig = hex::decode(a["sig"].as_str().unwrap_or(""))
                .ok()
                .and_then(|b| Signature::from_slice(&b).ok())
                .ok_or("agent signature")?;
            VerifyingKey::from_bytes(&key)
                .map_err(|_| "agent key")?
                .verify_strict(&challenge, &sig)
                .map_err(|_| "the agent's signature is for another record, registry or purpose")?;
            vouched["agent"] = json!(hex::encode(key));
        }
    }
    Ok(vouched)
}

/// Why an enrolment may be removed for cause.
pub const REMOVAL_REASONS: [&str; 3] = ["fault", "fraud", "fake"];

/// What a remover signs: `SHA-256("HUS-REMOVE-v1" ‖ registry ‖ index ‖
/// record commitment ‖ reason ‖ SHA-256 of the evidence)`. The evidence
/// itself stays with the remover, for audit.
pub fn removal_message(
    registry: &[u8; 64],
    index: u32,
    record: &[u8; 32],
    reason: &str,
    evidence: &[u8; 32],
) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"HUS-REMOVE-v1");
    h.update(registry);
    h.update(index.to_le_bytes());
    h.update(record);
    h.update([reason.len() as u8]);
    h.update(reason.as_bytes());
    h.update(evidence);
    h.finalize().into()
}

/// A signed request to remove an enrolment for cause.
pub fn removal_request(
    key: &ed25519_dalek::SigningKey,
    registry: &[u8; 64],
    index: u32,
    record: &[u8; 32],
    reason: &str,
    evidence: &[u8; 32],
) -> Res<Value> {
    if !REMOVAL_REASONS.contains(&reason) {
        return Err(format!("a reason is one of {REMOVAL_REASONS:?}"));
    }
    let sig = ed25519_dalek::Signer::sign(
        key,
        &removal_message(registry, index, record, reason, evidence),
    );
    Ok(
        json!({"kind": "cause", "reason": reason, "evidence": hex::encode(evidence),
              "remover": {"key": hex::encode(key.verifying_key().to_bytes()), "sig": hex::encode(sig.to_bytes())}}),
    )
}

/// Check a request to remove enrolment `index` (record `record`) for cause:
/// a listed remover signed this reason for this slot.
pub fn check_removal(
    policy: &Policy,
    registry: &[u8; 64],
    index: u32,
    record: &[u8; 32],
    req: &Value,
) -> Res<Value> {
    let reason = req["reason"].as_str().unwrap_or_default();
    if !REMOVAL_REASONS.contains(&reason) {
        return Err(format!("a reason is one of {REMOVAL_REASONS:?}"));
    }
    let evidence: [u8; 32] = hex::decode(req["evidence"].as_str().unwrap_or(""))
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or("evidence hash")?;
    let key: [u8; 32] = hex::decode(req["remover"]["key"].as_str().unwrap_or(""))
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or("remover key")?;
    if !policy.removers.contains(&key) {
        return Err("the remover isn't on this registry's list".into());
    }
    let sig = hex::decode(req["remover"]["sig"].as_str().unwrap_or(""))
        .ok()
        .and_then(|b| Signature::from_slice(&b).ok())
        .ok_or("remover signature")?;
    VerifyingKey::from_bytes(&key)
        .map_err(|_| "remover key")?
        .verify_strict(
            &removal_message(registry, index, record, reason, &evidence),
            &sig,
        )
        .map_err(|_| "the remover's signature is for another slot, reason or registry")?;
    Ok(json!({"reason": reason, "remover": hex::encode(key), "evidence": hex::encode(evidence)}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn agent_policy(keys: &[&SigningKey]) -> Policy {
        let agents: Vec<String> = keys
            .iter()
            .map(|k| hex::encode(k.verifying_key().to_bytes()))
            .collect();
        Policy::from_json(&json!({"agents": agents, "require_agent": true}).to_string()).unwrap()
    }

    #[test]
    fn only_vouched_records_are_admitted() {
        let (agent, stranger) = (
            SigningKey::from_bytes(&[5; 32]),
            SigningKey::from_bytes(&[6; 32]),
        );
        let p = agent_policy(&[&agent]);
        let (reg, rc) = ([1u8; 64], [2u8; 32]);
        let sign = |k: &SigningKey, reg: &[u8; 64], rc: &[u8; 32]| {
            let ch = hus_sdk::station::station_challenge(reg, rc);
            evidence_json(
                None,
                Some((&k.verifying_key().to_bytes(), &k.sign(&ch).to_bytes())),
            )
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
        let fake =
            json!({"attestation": {"format": "apple-app-attest", "object": "AAAA"}, "agent": null});
        assert!(admit(&dev, &reg, &rc, Some(&fake), 1_800_000_000).is_err());
        assert!(admit(&dev, &reg, &rc, None, 0).is_err(), "no attestation");
    }

    #[test]
    fn self_removal_needs_a_fresh_consent_for_that_slot() {
        let agent = SigningKey::from_bytes(&[5; 32]);
        let p = agent_policy(&[&agent]);
        let (reg, slot, scan, now) = ([1u8; 64], [2u8; 32], [4u8; 32], 1_000_000i64);
        let req = |index: u32, slot: &[u8; 32], expires: i64, sign_expires: i64| {
            let ch = hus_sdk::station::self_removal_challenge(
                &reg,
                index,
                slot,
                &scan,
                sign_expires as u64,
            );
            json!({"kind": "self", "scan": hex::encode(scan), "expires": expires,
                   "consent": evidence_json(None, Some((&agent.verifying_key().to_bytes(), &agent.sign(&ch).to_bytes())))})
        };
        assert!(check_self_removal(
            &p,
            &reg,
            3,
            &slot,
            &req(3, &slot, now + 600, now + 600),
            now
        )
        .is_ok());
        // Consent for another slot index, or another slot record.
        assert!(check_self_removal(
            &p,
            &reg,
            3,
            &slot,
            &req(4, &slot, now + 600, now + 600),
            now
        )
        .is_err());
        assert!(check_self_removal(
            &p,
            &reg,
            3,
            &slot,
            &req(3, &[7; 32], now + 600, now + 600),
            now
        )
        .is_err());
        // An expiry other than the signed one; expired; too long.
        assert!(check_self_removal(
            &p,
            &reg,
            3,
            &slot,
            &req(3, &slot, now + 900, now + 600),
            now
        )
        .is_err());
        assert!(
            check_self_removal(&p, &reg, 3, &slot, &req(3, &slot, now - 1, now - 1), now).is_err()
        );
        let long = now + CONSENT_MAX_SECS + 1;
        assert!(check_self_removal(&p, &reg, 3, &slot, &req(3, &slot, long, long), now).is_err());
        // The scan's enrolment evidence is not a consent to remove.
        let enrol = evidence_json(
            None,
            Some((
                &agent.verifying_key().to_bytes(),
                &agent
                    .sign(&hus_sdk::station::station_challenge(&reg, &scan))
                    .to_bytes(),
            )),
        );
        let mut r = req(3, &slot, now + 600, now + 600);
        r["consent"] = enrol;
        assert!(check_self_removal(&p, &reg, 3, &slot, &r, now).is_err());
        // No consent at all.
        let mut r = req(3, &slot, now + 600, now + 600);
        r["consent"] = json!({});
        assert!(check_self_removal(&p, &reg, 3, &slot, &r, now).is_err());
        r.as_object_mut().unwrap().remove("consent");
        assert!(check_self_removal(&p, &reg, 3, &slot, &r, now).is_err());
    }

    #[test]
    fn only_a_listed_remover_removes_that_slot_for_that_reason() {
        let (remover, stranger, agent) = (
            SigningKey::from_bytes(&[7; 32]),
            SigningKey::from_bytes(&[8; 32]),
            SigningKey::from_bytes(&[5; 32]),
        );
        let p = Policy::from_json(
            &json!({"agents": [hex::encode(agent.verifying_key().to_bytes())], "require_agent": true,
                    "removers": [hex::encode(remover.verifying_key().to_bytes())]})
            .to_string(),
        )
        .unwrap();
        let (reg, rc, ev) = ([1u8; 64], [2u8; 32], [4u8; 32]);
        let req = removal_request(&remover, &reg, 5, &rc, "fake", &ev).unwrap();
        assert_eq!(
            check_removal(&p, &reg, 5, &rc, &req).unwrap()["reason"],
            "fake"
        );
        assert!(
            check_removal(&p, &reg, 6, &rc, &req).is_err(),
            "another slot"
        );
        assert!(
            check_removal(&p, &reg, 5, &[3; 32], &req).is_err(),
            "another record"
        );
        assert!(
            check_removal(&p, &[9; 64], 5, &rc, &req).is_err(),
            "another registry"
        );
        let mut changed = req.clone();
        changed["reason"] = json!("fault");
        assert!(
            check_removal(&p, &reg, 5, &rc, &changed).is_err(),
            "another reason"
        );
        let other = removal_request(&stranger, &reg, 5, &rc, "fake", &ev).unwrap();
        assert!(
            check_removal(&p, &reg, 5, &rc, &other).is_err(),
            "not a listed remover"
        );
        assert!(
            removal_request(&remover, &reg, 5, &rc, "dislike", &ev).is_err(),
            "only fault, fraud or fake"
        );
    }

    #[test]
    fn a_policy_always_requires_something() {
        assert!(
            Policy::from_json(r#"{"agents": [], "require_agent": false}"#).is_err(),
            "nothing required"
        );
        assert!(
            Policy::from_json(r#"{"agents": [], "require_agent": true}"#).is_err(),
            "no agent listed"
        );
        let android = r#"{"device": {"android": {"package_names": ["com.x"], "signing_cert_sha256": ["0000000000000000000000000000000000000000000000000000000000000000"]}}}"#;
        assert!(
            Policy::from_json(android).is_err(),
            "Android without a revocation list"
        );
    }
}

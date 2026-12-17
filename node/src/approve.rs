//! Committee approvals that need no joint computation: naming a
//! contract-bound registry's contract, and each step of a code upgrade. Each
//! operator signs on its own machine (`approve`) and hands its approval file
//! to whoever sends the call (`submit`). The files aren't secret, and the
//! registry checks every signature.
//!
//! An operator approving an upgrade should first build the published source
//! and compare the hash: the registry runs exactly the code the hash names,
//! so the hash is what the signature vouches for.

use crate::{chain, die, Res};
use hus_hybrid_sig::Signer;
use hus_registry_core as reg;
use serde_json::{json, Value};

/// What an action names: 64 bytes (the contract's address, or a code id ‖
/// code hash), or nothing.
fn parse(action: &str, what: Option<&str>) -> Res<Vec<u8>> {
    let bytes = match what {
        Some(w) => hex::decode(w.replace(':', "")).map_err(die)?,
        None => Vec::new(),
    };
    let need = match action {
        "bind-consumer" | "propose-upgrade" | "upgrade" => 64,
        "cancel-upgrade" | "lock" => 0,
        _ => return Err(format!("no action {action}")),
    };
    if bytes.len() != need {
        return Err(format!("{action} names {need} bytes, got {}", bytes.len()));
    }
    Ok(bytes)
}

fn message(action: &str, me: &[u8; 64], nonce: u64, what: &[u8]) -> Res<Vec<u8>> {
    let w64 = || <[u8; 64]>::try_from(what).map_err(die);
    Ok(match action {
        "bind-consumer" => reg::bind_consumer_message(me, nonce, &w64()?),
        "propose-upgrade" => reg::propose_upgrade_message(me, nonce, &w64()?),
        "cancel-upgrade" => reg::cancel_upgrade_message(me, nonce),
        "lock" => reg::lock_message(me, nonce),
        _ => return Err(format!("{action} takes no approval")),
    })
}

/// One operator's approval of `action` for the registry at `address` with
/// state `raw`, at its current counter.
pub fn approve(
    key: &Signer,
    address: &str,
    raw: &[u8],
    action: &str,
    what: Option<&str>,
) -> Res<Value> {
    let what = parse(action, what)?;
    let me = chain::address_bytes(address)?;
    let nonce = reg::nonce(raw).map_err(|e| format!("registry state: {e:?}"))?;
    let (_, keys) = reg::committee_of(raw).map_err(|e| format!("registry state: {e:?}"))?;
    let index = keys
        .iter()
        .position(|k| *k == key.public())
        .ok_or("this key isn't in the registry's committee")?;
    let msg = message(action, &me, nonce, &what)?;
    Ok(json!({
        "registry": address, "action": action, "what": hex::encode(&what), "nonce": nonce,
        "index": index, "signature": hex::encode(key.sign(&msg)),
    }))
}

/// The registry call for `action`: its method and body, from enough
/// approvals of exactly that at the registry's current counter. `upgrade`
/// takes none: the wait is over or the registry refuses.
pub fn call(
    address: &str,
    raw: &[u8],
    action: &str,
    what: Option<&str>,
    approvals: &[Value],
) -> Res<(String, Vec<u8>)> {
    let mut body = parse(action, what)?;
    let method = format!("registry.{}", action.replace('-', "_"));
    if action == "upgrade" {
        return Ok((method, body));
    }
    let nonce = reg::nonce(raw).map_err(|e| format!("registry state: {e:?}"))?;
    let (t, _) = reg::committee_of(raw).map_err(|e| format!("registry state: {e:?}"))?;
    if approvals.len() < t {
        return Err(format!("{} approvals, {t} needed", approvals.len()));
    }
    let what = hex::encode(&body);
    body.push(t as u8);
    for a in &approvals[..t] {
        if a["registry"] != address || a["action"] != action || a["what"] != what {
            return Err("an approval is for something else".into());
        }
        if a["nonce"] != nonce {
            return Err("an approval is for another counter: sign again".into());
        }
        let index = a["index"].as_u64().and_then(|i| u8::try_from(i).ok());
        let sig = hex::decode(a["signature"].as_str().unwrap_or_default()).map_err(die)?;
        if sig.len() != hus_hybrid_sig::SIG {
            return Err("an approval has no whole signature".into());
        }
        body.push(index.ok_or("an approval has no index")?);
        body.extend(sig);
    }
    Ok((method, body))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Env;
    impl reg::Env for Env {
        fn ed25519_verify(&self, key: &[u8; 32], sig: &[u8; 64], msg: &[u8]) -> bool {
            ed25519_dalek::VerifyingKey::from_bytes(key).is_ok_and(|k| {
                k.verify_strict(msg, &ed25519_dalek::Signature::from_bytes(sig))
                    .is_ok()
            })
        }
        fn verify_membership(&self, _: &[u8; 128], _: &[u8]) -> bool {
            false
        }
    }

    #[test]
    fn two_operators_approve_an_upgrade_and_the_registry_takes_it() {
        let keys: Vec<Signer> = (1..=3u8).map(|i| Signer::from_secret(&[i; 32])).collect();
        let mut init = vec![reg::KIND_CONTRACT, 2, 3];
        keys.iter()
            .for_each(|k| init.extend_from_slice(&k.public()));
        let st = reg::init(&[0; 32], &init).unwrap();
        let address = format!("{}:{}", "21".repeat(32), "28".repeat(32));
        let me = chain::address_bytes(&address).unwrap();
        let code = "3c".repeat(64);
        let by = |i: usize, st: &[u8], action: &str, what: Option<&str>| {
            approve(&keys[i], &address, st, action, what).unwrap()
        };
        let two = [0, 2].map(|i| by(i, &st, "propose-upgrade", Some(&code)));
        let make = |st: &[u8], what: &str, a: &[Value]| {
            call(&address, st, "propose-upgrade", Some(what), a)
        };
        assert!(make(&st, &code, &two[..1]).is_err(), "one of two");
        assert!(make(&st, &"3d".repeat(64), &two).is_err(), "other code");
        let (method, body) = make(&st, &code, &two).unwrap();
        let intent = chain::Intent::of(&method, &body, &st).unwrap();
        assert!(!intent.landed(&st));
        let st2 = reg::propose_upgrade(&st, &me, &body, 5, &Env)
            .unwrap()
            .apply(&st);
        assert!(intent.landed(&st2));
        assert!(
            make(&st2, &code, &two).is_err(),
            "the counter moved: they must sign again"
        );
        // Running it later needs no approval.
        let (method, body) = call(&address, &st2, "upgrade", Some(&code), &[]).unwrap();
        let intent = chain::Intent::of(&method, &body, &st2).unwrap();
        assert!(!intent.landed(&st2));
        let (u, _) = reg::upgrade(&st2, &body, 5 + reg::UPGRADE_DELAY).unwrap();
        assert!(intent.landed(&u.apply(&st2)));
        // The same way for the contract a registry serves, and for the lock.
        let coin = format!("{}:{}", "c0".repeat(32), "c1".repeat(32));
        let two = [1, 2].map(|i| by(i, &st, "bind-consumer", Some(&coin)));
        let (m, body) = call(&address, &st, "bind-consumer", Some(&coin), &two).unwrap();
        let st3 = reg::bind_consumer(&st, &me, &body, &Env)
            .unwrap()
            .apply(&st);
        assert!(chain::Intent::of(&m, &body, &st).unwrap().landed(&st3));
        let two = [0, 1].map(|i| by(i, &st, "lock", None));
        let (m, body) = call(&address, &st, "lock", None, &two).unwrap();
        let st4 = reg::lock(&st, &me, &body, &Env).unwrap().apply(&st);
        assert!(chain::Intent::of(&m, &body, &st).unwrap().landed(&st4));
        // A key outside the committee can't approve.
        let outsider = Signer::from_secret(&[9; 32]);
        assert!(approve(&outsider, &address, &st, "lock", None).is_err());
    }
}

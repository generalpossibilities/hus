//! The forwarder: the only process that holds the HUS registry's owner key.
//!
//! On AVM only an account's owner key may send it external messages, so
//! some process must sign the registry's calls. It must not be one of the
//! operators: whoever holds the key decides what reaches the chain. The
//! forwarder relays a call only if the registry itself would accept it,
//! checked **before** spending any fee:
//!
//! - the method is the registry's `enroll`, `revoke` or `rotate`;
//! - the signed message names the registry's **current** next index (enrol)
//!   or nonce (revoke, rotate), so a replay of an earlier call is refused;
//! - at least the threshold of the **current** committee signed it, every
//!   listed signature is valid, and no member is listed twice (the
//!   registry's own rule).
//!
//! It adds no authority of its own: the committee decides, the forwarder
//! pays and relays. Anyone may reach it; calls that fail the checks cost
//! nothing.
//!
//! HTTP: `POST /registry/{enroll,revoke,rotate}` with the call's body as hex
//! → the chain's result (`"status": "ok"` once the finalized state shows
//! it); `GET /health`.

use std::io::Read;

use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::{json, Value};

use crate::chain::{self, Chain};

type Res<T> = Result<T, String>;

/// The registry's signature rule: `sigs` = count ‖ count × (member ‖ sig).
fn check_signatures(threshold: usize, keys: &[[u8; 32]], msg: &[u8], sigs: &[u8]) -> Res<()> {
    let count = *sigs.first().ok_or("no signatures")? as usize;
    if sigs.len() != 1 + 65 * count {
        return Err("malformed signatures".into());
    }
    let mut seen = 0u64;
    for s in sigs[1..].chunks_exact(65) {
        let i = s[0] as usize;
        let key = keys.get(i).ok_or("a signature from no member")?;
        let vk = VerifyingKey::from_bytes(key).map_err(|_| "bad committee key")?;
        let sig = Signature::from_slice(&s[1..]).map_err(|_| "malformed signature")?;
        if seen & (1 << i) != 0 || vk.verify_strict(msg, &sig).is_err() {
            return Err(format!("member {i}'s signature doesn't verify for the registry's current state"));
        }
        seen |= 1 << i;
    }
    if (seen.count_ones() as usize) < threshold {
        return Err(format!("{} of {} signatures needed", seen.count_ones(), threshold));
    }
    Ok(())
}

/// Check a call against the registry's current state; `Ok` means the
/// registry would accept it now.
pub fn check(ch: &Chain, method: &str, body: &[u8]) -> Res<()> {
    let registry = chain::address_bytes(&ch.registry)?;
    let view = ch.registry_view()?;
    let (t, keys) = ch.hus_committee()?;
    let arr = |o: usize| -> Res<[u8; 32]> { body.get(o..o + 32).ok_or("short body")?.try_into().map_err(|_| "short body".to_string()) };
    match method {
        "enroll" => {
            // identity ‖ record ‖ signatures
            let msg = chain::enroll_message(&registry, view.count, &arr(0)?, &arr(32)?);
            check_signatures(t, &keys, &msg, body.get(64..).ok_or("short body")?)
        }
        "revoke" => {
            // index ‖ 20 siblings ‖ signatures
            let index = u32::from_le_bytes(body.get(..4).ok_or("short body")?.try_into().unwrap());
            if !view.active.iter().any(|a| a.0 == index) {
                return Err("not an active enrolment".into());
            }
            let msg = chain::revoke_message(&registry, view.nonce, index);
            check_signatures(t, &keys, &msg, body.get(4 + 32 * 20..).ok_or("short body")?)
        }
        "rotate" => {
            // t ‖ n ‖ n keys ‖ signatures
            let (nt, n) = (*body.first().ok_or("short body")?, *body.get(1).ok_or("short body")? as usize);
            let new: Vec<[u8; 32]> = (0..n).map(|k| arr(2 + 32 * k)).collect::<Res<_>>()?;
            let msg = hus_registry_core::rotate_message(&registry, view.nonce, nt, &new);
            check_signatures(t, &keys, &msg, body.get(2 + 32 * n..).ok_or("short body")?)
        }
        _ => Err("only the registry's enroll, revoke and rotate are relayed".into()),
    }
}

/// Serve on `addr` until stopped.
pub fn serve(ch: &Chain, addr: &str) -> Res<()> {
    let server = tiny_http::Server::http(addr).map_err(|e| e.to_string())?;
    eprintln!("njd-node: forwarder on {addr} for registry {}", ch.registry);
    for mut req in server.incoming_requests() {
        let url = req.url().to_string();
        let reply = (|| -> Res<Value> {
            match (req.method(), url.as_str()) {
                (tiny_http::Method::Get, "/health") => Ok(json!({"ok": true, "registry": ch.registry})),
                (tiny_http::Method::Post, path) if path.starts_with("/registry/") => {
                    let method = &path["/registry/".len()..];
                    let mut hexbody = String::new();
                    req.as_reader().take(64 * 1024).read_to_string(&mut hexbody).map_err(|e| e.to_string())?;
                    let body = hex::decode(hexbody.trim()).map_err(|_| "body must be hex")?;
                    check(ch, method, &body)?;
                    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
                    let r = ch.call(&ch.registry, &format!("registry.{method}"), &body, now)?;
                    // The body is public: it goes on chain as it is.
                    eprintln!("njd-node: forwarded {method}: {} body={}", r.get("status").cloned().unwrap_or_default(), hex::encode(&body));
                    Ok(r)
                }
                _ => Err("not found".into()),
            }
        })();
        let (code, v) = match reply {
            Ok(v) => (200, v),
            Err(e) => {
                eprintln!("njd-node: refused {url}: {e}");
                (400, json!({"status": "refused", "error": e}))
            }
        };
        let _ = req.respond(tiny_http::Response::from_string(v.to_string()).with_status_code(code));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn the_registrys_signature_rule() {
        let sk: Vec<SigningKey> = (1..=3u8).map(|i| SigningKey::from_bytes(&[i; 32])).collect();
        let keys: Vec<[u8; 32]> = sk.iter().map(|k| k.verifying_key().to_bytes()).collect();
        let msg = b"the registry's message";
        let sigs = |who: &[usize], m: &[u8]| -> Vec<u8> {
            let mut v = vec![who.len() as u8];
            for &i in who {
                v.push(i as u8);
                v.extend(sk[i].sign(m).to_bytes());
            }
            v
        };
        assert!(check_signatures(2, &keys, msg, &sigs(&[0, 2], msg)).is_ok());
        assert!(check_signatures(2, &keys, msg, &sigs(&[1], msg)).is_err(), "below the threshold");
        assert!(check_signatures(2, &keys, msg, &sigs(&[1, 1], msg)).is_err(), "one member twice");
        assert!(check_signatures(2, &keys, msg, &sigs(&[0, 2], b"another state")).is_err(), "a stale or other message");
        let mut bad = sigs(&[0, 1], msg);
        bad[70] ^= 1;
        assert!(check_signatures(2, &keys, msg, &bad).is_err(), "a corrupted signature");
        assert!(check_signatures(2, &keys, msg, &[3]).is_err(), "malformed");
    }
}

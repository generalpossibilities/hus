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

/// A token bucket per client address: `burst` requests at once, then one
/// every `1 / rate` seconds.
pub struct Limiter {
    buckets: std::sync::Mutex<std::collections::HashMap<std::net::IpAddr, (f64, std::time::Instant)>>,
    rate: f64,
    burst: f64,
}

impl Limiter {
    pub fn new(rate_per_sec: f64, burst: f64) -> Self {
        Limiter { buckets: Default::default(), rate: rate_per_sec, burst }
    }

    pub fn allow(&self, ip: std::net::IpAddr) -> bool {
        let now = std::time::Instant::now();
        let mut b = self.buckets.lock().unwrap();
        if b.len() > 10_000 {
            // Forget clients idle long enough to be full again.
            let full = std::time::Duration::from_secs_f64(self.burst / self.rate);
            b.retain(|_, (_, t)| now.duration_since(*t) < full);
        }
        let (tokens, at) = b.entry(ip).or_insert((self.burst, now));
        *tokens = (*tokens + now.duration_since(*at).as_secs_f64() * self.rate).min(self.burst);
        *at = now;
        if *tokens >= 1.0 {
            *tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Submissions per client: a burst of 5, then one every 6 seconds (a
/// committee submits once per job).
const SUBMIT_RATE: f64 = 1.0 / 6.0;
const SUBMIT_BURST: f64 = 5.0;
/// Workers: health checks and refusals are answered while a submission
/// waits for finality.
const WORKERS: usize = 4;
/// Submissions waiting for the lock beyond this are turned away.
const MAX_QUEUED: usize = 8;

/// Serve on `addr` until stopped.
pub fn serve(ch: &Chain, addr: &str) -> Res<()> {
    serve_with(ch, addr, Limiter::new(SUBMIT_RATE, SUBMIT_BURST))
}

pub fn serve_with(ch: &Chain, addr: &str, limiter: Limiter) -> Res<()> {
    let server = tiny_http::Server::http(addr).map_err(|e| e.to_string())?;
    eprintln!("njd-node: forwarder on {addr} for registry {}", ch.registry);
    // One submission at a time, its checks taken under the same lock: two
    // valid calls for the same index can't both pass, so the second is
    // refused instead of paying for a transaction the registry rejects.
    let submit = std::sync::Mutex::new(());
    let queued = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..WORKERS {
            scope.spawn(|| {
                while let Ok(mut req) = server.recv() {
                    let url = req.url().to_string();
                    let ip = req.remote_addr().map(|a| a.ip());
                    let reply = (|| -> Result<Value, (u16, String)> {
                        let bad = |e: String| (400, e);
                        match (req.method(), url.as_str()) {
                            (tiny_http::Method::Get, "/health") => Ok(json!({"ok": true, "registry": ch.registry})),
                            (tiny_http::Method::Post, path) if path.starts_with("/registry/") => {
                                if !ip.is_some_and(|ip| limiter.allow(ip)) {
                                    return Err((429, "too many requests; slow down".into()));
                                }
                                let method = &path["/registry/".len()..];
                                let mut hexbody = String::new();
                                req.as_reader().take(64 * 1024).read_to_string(&mut hexbody).map_err(|e| bad(e.to_string()))?;
                                let body = hex::decode(hexbody.trim()).map_err(|_| bad("body must be hex".into()))?;
                                use std::sync::atomic::Ordering::SeqCst;
                                if queued.fetch_add(1, SeqCst) >= MAX_QUEUED {
                                    queued.fetch_sub(1, SeqCst);
                                    return Err((429, "busy; retry later".into()));
                                }
                                let r = (|| {
                                    // A panicking submission mustn't wedge the rest.
                                    let _one = submit.lock().unwrap_or_else(|p| p.into_inner());
                                    check(ch, method, &body).map_err(bad)?;
                                    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
                                    ch.call(&ch.registry, &format!("registry.{method}"), &body, now).map_err(bad)
                                })();
                                queued.fetch_sub(1, SeqCst);
                                let r = r?;
                                // The body is public: it goes on chain as it is.
                                eprintln!("njd-node: forwarded {method}: {} body={}", r.get("status").cloned().unwrap_or_default(), hex::encode(&body));
                                Ok(r)
                            }
                            _ => Err((404, "not found".into())),
                        }
                    })();
                    let (code, v) = match reply {
                        Ok(v) => (200, v),
                        Err((code, e)) => {
                            eprintln!("njd-node: refused {url}: {e}");
                            (code, json!({"status": "refused", "error": e}))
                        }
                    };
                    let _ = req.respond(tiny_http::Response::from_string(v.to_string()).with_status_code(code));
                }
            });
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn malformed_addresses_are_errors_not_panics() {
        assert!(chain::address_bytes("aa:bb").is_err());
        assert!(chain::address_bytes("nocolon").is_err());
        let a = "cd".repeat(32);
        assert!(chain::address_bytes(&format!("{a}:{a}")).is_ok());
    }

    #[test]
    fn the_limiter_allows_a_burst_then_refills() {
        let l = Limiter::new(10.0, 3.0);
        let ip: std::net::IpAddr = "10.0.0.1".parse().unwrap();
        let other: std::net::IpAddr = "10.0.0.2".parse().unwrap();
        assert!((0..3).all(|_| l.allow(ip)), "the burst");
        assert!(!l.allow(ip), "then refused");
        assert!(l.allow(other), "another client has its own bucket");
        std::thread::sleep(std::time::Duration::from_millis(250));
        assert!(l.allow(ip), "refilled");
    }

    #[test]
    fn floods_get_429_while_health_stays_up() {
        // A chain whose reads fail: every submission that passes the limiter
        // is refused (400), and the ones beyond the burst get 429.
        let dir = std::env::temp_dir().join(format!("njd-fwd-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cj = dir.join("chain.json");
        let a = "ab".repeat(32);
        std::fs::write(&cj, format!(r#"{{"rpc": "http://127.0.0.1:1", "registry": "{a}:{a}"}}"#)).unwrap();
        let ch = Chain::open(cj.to_str().unwrap()).unwrap();
        std::thread::spawn(move || serve_with(&ch, "127.0.0.1:9331", Limiter::new(0.01, 3.0)));
        std::thread::sleep(std::time::Duration::from_millis(300));
        let codes: Vec<u16> = (0..6)
            .map(|_| match ureq::post("http://127.0.0.1:9331/registry/enroll").send_string("00") {
                Ok(r) => r.status(),
                Err(ureq::Error::Status(c, _)) => c,
                Err(e) => panic!("{e}"),
            })
            .collect();
        assert_eq!(codes, vec![400, 400, 400, 429, 429, 429]);
        assert_eq!(ureq::get("http://127.0.0.1:9331/health").call().unwrap().status(), 200);
        std::fs::remove_dir_all(&dir).unwrap();
    }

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

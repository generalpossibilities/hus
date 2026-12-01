//! `njd-node`: a NotJustDex node's HUS custody duty, as one of three
//! operators of a job.
//!
//! ```text
//! njd-node keygen <key.json>
//! njd-node dkg       <committee.json> <me> <key.json> <out dir>      → pk.bin (all), share-<me>.bin (secret)
//! njd-node seal-demo <pk.bin> <out dir> [fingers]                     → synthetic records, as a phone makes them
//! njd-node match     <committee.json> <me> <key.json> <share.bin> <pk.bin> <stored.rec> <new.rec> [fingers]
//! njd-node seal-store <pk.bin> <out dir> [fingers]                    → record-store records: identity ‖ record
//! njd-node enroll    <committee.json> <me> <key.json> <share.bin> <chain.json> <slot> [fingers]
//! ```
//!
//! `enroll` is the committee's job for one record-store slot: read the slot
//! and every enrolled record from the chain, match against each (verified),
//! and if no one matches, sign the registry enrolment; operator 0 submits it
//! with the signatures of operators 0 and 1.
//!
//! `committee.json`: `{"job": "...", "members": [{"index": 0, "addr": "host:port", "key": "<Ed25519 hex>"}, ...]}`
//! (in a deployment, the node registry's current committee).

mod chain;
mod net;

use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use ed25519_dalek::{SigningKey, VerifyingKey};
use hus_sdk::cipher::lowmc::LowMc;
use hus_sdk::fusion::{threshold, DEFAULT_FALSE_REFUSAL_EXP};
use hus_sdk::lattice::saber::{PublicKey, L, N};
use hus_sdk::mpc::custody::{dkg, ArithShares, SharedSecret};
use hus_sdk::mpc::job::{demo_template, match_records, Layout, Record};
use hus_sdk::mpc::rss::{Engine, Net};
use rand::RngCore;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

type Res<T> = Result<T, String>;

fn die(e: impl std::fmt::Display) -> String {
    e.to_string()
}

fn read_json(p: &str) -> Res<Value> {
    serde_json::from_str(&fs::read_to_string(p).map_err(die)?).map_err(die)
}

fn hex32(v: &Value) -> Res<[u8; 32]> {
    let b = hex::decode(v.as_str().ok_or("expected a hex string")?).map_err(die)?;
    b.try_into().map_err(|_| "expected 32 bytes".to_string())
}

fn write_secret(p: &Path, data: &[u8]) -> Res<()> {
    fs::write(p, data).map_err(die)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(p, fs::Permissions::from_mode(0o600)).map_err(die)?;
    }
    Ok(())
}

struct Committee {
    job: String,
    members: Vec<net::Member>,
}

fn committee(p: &str) -> Res<Committee> {
    let v = read_json(p)?;
    let job = v["job"].as_str().ok_or("committee: job")?.to_string();
    let members = v["members"]
        .as_array()
        .ok_or("committee: members")?
        .iter()
        .map(|m| {
            Ok(net::Member {
                index: m["index"].as_u64().ok_or("member index")? as usize,
                addr: m["addr"].as_str().ok_or("member addr")?.to_string(),
                key: VerifyingKey::from_bytes(&hex32(&m["key"])?).map_err(die)?,
            })
        })
        .collect::<Res<Vec<_>>>()?;
    if members.len() != 3 || members.iter().enumerate().any(|(i, m)| m.index != i) {
        return Err("a committee here is exactly three members, indexed 0, 1, 2".into());
    }
    Ok(Committee { job, members })
}

fn signing_key(p: &str) -> Res<SigningKey> {
    Ok(SigningKey::from_bytes(&hex32(&read_json(p)?["secret"])?))
}

/// Connect, agree the pairwise PRF keys, and return this operator's engine.
fn join(c: &Committee, me: usize, key: &SigningKey) -> Res<(Engine, std::sync::Arc<std::sync::atomic::AtomicU64>)> {
    let mut tcp = net::connect(&c.job, me, &c.members, key, Duration::from_secs(120)).map_err(die)?;
    let sent = tcp.sent.clone();
    // PRF key `me` is shared with operator `me − 1`: draw it and send it there.
    let mut own = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut own);
    let (prev, next) = ((me + 2) % 3, (me + 1) % 3);
    tcp.send(prev, own.to_vec());
    let got = tcp.recv(next);
    let next_key: [u8; 32] = got.try_into().map_err(|_| "bad PRF key message")?;
    Ok((Engine::party(me, own, next_key, Box::new(tcp)), sent))
}

/// A joint random value: commit, then reveal.
fn coin(e: &mut Engine) -> Res<[u8; 32]> {
    let mut mine = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut mine);
    let commits = e.broadcast(Sha256::digest(mine).to_vec());
    let reveals = e.broadcast(mine.to_vec());
    let mut all = vec![(e.me().unwrap(), mine.to_vec())];
    let me = e.me().unwrap();
    for (k, (c, r)) in commits.iter().zip(&reveals).enumerate() {
        if Sha256::digest(r).as_slice() != c.as_slice() {
            return Err("a coin reveal didn't match its commitment".into());
        }
        all.push((if k == 0 { (me + 2) % 3 } else { (me + 1) % 3 }, r.clone()));
    }
    all.sort();
    let mut h = Sha256::new();
    for (_, r) in all {
        h.update(r);
    }
    Ok(h.finalize().into())
}

fn job_seed(job: &str) -> [u8; 32] {
    Sha256::digest([b"NJD-HUS-REGISTRY-KEY-v1/".as_slice(), job.as_bytes()].concat()).into()
}

fn pk_bytes(pk: &PublicKey) -> Vec<u8> {
    let mut out = pk.seed_a.to_vec();
    for c in pk.b.iter().flatten() {
        out.extend_from_slice(&c.to_le_bytes());
    }
    out
}

fn pk_from(b: &[u8]) -> Res<PublicKey> {
    if b.len() != 32 + 2 * L * N {
        return Err("bad public key file".into());
    }
    let c = |k: usize| u16::from_le_bytes([b[32 + 2 * k], b[33 + 2 * k]]);
    Ok(PublicKey { seed_a: b[..32].try_into().unwrap(), b: std::array::from_fn(|i| std::array::from_fn(|j| c(i * N + j))) })
}

/// This operator's two parts of the secret: `me ‖ part me ‖ part me + 1`.
fn share_bytes(me: usize, sk: &SharedSecret) -> Vec<u8> {
    let mut out = vec![me as u8];
    for p in [me, (me + 1) % 3] {
        for c in &sk.s.parts[p] {
            out.extend_from_slice(&c.to_le_bytes());
        }
    }
    out
}

fn share_from(me: usize, b: &[u8]) -> Res<SharedSecret> {
    let n = L * N;
    if b.len() != 1 + 4 * n || b[0] as usize != me {
        return Err("this share file belongs to another operator".into());
    }
    let read = |k: usize| -> Vec<u16> { (0..n).map(|i| u16::from_le_bytes([b[1 + 2 * (k * n + i)], b[2 + 2 * (k * n + i)]])).collect() };
    let mut parts: [Vec<u16>; 3] = [vec![0; n], vec![0; n], vec![0; n]];
    parts[me] = read(0);
    parts[(me + 1) % 3] = read(1);
    Ok(SharedSecret { s: ArithShares { parts } })
}

fn layout(fingers: Option<&String>) -> Res<Layout> {
    let f = fingers.map(|s| s.parse::<usize>()).transpose().map_err(die)?.unwrap_or(4);
    Ok(Layout { fingers: f, ..Layout::default() })
}

fn run(args: &[String]) -> Res<Value> {
    match args.first().map(String::as_str) {
        Some("keygen") => {
            let k = SigningKey::generate(&mut rand::rngs::OsRng);
            let v = json!({"secret": hex::encode(k.to_bytes()), "public": hex::encode(k.verifying_key().to_bytes())});
            write_secret(Path::new(args.get(1).ok_or("keygen <key.json>")?), v.to_string().as_bytes())?;
            Ok(json!({"public": v["public"]}))
        }
        Some("dkg") => {
            let [c, me, key, out] = [1, 2, 3, 4].map(|i| args.get(i).cloned().unwrap_or_default());
            let (c, me) = (committee(&c)?, me.parse::<usize>().map_err(die)?);
            let t = Instant::now();
            let (mut e, sent) = join(&c, me, &signing_key(&key)?)?;
            let mut contributions = [[0u8; 32]; 3];
            rand::rngs::OsRng.fill_bytes(&mut contributions[me]);
            let (pk, sk) = dkg(&mut e, &job_seed(&c.job), &contributions);
            fs::create_dir_all(&out).map_err(die)?;
            fs::write(Path::new(&out).join("pk.bin"), pk_bytes(&pk)).map_err(die)?;
            write_secret(&Path::new(&out).join(format!("share-{me}.bin")), &share_bytes(me, &sk))?;
            let pk_hash = hex::encode(Sha256::digest(pk_bytes(&pk)));
            Ok(json!({"operator": me, "public_key_sha256": pk_hash, "seconds": t.elapsed().as_secs_f64(),
                      "and_gates": e.and_gates, "rounds": e.rounds, "bytes_sent": sent.load(std::sync::atomic::Ordering::Relaxed)}))
        }
        Some("seal-demo") => {
            let pk = pk_from(&fs::read(args.get(1).ok_or("seal-demo <pk.bin> <out dir>")?).map_err(die)?)?;
            let out = Path::new(args.get(2).ok_or("seal-demo <pk.bin> <out dir>")?);
            let lay = layout(args.get(3))?;
            let cipher = LowMc::prototype(25);
            fs::create_dir_all(out).map_err(die)?;
            let people = [
                ("stored", 80, 80, 0),      // person 80, enrolled
                ("returning", 80, 80, 1),   // person 80 again, a harder capture
                ("lenses", 95, 80, 1),      // person 80 behind patterned lenses
                ("stranger", 81, 81, 1),    // someone else
            ];
            for (name, eyes, id, visit) in people {
                let rec = Record::seal(&pk, &cipher, &demo_template(&lay, eyes, id, visit), &mut rand::rngs::OsRng);
                fs::write(out.join(format!("{name}.rec")), rec.to_bytes()).map_err(die)?;
            }
            Ok(json!({"records": people.iter().map(|p| p.0).collect::<Vec<_>>(), "fingers": lay.fingers}))
        }
        Some("match") => {
            if args.len() < 8 {
                return Err("match <committee.json> <me> <key.json> <share.bin> <pk.bin> <stored.rec> <new.rec> [fingers]".into());
            }
            let (c, me) = (committee(&args[1])?, args[2].parse::<usize>().map_err(die)?);
            let sk = share_from(me, &fs::read(&args[4]).map_err(die)?)?;
            let _pk = pk_from(&fs::read(&args[5]).map_err(die)?)?;
            let rec = |p: &str| -> Res<Record> { Record::from_bytes(&fs::read(p).map_err(die)?).ok_or_else(|| "bad record".to_string()) };
            let (stored, new) = (rec(&args[6])?, rec(&args[7])?);
            let lay = layout(args.get(8))?;
            let t = Instant::now();
            let (mut e, sent) = join(&c, me, &signing_key(&args[3])?)?;
            let connected = t.elapsed().as_secs_f64();
            let coin = coin(&mut e)?;
            let th = threshold(1_000_000, DEFAULT_FALSE_REFUSAL_EXP);
            let result = match_records(&mut e, &sk, &LowMc::prototype(25), &lay, &stored, &new, th, coin);
            let bytes = sent.load(std::sync::atomic::Ordering::Relaxed);
            match result {
                Ok((dup, cost)) => Ok(json!({"operator": me, "same_person": dup, "seconds": t.elapsed().as_secs_f64(),
                    "connect_seconds": connected, "and_gates": cost.and_gates, "rounds": cost.rounds, "bytes_sent": bytes})),
                Err(abort) => Ok(json!({"operator": me, "aborted": format!("{abort:?}"), "seconds": t.elapsed().as_secs_f64()})),
            }
        }
        Some("seal-store") => {
            let pk = pk_from(&fs::read(args.get(1).ok_or("seal-store <pk.bin> <out dir>")?).map_err(die)?)?;
            let out = Path::new(args.get(2).ok_or("seal-store <pk.bin> <out dir>")?);
            let lay = layout(args.get(3))?;
            let cipher = LowMc::prototype(25);
            fs::create_dir_all(out).map_err(die)?;
            let people = [("stored", 80, 80, 0), ("returning", 80, 80, 1), ("lenses", 95, 80, 1), ("stranger", 81, 81, 1)];
            let mut sizes = 0;
            for (name, eyes, id, visit) in people {
                // The identity commitment, a canonical nonzero field element.
                let mut identity: [u8; 32] = Sha256::digest(format!("demo identity {name}")).into();
                identity[31] = 0;
                let rec = Record::seal(&pk, &cipher, &demo_template(&lay, eyes, id, visit), &mut rand::rngs::OsRng);
                let mut bytes = identity.to_vec();
                bytes.extend(rec.to_bytes());
                sizes = bytes.len();
                fs::write(out.join(format!("{name}.store")), &bytes).map_err(die)?;
            }
            Ok(json!({"records": people.iter().map(|p| p.0).collect::<Vec<_>>(), "record_bytes": sizes, "fingers": lay.fingers}))
        }
        Some("enroll") => {
            if args.len() < 7 {
                return Err("enroll <committee.json> <me> <key.json> <share.bin> <chain.json> <slot> [fingers]".into());
            }
            let (c, me) = (committee(&args[1])?, args[2].parse::<usize>().map_err(die)?);
            let key = signing_key(&args[3])?;
            let sk = share_from(me, &fs::read(&args[4]).map_err(die)?)?;
            let ch = chain::Chain::open(&args[5])?;
            let slot = args[6].parse::<usize>().map_err(die)?;
            let lay = layout(args.get(7))?;
            let t = Instant::now();

            // Read the chain: the new record, the enrolled ones, the next index.
            let registry = chain::address_bytes(&ch.registry)?;
            let slots = ch.store_slots()?;
            let new = slots.get(slot).ok_or("no such record-store slot")?;
            if chain::record_commitment(&registry, &new.record) != new.commitment {
                return Err("the store's commitment doesn't match its record".into());
            }
            let (index, enrolled) = ch.registry_enrolments()?;
            let identity: [u8; 32] = new.record[..32].try_into().unwrap();
            if enrolled.iter().any(|(id, _)| *id == identity) {
                return Ok(json!({"operator": me, "slot": slot, "outcome": "already enrolled"}));
            }
            let parse = |s: &chain::StoreSlot| Record::from_bytes(&s.record[32..]).ok_or_else(|| "bad record".to_string());
            let new_rec = parse(new)?;
            let candidates: Vec<(usize, Record)> = slots
                .iter()
                .enumerate()
                .filter(|(j, s)| *j != slot && !s.revoked && enrolled.iter().any(|(_, rc)| *rc == s.commitment))
                .map(|(j, s)| parse(s).map(|r| (j, r)))
                .collect::<Res<_>>()?;

            let (mut e, sent) = join(&c, me, &key)?;
            let base = coin(&mut e)?;
            let th = threshold(1_000_000, DEFAULT_FALSE_REFUSAL_EXP);
            let cipher = LowMc::prototype(25);
            let mut compared = Vec::new();
            for (k, (j, stored)) in candidates.iter().enumerate() {
                let coin_k: [u8; 32] = Sha256::digest([base.as_slice(), &(k as u64).to_le_bytes()].concat()).into();
                match match_records(&mut e, &sk, &cipher, &lay, stored, &new_rec, th, coin_k) {
                    Ok((true, _)) => {
                        return Ok(json!({"operator": me, "slot": slot, "outcome": "refused: already registered", "matched_slot": j,
                            "compared": compared.len() + 1, "seconds": t.elapsed().as_secs_f64()}));
                    }
                    Ok((false, _)) => compared.push(*j),
                    Err(abort) => return Ok(json!({"operator": me, "slot": slot, "outcome": format!("aborted: {abort:?}")})),
                }
            }

            // New to this registry: every operator signs; operator 0 submits.
            let msg = chain::enroll_message(&registry, index, &identity, &new.commitment);
            let mine = ed25519_dalek::Signer::sign(&key, &msg).to_bytes();
            let [prev, next] = e.broadcast(mine.to_vec());
            let mut sigs: Vec<(usize, Vec<u8>)> = vec![(me, mine.to_vec()), ((me + 2) % 3, prev), ((me + 1) % 3, next)];
            sigs.sort();
            for (i, s) in &sigs {
                let sig = ed25519_dalek::Signature::from_slice(s).map_err(die)?;
                c.members[*i].key.verify_strict(&msg, &sig).map_err(|_| format!("operator {i} sent a bad signature"))?;
            }
            let mut result = json!({"operator": me, "slot": slot, "outcome": "new: signed", "index": index,
                "compared": compared.len(), "seconds": t.elapsed().as_secs_f64(),
                "bytes_sent": sent.load(std::sync::atomic::Ordering::Relaxed)});
            if me == 0 {
                let mut body = identity.to_vec();
                body.extend_from_slice(&new.commitment);
                body.push(2);
                for (i, s) in sigs.iter().take(2) {
                    body.push(*i as u8);
                    body.extend_from_slice(s);
                }
                let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
                let r = ch.submit_enroll(&body, now)?;
                result["submitted"] = json!(r.get("status").cloned().unwrap_or(r.get("error").cloned().unwrap_or_default()));
                let (after, _) = ch.registry_enrolments()?;
                result["registry_count_after"] = json!(after);
            }
            Ok(result)
        }
        _ => Err("usage: njd-node keygen | dkg | seal-demo | match | seal-store | enroll (see the source header)".into()),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(v) => println!("{v}"),
        Err(e) => {
            eprintln!("njd-node: {e}");
            std::process::exit(1);
        }
    }
}

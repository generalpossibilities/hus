//! `njd-node`: a NotJustDex node's HUS custody duty, as one of three
//! operators of a job.
//!
//! ```text
//! njd-node keygen <key.json>
//! njd-node dkg       <committee.json> <me> <key.json> <out dir>      → pk.bin (all), share-<me>.bin (secret)
//! njd-node seal-demo <pk.bin> <out dir> [fingers]                     → synthetic records, as a phone makes them
//! njd-node match     <committee.json> <me> <key.json> <share.bin> <pk.bin> <stored.rec> <new.rec> [fingers]
//! njd-node seal-store <pk.bin> <chain.json> <out dir> [fingers]       → enrolment records: identity ‖ record
//! njd-node seal-station <pk.bin> <chain.json> <out dir> [fingers]   → records from the station pipeline (synthetic sessions)
//! njd-node handover  <old committee> <new committee> <key> <old share|-> <chain> <store> <shares> <epoch> <new share> [fingers]
//! njd-node handover-finish <shares>.handover.json  → resume a hand-over: done, pending or abandoned
//! njd-node committee-from <chain.json> <addresses.json> <job> <out> → committee.json from the node registry's committee
//! njd-node chain-serve <stand chain.json> [addr]                    → the chain RPC other machines' operators use
//! njd-node serve     <store dir> <chain.json> <policy.json> [addr]   → the stations' upload endpoint (vouched records only)
//! njd-node fetch-revocations <out file>                             → Google's Android attestation revocation list
//! njd-node gc        <store dir> <chain.json> [hours]                → delete records never enrolled
//! njd-node vouch     <record> <chain.json> <agent key> <out>          → an agent's evidence for a record
//! njd-node put       <store dir> <chain.json> <record> [evidence.json] → file a record (as an upload does); its commitment
//! njd-node audit     <store dir> <chain.json>                          → is every enrolled record here and intact?
//! njd-node revoke    <committee.json> <me> <key.json> <chain.json> <store dir> <share dir> <registry index>
//! njd-node reshuffle <committee.json> <me> <key.json> <share.bin> <chain.json> <store dir> <share dir> <epoch dir> [fingers]
//! njd-node enroll    <committee.json> <me> <key.json> <share.bin> <chain.json> <store dir> <share dir> <commitment> [fingers]
//!                    --admission=<policy.json> [--epoch=<epoch dir>] [--full] [--groups=N] [--audit=N]
//! njd-node approve   <key.json> <chain.json> <action> [what]        → one operator's approval (JSON); see `approve`
//! njd-node submit    <chain.json> <action> [what] --by=<approval.json>...  → sends the approved call
//!                    actions: bind-consumer <address>, propose-upgrade <code id ‖ hash>, cancel-upgrade, lock,
//!                    and upgrade <code id ‖ hash>, which needs no approval once the wait is over
//! njd-node signup    <chain.json> <demo person> <signal hex>        → a demo person's sign-up (STARK proof) from chain.json's wallet
//! ```
//!
//! `enroll` is the committee's job for one new record, named by its
//! commitment:
//! 1. read the registry's enrolments (identity, record commitment) and next
//!    index from the chain;
//! 2. sync records: the operators swap bitmaps of what they lack, and the
//!    lowest-indexed holder of each missing record sends it; every record
//!    received is checked against its commitment. If any enrolled record
//!    can't be found, the job stops: skipping it would let a duplicate in;
//! 3. screen the new record against everyone enrolled at once
//!    (`hus_sdk::mpc::job::screen`): enrolled people come from the ring
//!    shares kept in `<share dir>` where all three operators hold the same
//!    sharing, otherwise from their records, converted again; both layers
//!    are checked and only one bit is opened, so no one learns which
//!    enrolled person matched;
//! 4. if no one matches, every operator signs the registry enrolment, and
//!    operator 0 submits it with the signatures of operators 0 and 1. The
//!    new record's ring shares are kept for later jobs.
//!
//! Records live in each node's store ([`store`]); the chain holds only the
//! registry, whose commitments are the records' fingerprints.
//!
//! `committee.json`: `{"job": "...", "members": [{"index": 0, "addr": "host:port", "key": "<hybrid key hex>"}, ...]}`
//! (in a deployment, the node registry's current committee).
//!
//! An operator's key is hybrid (`hus-hybrid-sig`): its Ed25519 key ‖ an
//! SLH-DSA-SHA2-128s key derived from the same 32-byte secret, 64 bytes.
//! Registry messages carry both signatures; the links authenticate with the
//! Ed25519 half.

// Wire formats and job state are tuples of byte arrays by design.
#![allow(clippy::type_complexity)]

mod admission;
mod approve;
mod chain;
mod net;
mod secret;
mod store;

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use ed25519_dalek::{SigningKey, VerifyingKey};
use hus_sdk::cipher::RecordCipher;
use hus_sdk::fusion::{threshold, DEFAULT_FALSE_REFUSAL_EXP};
use hus_sdk::lattice::capsule::PublicKey;
use hus_sdk::mpc::arith::{Arith, Macs};
use hus_sdk::mpc::custody::{dkg, ArithShares, SharedSecret, SECRET_COEFFICIENTS};
use hus_sdk::mpc::job::{
    demo_template, epoch_values, iris_values, match_records_ring as match_records, ring_values,
    screen, screen_epoch, tag_values, Candidate, Layout, Record, Stage1,
};
use hus_sdk::mpc::malicious::verify_macs;
use hus_sdk::mpc::reshare::{collect, deal};
use hus_sdk::mpc::rss::{Engine, Net};
use hus_sdk::mpc::shuffle::shuffle_block;
use hus_sdk::screening::{audit_due, CaptureReport, REPORT_BYTES};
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
    hexn(v)
}

fn hexn<const N: usize>(v: &Value) -> Res<[u8; N]> {
    let b = hex::decode(v.as_str().ok_or("expected a hex string")?).map_err(die)?;
    b.try_into().map_err(|_| format!("expected {N} bytes"))
}

/// An operator's hybrid signer: its Ed25519 key and the SLH-DSA key derived
/// from the same secret.
fn hybrid(k: &SigningKey) -> hus_hybrid_sig::Signer {
    hus_hybrid_sig::Signer::from_secret(&k.to_bytes())
}

/// Both halves of a hybrid signature, as the contracts check them.
fn hybrid_ok(key: &[u8; hus_hybrid_sig::KEY], msg: &[u8], sig: &[u8]) -> bool {
    hus_hybrid_sig::verify(key, sig, msg, |k, s, m| {
        VerifyingKey::from_bytes(k).is_ok_and(|v| {
            v.verify_strict(m, &ed25519_dalek::Signature::from_bytes(s))
                .is_ok()
        })
    })
}

/// Write a secret file: mode 0600, sealed when the node has a passphrase
/// (`secret`).
fn write_secret(p: &Path, data: &[u8]) -> Res<()> {
    secret::write(p, data, &secret::process_salt())
}

/// A key file: `{"public", "secret"}`, or `{"public", "sealed"}` when the
/// node has a passphrase (scripts read the public key either way).
fn key_json(k: &SigningKey) -> Res<Value> {
    let public = hex::encode(hybrid(k).public());
    if secret::sealing() {
        Ok(
            json!({"public": public, "sealed": hex::encode(secret::seal(&k.to_bytes(), &secret::process_salt())?)}),
        )
    } else {
        Ok(json!({"public": public, "secret": hex::encode(k.to_bytes())}))
    }
}

struct Committee {
    job: String,
    /// The node registry epoch it was drawn for (`committee-from`), if any.
    epoch: Option<u64>,
    /// The links' view: each member's Ed25519 half.
    members: Vec<net::Member>,
    /// The hybrid keys, as the registries list them.
    keys: Vec<[u8; hus_hybrid_sig::KEY]>,
}

fn committee(p: &str) -> Res<Committee> {
    let v = read_json(p)?;
    let job = v["job"].as_str().ok_or("committee: job")?.to_string();
    let listed = v["members"].as_array().ok_or("committee: members")?;
    let keys = listed
        .iter()
        .map(|m| hexn(&m["key"]))
        .collect::<Res<Vec<[u8; hus_hybrid_sig::KEY]>>>()?;
    let members = listed
        .iter()
        .zip(&keys)
        .map(|(m, k)| {
            Ok(net::Member {
                index: m["index"].as_u64().ok_or("member index")? as usize,
                addr: m["addr"].as_str().ok_or("member addr")?.to_string(),
                key: VerifyingKey::from_bytes(k[..32].try_into().unwrap()).map_err(die)?,
            })
        })
        .collect::<Res<Vec<_>>>()?;
    if members.len() != 3 || members.iter().enumerate().any(|(i, m)| m.index != i) {
        return Err("a committee here is exactly three members, indexed 0, 1, 2".into());
    }
    Ok(Committee {
        job,
        epoch: v["epoch"].as_u64(),
        members,
        keys,
    })
}

fn signing_key(p: &str) -> Res<SigningKey> {
    let v = read_json(p)?;
    let bytes: zeroize::Zeroizing<Vec<u8>> = match (v["sealed"].as_str(), v["secret"].as_str()) {
        (Some(sealed), _) => {
            secret::open(&hex::decode(sealed).map_err(die)?).map_err(|e| format!("{p}: {e}"))?
        }
        (None, Some(plain)) => zeroize::Zeroizing::new(hex::decode(plain).map_err(die)?),
        _ => return Err(format!("{p}: no key")),
    };
    let k: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| format!("{p}: a key is 32 bytes"))?;
    Ok(SigningKey::from_bytes(&k))
}

/// Connect, agree the pairwise PRF keys, and return this operator's engine.
fn join(
    c: &Committee,
    me: usize,
    key: &SigningKey,
) -> Res<(
    Engine,
    std::sync::Arc<std::sync::atomic::AtomicU64>,
    net::Channels,
)> {
    let mut tcp =
        net::connect(&c.job, me, &c.members, key, Duration::from_secs(120)).map_err(die)?;
    let sent = tcp.sent.clone();
    let channels = tcp.channels();
    // PRF key `me` is shared with operator `me − 1`: draw it and send it there.
    let mut own = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut own);
    let (prev, next) = ((me + 2) % 3, (me + 1) % 3);
    tcp.send(prev, own.to_vec());
    let got = tcp.recv(next);
    let next_key: [u8; 32] = got.try_into().map_err(|_| "bad PRF key message")?;
    Ok((
        Engine::party(me, own, next_key, Box::new(tcp)),
        sent,
        channels,
    ))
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
    pk.to_bytes()
}

fn pk_from(b: &[u8]) -> Res<PublicKey> {
    PublicKey::from_bytes(b).ok_or_else(|| "bad public key file".to_string())
}

/// This operator's two parts of the secret: `me ‖ part me ‖ part me + 1`.
fn share_bytes(me: usize, sk: &SharedSecret) -> zeroize::Zeroizing<Vec<u8>> {
    let mut out = zeroize::Zeroizing::new(vec![me as u8]);
    for p in [me, (me + 1) % 3] {
        for c in &sk.s.parts[p] {
            out.extend_from_slice(&c.to_le_bytes());
        }
    }
    out
}

fn share_from(me: usize, b: &[u8]) -> Res<SharedSecret> {
    let n = SECRET_COEFFICIENTS;
    if b.len() != 1 + 4 * n {
        return Err(format!("a share file of {} bytes, not {}: from before the hybrid (Saber + Frodo) key? Run a new DKG", b.len(), 1 + 4 * n));
    }
    if b[0] as usize != me {
        return Err("this share file belongs to another operator".into());
    }
    let read = |k: usize| -> Vec<u16> {
        (0..n)
            .map(|i| u16::from_le_bytes([b[1 + 2 * (k * n + i)], b[2 + 2 * (k * n + i)]]))
            .collect()
    };
    let mut parts: [Vec<u16>; 3] = [vec![0; n], vec![0; n], vec![0; n]];
    parts[me] = read(0);
    parts[(me + 1) % 3] = read(1);
    Ok(SharedSecret {
        s: ArithShares { parts },
    })
}

/// A demo person's identity secret for one registry, as their phone would
/// derive it (the seed from a label here, never for real use).
fn demo_secret(label: &str, registry: &[u8; 64]) -> hus_sdk::membership::Digest {
    hus_sdk::membership::secret_for(&Sha256::digest(label).into(), registry)
}

/// The identity commitment that registry enrols for a demo person: a
/// Poseidon2 digest, canonical as the registry requires.
fn demo_identity(label: &str, registry: &[u8; 64]) -> [u8; 32] {
    hus_sdk::membership::commitment(&demo_secret(label, registry))
}

fn layout(fingers: Option<&String>) -> Res<Layout> {
    let f = fingers
        .map(|s| s.parse::<usize>())
        .transpose()
        .map_err(die)?
        .unwrap_or(4);
    Ok(Layout {
        fingers: f,
        ..Layout::default()
    })
}

/// The encrypted record inside a stored one (identity ‖ capture report ‖
/// record), refused unless its body is exactly the job's layout.
fn job_record(stored: &[u8], lay: &Layout) -> Res<Record> {
    let b = stored.get(32 + REPORT_BYTES..).ok_or("short record")?;
    Record::from_bytes_for(b, lay).ok_or_else(|| {
        format!(
            "a record of another layout: {} body bytes, this registry's layout has {}",
            b.len()
                .saturating_sub(hus_sdk::lattice::capsule::CIPHERTEXT_BYTES + 12),
            lay.bytes()
        )
    })
}

/// `%XX` escapes in a query value (addresses carry `:` as `%3A`).
fn percent_decode(s: &str) -> Res<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let h = s.get(i + 1..i + 3).ok_or("bad escape")?;
            out.push(u8::from_str_radix(h, 16).map_err(|_| "bad escape")?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(die)
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// The demo sealers' evidence: the agent's signature over the record's
/// station challenge (`--agent=<key.json>`, with `--chain=` for the registry).
fn demo_evidence(args: &[String], record: &[u8]) -> Res<Option<Value>> {
    let Some(agent) = args.iter().find_map(|a| a.strip_prefix("--agent=")) else {
        return Ok(None);
    };
    let chain_path = args
        .iter()
        .find_map(|a| a.strip_prefix("--chain="))
        .ok_or("--agent needs --chain=<chain.json>")?;
    let ch = chain::Chain::open(chain_path)?;
    let registry = chain::address_bytes(&ch.registry)?;
    let key = signing_key(agent)?;
    let ch_c = hus_sdk::station::station_challenge(
        &registry,
        &chain::record_commitment(&registry, record),
    );
    let sig = ed25519_dalek::Signer::sign(&key, &ch_c).to_bytes();
    Ok(Some(admission::evidence_json(
        None,
        Some((&key.verifying_key().to_bytes(), &sig)),
    )))
}

/// A job runs only with this epoch's committee: `committee.json` must list
/// the node registry's committee (when the chain names one) and the HUS
/// registry's, in the same order (operator index = signature index), and
/// this operator's key must be its slot. Returns the epoch, if any.
fn check_committee(
    c: &Committee,
    ch: &chain::Chain,
    me: usize,
    key: &SigningKey,
) -> Res<Option<u64>> {
    let listed = c.keys.clone();
    if listed[me] != hybrid(key).public() {
        return Err(format!(
            "this operator's key isn't slot {me} of committee.json"
        ));
    }
    let (_, hus) = ch.hus_committee()?;
    if hus != listed {
        return Err("committee.json doesn't match the HUS registry's committee".into());
    }
    match ch.node_committee()? {
        None => Ok(None),
        Some((epoch, _, drawn)) if drawn == listed => Ok(Some(epoch)),
        Some((epoch, _, _)) => Err(format!(
            "committee.json isn't the node registry's committee for epoch {epoch}"
        )),
    }
}

/// The operators read the same registry state, or the job stops: one stale
/// or lying reader can't make the committee compare against fewer people.
fn agree_on_registry(e: &mut Engine, view: &chain::RegistryView) -> Res<()> {
    let mine: [u8; 32] =
        Sha256::digest([b"NJD-REGISTRY-VIEW-v1".as_slice(), &view.raw].concat()).into();
    let [p, n] = e.broadcast(mine.to_vec());
    if p != mine || n != mine {
        return Err(
            "the operators read different registry states (a reader is stale or lying); retry"
                .into(),
        );
    }
    Ok(())
}

/// A record no operator could provide: the first that no one holds, or one
/// that wasn't delivered.
enum SyncGap {
    NoHolder(usize),
    Undelivered(usize),
}

/// Bring every operator's store up to `needed`: each says which records it
/// lacks, the planned holder sends them, and each checks what it receives
/// against its commitment. How many it received.
fn sync_records(
    e: &mut Engine,
    me: usize,
    st: &store::Store,
    needed: &[[u8; 32]],
) -> Res<Result<usize, SyncGap>> {
    let mine: Vec<bool> = needed.iter().map(|rc| st.get(rc).is_none()).collect();
    let [bp, bn] = e.broadcast(store::bitmap(&mine));
    let (prev, next) = ((me + 2) % 3, (me + 1) % 3);
    let mut lacks: [Vec<bool>; 3] = Default::default();
    lacks[me] = mine.clone();
    lacks[prev] = store::from_bitmap(&bp, needed.len())?;
    lacks[next] = store::from_bitmap(&bn, needed.len())?;
    let sends = match store::plan(&lacks) {
        Ok(s) => s,
        Err(k) => return Ok(Err(SyncGap::NoHolder(k))),
    };
    let items: Vec<(usize, Vec<u8>)> = sends[me]
        .iter()
        .map(|&k| (k, st.get(&needed[k]).unwrap()))
        .collect();
    let [rp, rn] = e.broadcast(store::pack_records(&items));
    let mut received = 0;
    for (from, msg) in [(prev, rp), (next, rn)] {
        for (k, r) in store::unpack_records(&msg)? {
            if !sends[from].contains(&k) {
                return Err(format!(
                    "operator {from} sent a record it wasn't due to send"
                ));
            }
            if mine[k] {
                st.put_expected(&needed[k], &r)
                    .map_err(|e| format!("operator {from}: {e}"))?;
                received += 1;
            }
        }
    }
    if let Some(k) = (0..needed.len()).find(|&k| st.get(&needed[k]).is_none()) {
        return Ok(Err(SyncGap::Undelivered(k)));
    }
    Ok(Ok(received))
}

/// Admission of record `rc`: the operators share the evidence they hold
/// (it proves itself) and each checks it against its policy. What vouched,
/// or why not. Verified evidence is kept.
fn shared_admission(
    e: &mut Engine,
    st: &store::Store,
    policy: &admission::Policy,
    registry: &[u8; 64],
    rc: &[u8; 32],
) -> Res<Result<Value, String>> {
    let mine_ev = st.evidence(rc).map(|v| v.to_string()).unwrap_or_default();
    let [evp, evn] = e.broadcast(mine_ev.clone().into_bytes());
    let offered: Vec<Value> = [mine_ev.into_bytes(), evp, evn]
        .iter()
        .filter(|b| !b.is_empty())
        .filter_map(|b| serde_json::from_slice(b).ok())
        .collect();
    // The first that verifies; failing that, the first offered, so the
    // refusal says why it failed.
    let evidence = offered
        .iter()
        .find(|v| admission::admit(policy, registry, rc, Some(v), now_secs()).is_ok())
        .or(offered.first())
        .cloned();
    match admission::admit(policy, registry, rc, evidence.as_ref(), now_secs()) {
        Ok(v) => {
            if let Some(ev) = &evidence {
                st.put_evidence(rc, ev)?; // it verified: it vouches here too
            }
            Ok(Ok(v))
        }
        Err(why) => Ok(Err(why)),
    }
}

/// How long each operator waits for the one before it to land a signed
/// call before submitting it itself.
const TURN: Duration = Duration::from_secs(60);

/// Submit a committee-signed call in turn: operator 0 at once, each next one
/// only if the registry still hasn't changed after its turn. No single
/// operator can withhold a call the committee signed. Every operator holds
/// the same signatures, so any of them can build the same body.
fn submit_in_turn(
    ch: &chain::Chain,
    turn: usize,
    method: &str,
    body: &[u8],
    before: &[u8],
) -> Res<Value> {
    // What counts is this call's own effect (`chain::Intent`) on the state it
    // was signed on: an unrelated change or a failed read is not success.
    let intent = chain::Intent::of(method, body, before)?;
    let landed = || {
        ch.raw_state(&ch.registry)
            .map(|r| intent.landed(&r))
            .unwrap_or(false)
    };
    // Drill: NJD_DRILL_WITHHOLD=<turn> (or `all`) makes that operator sign
    // but never submit, as a withholding operator would.
    let drill = std::env::var("NJD_DRILL_WITHHOLD").unwrap_or_default();
    if drill == "all" || drill.parse::<usize>().ok() == Some(turn) {
        return Ok(
            json!({"status": "withheld (drill)", "landed": false, "by": "nobody: this operator withheld"}),
        );
    }
    let start = Instant::now();
    while start.elapsed() < TURN * turn as u32 {
        if landed() {
            return Ok(json!({"status": "ok", "landed": true, "by": "an earlier operator"}));
        }
        std::thread::sleep(Duration::from_secs(2));
    }
    if landed() {
        return Ok(json!({"status": "ok", "landed": true, "by": "an earlier operator"}));
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut r = ch.call(&ch.registry, method, body, now)?;
    r["landed"] = json!(r["status"] == "ok");
    r["by"] = json!("this operator");
    Ok(r)
}

/// Whether all three operators reached `ok`.
fn all_agree(e: &mut Engine, ok: bool) -> bool {
    let [p, n] = e.broadcast(vec![ok as u8]);
    ok && p == [1] && n == [1]
}

/// What an incoming operator sends each outgoing one once its staged shares
/// are durably stored.
fn stored_ack(label: &[u8; 32], member: &[u8; 32], records: usize) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"NJD-HUS-HANDOVER-STORED-v1");
    h.update(label);
    h.update(member);
    h.update((records as u64).to_le_bytes());
    h.finalize().into()
}

/// Absolute, pairwise different, and none inside another: the old share,
/// share dir, epoch dir and new share of a hand-over ("-" for no old share
/// is skipped, but keeps its place in the result).
fn distinct_paths(ps: &[&str]) -> Res<Vec<PathBuf>> {
    let abs: Vec<PathBuf> = ps
        .iter()
        .map(|p| std::path::absolute(p).map_err(die))
        .collect::<Res<_>>()?;
    for i in 0..ps.len() {
        for j in 0..ps.len() {
            if i != j && ps[i] != "-" && ps[j] != "-" && abs[j].starts_with(&abs[i]) {
                return Err(format!("hand-over paths overlap: {} and {}", ps[i], ps[j]));
            }
        }
    }
    Ok(abs)
}

/// The incoming committee must be the node registry's election: its keys in
/// drawn order, the epoch the file was made for, past the outgoing
/// committee's, and a size and threshold this implementation runs.
fn check_incoming(ch: &chain::Chain, old: &Committee, new: &Committee) -> Res<u8> {
    let (epoch, t, keys) = ch.node_committee()?.ok_or(
        "a hand-over needs chain.json's node_registry: the incoming committee is its election",
    )?;
    if new.keys != keys {
        return Err(
            "the incoming committee isn't the node registry's committee, in its order".into(),
        );
    }
    if new.epoch != Some(epoch) {
        return Err(format!(
            "the incoming committee file is for epoch {:?}; the node registry is at epoch {epoch}",
            new.epoch
        ));
    }
    if old.epoch.is_some_and(|e| e >= epoch) {
        return Err("the node registry hasn't moved past the outgoing committee's epoch".into());
    }
    if t != 2 || keys.len() != 3 {
        return Err(format!(
            "this node runs 2-of-3 committees; the node registry elected {t}-of-{}",
            keys.len()
        ));
    }
    Ok(t)
}

/// Finish a hand-over from its plan, idempotently (safe to rerun after a
/// crash at any step).
fn handover_finish(plan_path: &Path) -> Res<Value> {
    let p = read_json(plan_path.to_str().ok_or("plan path")?)?;
    let st = |k: &str| -> Res<String> {
        Ok(p[k]
            .as_str()
            .ok_or_else(|| format!("plan: {k}"))?
            .to_string())
    };
    let keys = |k: &str| -> Res<Vec<[u8; hus_hybrid_sig::KEY]>> {
        p[k].as_array()
            .ok_or("plan: keys")?
            .iter()
            .map(hexn)
            .collect()
    };
    let ch = chain::Chain::open(&st("chain")?)?;
    let raw = ch.raw_state(&ch.registry)?;
    let intent = chain::Intent::Rotate {
        nonce: p["nonce"].as_u64().ok_or("plan: nonce")?,
        t: p["t"].as_u64().ok_or("plan: t")? as u8,
        keys: keys("new_keys")?,
    };
    let (old_share, new_share, share_dir, epoch_dir) = (
        st("old_share")?,
        st("new_share")?,
        st("share_dir")?,
        st("epoch_dir")?,
    );
    let (staged_key, staged_dir, retired) = (
        format!("{new_share}.staged"),
        format!("{share_dir}.staged"),
        format!("{share_dir}.retired"),
    );
    let (is_old, is_new) = (p["old_index"].is_u64(), p["new_index"].is_u64());
    if !intent.landed(&raw) {
        let now = hus_registry_core::committee_of(&raw)
            .map(|c| c.1)
            .unwrap_or_default();
        if now == keys("old_keys")? {
            return Ok(
                json!({"handover": "pending: the rotation isn't on chain; old shares kept", "plan": plan_path}),
            );
        }
        let _ = fs::remove_file(&staged_key);
        let _ = fs::remove_dir_all(&staged_dir);
        let _ = fs::remove_file(plan_path);
        return Ok(
            json!({"handover": "abandoned: the registry has another committee; staging discarded, old shares kept"}),
        );
    }
    let mut out = json!({"handover": "done"});
    if is_new {
        if Path::new(&staged_key).exists() {
            fs::rename(&staged_key, &new_share).map_err(die)?;
        }
        if Path::new(&staged_dir).exists() {
            let fresh: std::collections::HashSet<[u8; 32]> =
                store::Shares::open(Path::new(&staged_dir))?
                    .list()
                    .into_iter()
                    .collect();
            if Path::new(&share_dir).exists() {
                let stale = store::Shares::open(Path::new(&share_dir))?
                    .list()
                    .iter()
                    .filter(|c| !fresh.contains(*c))
                    .count();
                out["stale_shares_deleted"] = json!(stale);
                fs::rename(&share_dir, &retired).map_err(die)?;
            }
            fs::rename(&staged_dir, &share_dir).map_err(die)?;
        }
        secret::sync_dir(Path::new(&share_dir))?;
    }
    // Every old operator deletes its old key share (continuing ones now hold
    // the new one); a leaving one keeps nothing of the registry's.
    if is_old && old_share != "-" {
        let _ = fs::remove_file(&old_share);
    }
    let _ = fs::remove_dir_all(&retired);
    if is_old && !is_new {
        let _ = fs::remove_dir_all(&share_dir);
        out["deleted"] = json!(true);
    }
    let _ = fs::remove_dir_all(&epoch_dir); // the new committee reshuffles
    let _ = fs::remove_file(plan_path);
    Ok(out)
}

fn run(args: &[String]) -> Res<Value> {
    match args.first().map(String::as_str) {
        Some("keygen") => {
            let k = SigningKey::generate(&mut rand::rngs::OsRng);
            let v = key_json(&k)?;
            secret::write_0600(Path::new(args.get(1).ok_or("keygen <key.json>")?), zeroize::Zeroizing::new(v.to_string()).as_bytes())?;
            Ok(json!({"public": v["public"], "sealed": secret::sealing()}))
        }
        Some("seal-secrets") => {
            // Seal a node's existing secret files under its passphrase: key
            // files, key shares, and kept-share or epoch directories.
            if !secret::sealing() {
                return Err("set NJD_PASSPHRASE_FILE first".into());
            }
            let mut sealed = Vec::new();
            for a in &args[1..] {
                let p = Path::new(a);
                if p.is_dir() {
                    let n = store::Shares::open(p)?.seal_all()?;
                    sealed.push(json!({"dir": a, "files": n}));
                } else if let Ok(v) = read_json(a) {
                    if v.get("secret").is_some() {
                        secret::write_0600(p, zeroize::Zeroizing::new(key_json(&signing_key(a)?)?.to_string()).as_bytes())?;
                        sealed.push(json!({"key": a}));
                    }
                } else {
                    let plain = secret::read(p)?;
                    if !secret::is_sealed(&fs::read(p).map_err(die)?) {
                        write_secret(p, &plain)?;
                        sealed.push(json!({"file": a}));
                    }
                }
            }
            Ok(json!({"sealed": sealed}))
        }
        Some("dkg") => {
            let [c, me, key, out] = [1, 2, 3, 4].map(|i| args.get(i).cloned().unwrap_or_default());
            let (c, me) = (committee(&c)?, me.parse::<usize>().map_err(die)?);
            let t = Instant::now();
            let (mut e, sent, _) = join(&c, me, &signing_key(&key)?)?;
            // The secret is drawn inside the MPC; a cheater only makes it abort.
            let dkg_coin = coin(&mut e)?;
            let (pk, sk) = dkg(&mut e, &job_seed(&c.job), dkg_coin).map_err(|a| format!("dkg aborted: {a:?}"))?;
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
            let cipher = RecordCipher::RECORDS;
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
            let sk = share_from(me, &secret::read(Path::new(&args[4]))?)?;
            let _pk = pk_from(&fs::read(&args[5]).map_err(die)?)?;
            let rec = |p: &str| -> Res<Record> { Record::from_bytes(&fs::read(p).map_err(die)?).ok_or_else(|| "bad record".to_string()) };
            let (stored, new) = (rec(&args[6])?, rec(&args[7])?);
            let lay = layout(args.get(8))?;
            let t = Instant::now();
            let (mut e, sent, _) = join(&c, me, &signing_key(&args[3])?)?;
            let connected = t.elapsed().as_secs_f64();
            let coin = coin(&mut e)?;
            let th = threshold(1_000_000, DEFAULT_FALSE_REFUSAL_EXP);
            let result = match_records(&mut e, &sk, &RecordCipher::RECORDS, &lay, &stored, &new, th, coin);
            let bytes = sent.load(std::sync::atomic::Ordering::Relaxed);
            match result {
                Ok((dup, cost)) => Ok(json!({"operator": me, "same_person": dup, "seconds": t.elapsed().as_secs_f64(),
                    "connect_seconds": connected, "and_gates": cost.and_gates, "rounds": cost.rounds, "bytes_sent": bytes})),
                Err(abort) => Ok(json!({"operator": me, "aborted": format!("{abort:?}"), "seconds": t.elapsed().as_secs_f64()})),
            }
        }
        Some("seal-store") => {
            let usage = "seal-store <pk.bin> <chain.json> <out dir> [fingers]";
            let pk = pk_from(&fs::read(args.get(1).ok_or(usage)?).map_err(die)?)?;
            let ch = chain::Chain::open(args.get(2).ok_or(usage)?)?;
            let registry = chain::address_bytes(&ch.registry)?;
            let out = Path::new(args.get(3).ok_or(usage)?);
            let lay = layout(args.get(4))?;
            let cipher = RecordCipher::RECORDS;
            fs::create_dir_all(out).map_err(die)?;
            // (name, eyes, fingers, visit, capture report reasons). Person 80
            // comes back behind patterned lenses (eyes 95) three times: once
            // the station's lens check flags it, twice it misses.
            use hus_sdk::screening::reason;
            let people = [
                ("stored", 80, 80, 0, 0),
                ("returning", 80, 80, 1, 0),
                ("poor", 80, 80, 1, reason::LOW_IRIS_QUALITY),
                ("lenses", 95, 80, 1, reason::LENS_SUSPECT),
                ("lenses-audited", 95, 80, 1, 0),
                ("lenses-missed", 95, 80, 1, 0),
                ("lenses-retry", 95, 80, 1, 0),
                ("stranger", 81, 81, 1, 0),
                ("other", 82, 82, 1, 0),
                ("late", 83, 83, 0, 0),
                ("late-again", 83, 83, 1, 0),
                ("other-again", 82, 82, 0, 0),
                ("other-scan", 82, 82, 1, 0),  // person 82's fresh scan, to remove their own slot
                ("newcomer", 84, 84, 0, 0),
                ("newcomer-2", 85, 85, 0, 0),
                ("withheld", 86, 86, 0, 0),  // enrolled although operator 0 withholds its submission
                ("stalled", 87, 87, 0, 0),   // signed by all, submitted by none: its slot stays bound to it
                ("racer", 88, 88, 0, 0),     // another record for that slot: never signed for it
            ];
            let mut sizes = 0;
            for (name, eyes, id, visit, reasons) in people {
                let identity = demo_identity(&format!("demo identity {name}"), &registry);
                let rec = Record::seal(&pk, &cipher, &demo_template(&lay, eyes, id, visit), &mut rand::rngs::OsRng);
                // identity ‖ capture report ‖ record: the commitment covers all.
                let mut bytes = identity.to_vec();
                bytes.extend(CaptureReport { reasons }.to_bytes());
                bytes.extend(rec.to_bytes());
                sizes = bytes.len();
                fs::write(out.join(format!("{name}.store")), &bytes).map_err(die)?;
                if let Some(ev) = demo_evidence(args, &bytes)? {
                    fs::write(out.join(format!("{name}.att")), ev.to_string()).map_err(die)?;
                }
            }
            Ok(json!({"records": people.iter().map(|p| p.0).collect::<Vec<_>>(), "record_bytes": sizes, "fingers": lay.fingers}))
        }
        Some("seal-station") => {
            // Records made by the station pipeline itself, from synthetic
            // reflex sessions and finger presses: person 90, person 90 again,
            // and person 90 behind patterned lenses (flagged by the lens
            // check, not by hand).
            use hus_sdk::fingerprint::synth::{impression, master, Press, IMP_H, IMP_W};
            use hus_sdk::fingerprint::FingerImage;
            use hus_sdk::iris::{synth::Scene, GrayImage};
            use hus_sdk::station::{seal_enrolment, synth::session, StationInput};
            let usage = "seal-station <pk.bin> <chain.json> <out dir> [fingers]";
            let pk = pk_from(&fs::read(args.get(1).ok_or(usage)?).map_err(die)?)?;
            let ch = chain::Chain::open(args.get(2).ok_or(usage)?)?;
            let registry = chain::address_bytes(&ch.registry)?;
            let out = Path::new(args.get(3).ok_or(usage)?);
            let lay = layout(args.get(4))?;
            fs::create_dir_all(out).map_err(die)?;
            let cipher = RecordCipher::RECORDS;
            let (frame_ms, n) = (50u32, 250usize);
            let hard = |seed: u64| Press { rotation: 0.15, dx: 10.0, dy: -8.0, distortion: 2.0, noise: 9.0, dry: 0.2, seed: 60 + seed };
            // (name, eye textures (the lens print, behind lenses), lens, nonce, noise, hard presses)
            let people: [(&str, [u64; 2], bool, u8, u64, bool); 3] = [
                ("st-stored", [3000, 3001], false, 1, 100, false),
                ("st-returning", [3000, 3001], false, 2, 900, true),
                ("st-lenses", [4000, 4001], true, 3, 1700, true),
            ];
            let mut report = Vec::new();
            for (name, eyes, lens, nonce_b, noise, hard_press) in people {
                let t = Instant::now();
                let nonce = [nonce_b; 32];
                let px = session(eyes, &nonce, frame_ms, n, lens, noise);
                let sc = Scene::standard();
                let imgs: Vec<Vec<GrayImage>> =
                    px.iter().map(|f| f.iter().map(|p| GrayImage::new(sc.width, sc.height, p).unwrap()).collect()).collect();
                let finger_px: Vec<Vec<u8>> = (0..lay.fingers as u64)
                    .map(|k| {
                        let seed = 9900 + k;
                        impression(&master(seed), &if hard_press { hard(seed) } else { Press { seed, ..Press::clean() } })
                    })
                    .collect();
                let fingers: Vec<Option<FingerImage>> = finger_px.iter().map(|p| Some(FingerImage::new(IMP_W, IMP_H, p).unwrap())).collect();
                let input = StationInput { session_nonce: nonce, frame_ms, eyes: [&imgs[0], &imgs[1]], fingers: &fingers, agent_flag: false };
                let identity = demo_identity(&format!("station identity {name}"), &registry);
                let sealed = seal_enrolment(&input, &lay, &identity, &registry, &pk, &cipher, &mut rand::rngs::OsRng)
                    .map_err(|e| format!("{name}: {e:?}"))?;
                fs::write(out.join(format!("{name}.store")), &sealed.record).map_err(die)?;
                if let Some(ev) = demo_evidence(args, &sealed.record)? {
                    fs::write(out.join(format!("{name}.att")), ev.to_string()).map_err(die)?;
                }
                report.push(json!({"name": name, "reasons": sealed.report.reasons, "commitment": hex::encode(sealed.commitment),
                    "record_bytes": sealed.record.len(), "seconds": t.elapsed().as_secs_f64()}));
            }
            Ok(json!({"sealed": report}))
        }
        Some("handover") => {
            // Hand the registry key and the kept shares from the old committee
            // to the new one (hus_sdk::mpc::reshare), rotate the HUS
            // registry's committee, and retire what the old operators no
            // longer need. One process per party of either committee.
            //
            // Staged, so custody is never lost (see handover_finish):
            // 1. every party checks the incoming committee against the node
            //    registry's election before any share moves;
            // 2. incoming shares go to staging (`<new share>.staged`,
            //    `<share dir>.staged`), written durably, and each incoming
            //    operator confirms that to every outgoing one;
            // 3. only then does the old committee sign the rotation;
            // 4. old shares are retired, and staging made live, only once the
            //    exact rotation is on chain. `handover-finish <plan>` resumes
            //    after a crash or a slow chain.
            let usage = "handover <old committee.json> <new committee.json> <key.json> <old share.bin | -> <chain.json> \
                         <store dir> <share dir> <epoch dir> <new share.bin> [fingers]";
            if args.len() < 10 {
                return Err(usage.into());
            }
            let (old, new) = (committee(&args[1])?, committee(&args[2])?);
            let key = signing_key(&args[3])?;
            let ch = chain::Chain::open(&args[5])?;
            let registry = chain::address_bytes(&ch.registry)?;
            let shares = store::Shares::open(Path::new(&args[7]))?;
            let lay = layout(args.get(10))?;
            let lanes = ring_values(&lay);
            let t = Instant::now();
            let mine = key.verifying_key().to_bytes();
            let pos = |c: &Committee| c.members.iter().position(|m| m.key.to_bytes() == mine);
            let (old_i, new_k) = (pos(&old), pos(&new));
            if old_i.is_none() && new_k.is_none() {
                return Err("this key is in neither committee".into());
            }
            // The new key share must never be written where the old one is
            // deleted from, nor inside the directories being replaced.
            let paths = distinct_paths(&[&args[4], &args[7], &args[8], &args[9]])?;
            // 1. The incoming committee is the node registry's election, in its
            //    order, at a supported size and threshold.
            let t_new = check_incoming(&ch, &old, &new)?;
            // The old committee must still be the HUS registry's.
            let (_, hus) = ch.hus_committee()?;
            let (old_keys, new_keys) = (old.keys.clone(), new.keys.clone());
            if hus != old_keys {
                return Err(if hus == new_keys {
                    "the HUS registry already has the new committee: run handover-finish on this hand-over's plan".into()
                } else {
                    "the old committee isn't the HUS registry's committee".into()
                });
            }
            let plan_path = PathBuf::from(format!("{}.handover.json", paths[1].display()));
            let staged_key = PathBuf::from(format!("{}.staged", paths[3].display()));
            let staged_dir = PathBuf::from(format!("{}.staged", paths[1].display()));
            // Everyone in one mesh: old members, then new members not in it.
            let mut union: Vec<net::Member> = old.members.clone();
            for m in &new.members {
                if !union.iter().any(|u| u.key == m.key) {
                    union.push(m.clone());
                }
            }
            for (i, m) in union.iter_mut().enumerate() {
                m.index = i;
            }
            let at = |m: &net::Member| union.iter().position(|u| u.key == m.key).unwrap();
            let old_u: Vec<usize> = old.members.iter().map(at).collect();
            let new_u: Vec<usize> = new.members.iter().map(at).collect();
            let me_u = union.iter().position(|u| u.key.to_bytes() == mine).unwrap();
            let job = format!("handover/{}/{}", old.job, new.job);
            let mut net = net::connect(&job, me_u, &union, &key, Duration::from_secs(120)).map_err(die)?;
            let view = ch.registry_view()?;
            let mut label = Sha256::new();
            label.update(b"NJD-HUS-HANDOVER-v1");
            label.update(job.as_bytes());
            label.update(view.nonce.to_le_bytes());
            let label: [u8; 32] = label.finalize().into();
            let u16s = |b: &[u8]| -> Vec<u16> { b.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes([c[0], c[1]])).collect() };
            let bytes = |v: &[u16]| -> Vec<u8> { v.iter().flat_map(|x| x.to_le_bytes()).collect() };
            let mut sent = 0usize;

            // Old operators: deal.
            let mut local: Option<Vec<u8>> = None; // what this party, if also new, deals to itself
            let mut handed: Vec<[u8; 32]> = Vec::new();
            if let Some(i) = old_i {
                let sk = share_from(i, &secret::read(Path::new(&args[4]))?)?;
                // Records whose kept shares all three old operators hold alike.
                let enrolled: Vec<[u8; 32]> = view.active.iter().map(|a| a.2).collect();
                let tags: Vec<u8> = enrolled.iter().flat_map(|rc| shares.tag(rc, i, lanes)).collect();
                for (k, &u) in old_u.iter().enumerate() {
                    if k != i {
                        net.send(u, tags.clone());
                    }
                }
                let mut agree = vec![true; enrolled.len()];
                for (k, &u) in old_u.iter().enumerate() {
                    if k != i {
                        let theirs = net.recv(u);
                        for (r, a) in agree.iter_mut().enumerate() {
                            *a &= theirs.get(32 * r..32 * r + 32) == Some(&tags[32 * r..32 * r + 32]) && tags[32 * r..32 * r + 32] != [0; 32];
                        }
                    }
                }
                handed = enrolled.iter().zip(&agree).filter(|(_, a)| **a).map(|(rc, _)| *rc).collect();
                // Seeds: part i's holders are old i and old i − 1.
                let mut own = [0u8; 32];
                rand::rngs::OsRng.fill_bytes(&mut own);
                net.send(old_u[(i + 2) % 3], own.to_vec());
                let next: [u8; 32] = net.recv(old_u[(i + 1) % 3]).try_into().map_err(|_| "bad seed")?;
                // This operator's two parts of every value: the key, then each record.
                let kept: Vec<hus_sdk::mpc::arith::Arith> =
                    handed.iter().map(|rc| shares.load(rc, i, lanes).ok_or("share file vanished")).collect::<Result<_, _>>()?;
                let part = |j: usize| -> Vec<u16> {
                    let mut v = sk.s.parts[j].clone();
                    for a in &kept {
                        v.extend(a.parts[j].iter().map(|&x| x as u16));
                    }
                    v
                };
                let deals = [(i, deal(&part(i), &own, &label)), ((i + 1) % 3, deal(&part((i + 1) % 3), &next, &label))];
                // The label goes with the deals: new operators must not derive it
                // themselves from chain state the rotation is about to change.
                let header = json!({"records": handed.iter().map(hex::encode).collect::<Vec<_>>(), "key": sk.s.len(),
                    "label": hex::encode(label)}).to_string();
                for (k, &u) in new_u.iter().enumerate() {
                    // To new k: for each part this operator deals, pieces k and k + 1.
                    let mut msg = (header.len() as u32).to_le_bytes().to_vec();
                    msg.extend(header.as_bytes());
                    for (_, d) in deals.iter() {
                        msg.extend(bytes(&d[k]));
                        msg.extend(bytes(&d[(k + 1) % 3]));
                    }
                    if u == me_u {
                        local = Some(msg);
                    } else {
                        sent += msg.len();
                        net.send(u, msg);
                    }
                }
            }

            // New operators: check and collect.
            let mut result = json!({"key": hex::encode(&mine[..8]), "old_index": old_i, "new_index": new_k});
            if let Some(k) = new_k {
                let mut header: Option<Value> = None;
                // pieces[j] from each of part j's two holders.
                let mut pieces: [Vec<[Vec<u16>; 2]>; 3] = Default::default();
                for (i, &u) in old_u.iter().enumerate() {
                    let msg = if u == me_u { local.take().ok_or("no local deal")? } else { net.recv(u) };
                    let hl = u32::from_le_bytes(msg.get(..4).ok_or("short deal")?.try_into().unwrap()) as usize;
                    let h: Value = serde_json::from_slice(msg.get(4..4 + hl).ok_or("short deal")?).map_err(die)?;
                    if header.as_ref().is_some_and(|x| *x != h) {
                        return Err(format!("old operator {i} names other records"));
                    }
                    let body = u16s(&msg[4 + hl..]);
                    let n = body.len() / 4;
                    for (q, j) in [i, (i + 1) % 3].into_iter().enumerate() {
                        pieces[j].push([body[(2 * q) * n..(2 * q + 1) * n].to_vec(), body[(2 * q + 1) * n..(2 * q + 2) * n].to_vec()]);
                    }
                    header = Some(h);
                }
                for (j, p) in pieces.iter().enumerate() {
                    if p.len() != 2 || p[0] != p[1] {
                        return Ok(json!({"outcome": "aborted: an old operator dealt a different share", "part": j}));
                    }
                }
                let z = collect(&core::array::from_fn(|j| pieces[j][0].clone()));
                let h = header.ok_or("no deals")?;
                let key_len = h["key"].as_u64().ok_or("header")? as usize;
                let records: Vec<[u8; 32]> = h["records"].as_array().ok_or("header")?.iter().map(hex32).collect::<Res<_>>()?;
                let mut sk_parts: [Vec<u16>; 3] = Default::default();
                sk_parts[k] = z[0][..key_len].to_vec();
                sk_parts[(k + 1) % 3] = z[1][..key_len].to_vec();
                // 2. Into staging: nothing live changes before the rotation lands.
                let _ = fs::remove_dir_all(&staged_dir);
                let staging = store::Shares::open(&staged_dir)?;
                write_secret(&staged_key, &share_bytes(k, &SharedSecret { s: ArithShares { parts: sk_parts } }))?;
                let dealt_label = hex32(&h["label"])?;
                let tag = |rc: &[u8; 32]| -> [u8; 32] { Sha256::digest([b"NJD-HUS-SHARES-v1".as_slice(), &dealt_label, rc].concat()).into() };
                for (r, rc) in records.iter().enumerate() {
                    let at = key_len + r * lanes;
                    let mut a = hus_sdk::mpc::arith::Arith::zero(lanes);
                    a.parts[k] = z[0][at..at + lanes].iter().map(|&x| x as u64).collect();
                    a.parts[(k + 1) % 3] = z[1][at..at + lanes].iter().map(|&x| x as u64).collect();
                    staging.save(rc, k, &tag(rc), &a)?;
                }
                secret::sync_dir(&staged_dir.join(".salt"))?;
                // Durably stored: say so to every outgoing operator.
                for &u in &old_u {
                    if u != me_u {
                        net.send(u, stored_ack(&dealt_label, &mine, records.len()).to_vec());
                    }
                }
                result["records_received"] = json!(records.len());
            }

            // The plan: what to retire and make live once the rotation lands.
            let abs = |p: &str| -> Res<String> { Ok(std::path::absolute(p).map_err(die)?.display().to_string()) };
            let plan = json!({"chain": abs(&args[5])?, "old_keys": old_keys.iter().map(hex::encode).collect::<Vec<_>>(),
                "new_keys": new_keys.iter().map(hex::encode).collect::<Vec<_>>(), "t": t_new, "nonce": view.nonce,
                "old_index": old_i, "new_index": new_k, "old_share": if args[4] == "-" { "-".to_string() } else { abs(&args[4])? },
                "new_share": paths[3].display().to_string(), "share_dir": paths[1].display().to_string(),
                "epoch_dir": paths[2].display().to_string()});
            secret::write_0600(&plan_path, plan.to_string().as_bytes())?;

            // 3. The old committee signs the rotation only once every incoming
            //    operator has its shares stored.
            if let Some(i) = old_i {
                for (k, &u) in new_u.iter().enumerate() {
                    if u != me_u && net.recv(u) != stored_ack(&label, &new.members[k].key.to_bytes(), handed.len()) {
                        return Ok(json!({"outcome": "aborted: an incoming operator didn't confirm its shares; nothing rotated, old shares kept",
                            "member": k, "plan": plan_path}));
                    }
                }
                let msg = hus_registry_core::rotate_message(&registry, view.nonce, t_new, &new_keys);
                let sig = hybrid(&key).sign(&msg);
                for (k, &u) in old_u.iter().enumerate() {
                    if k != i {
                        net.send(u, sig.clone());
                    }
                }
                let mut sigs: Vec<(usize, Vec<u8>)> = vec![(i, sig)];
                for (k, &u) in old_u.iter().enumerate() {
                    if k != i {
                        sigs.push((k, net.recv(u)));
                    }
                }
                sigs.sort();
                let mut body = vec![t_new, new_keys.len() as u8];
                new_keys.iter().for_each(|k| body.extend(k));
                body.push(2);
                for (k, s) in sigs.iter().take(2) {
                    body.push(*k as u8);
                    body.extend(s);
                }
                let r = submit_in_turn(&ch, i, "registry.rotate", &body, &view.raw)?;
                result["rotated"] = json!(r.get("status").cloned().unwrap_or_default());
                result["rotated_by"] = r["by"].clone();
                result["records_handed"] = json!(handed.len());
            }
            drop(net);
            // 4. Retire and make live once the exact rotation is on chain. An
            //    incoming-only operator waits for the old committee's turns.
            let wait = std::env::var("NJD_HANDOVER_WAIT").ok().and_then(|v| v.parse().ok()).map(Duration::from_secs);
            let deadline = Instant::now() + wait.unwrap_or(TURN * 3 + Duration::from_secs(180));
            let fin = loop {
                let f = handover_finish(&plan_path)?;
                if !f["handover"].as_str().unwrap_or("").starts_with("pending") || old_i.is_some() || Instant::now() > deadline {
                    break f;
                }
                std::thread::sleep(Duration::from_secs(2));
            };
            for (k, v) in fin.as_object().into_iter().flatten() {
                result[k] = v.clone();
            }
            result["bytes_sent"] = json!(sent);
            result["seconds"] = json!(t.elapsed().as_secs_f64());
            Ok(result)
        }
        Some("handover-finish") => {
            // Resume a hand-over from its plan (`<share dir>.handover.json`):
            // done if the rotation is on chain, pending if not, abandoned
            // (staging discarded, old shares kept) if the registry moved to
            // another committee.
            handover_finish(Path::new(args.get(1).ok_or("handover-finish <share dir>.handover.json")?))
        }
        Some("committee-from") => {
            // committee.json from the node registry's drawn committee, in its
            // order, with addresses from an address book ({"<key hex>": "host:port"}).
            let usage = "committee-from <chain.json> <addresses.json> <job> <out committee.json>";
            let ch = chain::Chain::open(args.get(1).ok_or(usage)?)?;
            let book = read_json(args.get(2).ok_or(usage)?)?;
            let job = args.get(3).ok_or(usage)?;
            let (epoch, t, keys) = ch.node_committee()?.ok_or("chain.json names no node_registry")?;
            let members = keys
                .iter()
                .enumerate()
                .map(|(i, k)| {
                    let addr = book[hex::encode(k)].as_str().ok_or_else(|| format!("no address for member {i}"))?;
                    Ok(json!({"index": i, "addr": addr, "key": hex::encode(k)}))
                })
                .collect::<Res<Vec<_>>>()?;
            let v = json!({"job": job, "epoch": epoch, "threshold": t, "members": members});
            fs::write(args.get(4).ok_or(usage)?, v.to_string()).map_err(die)?;
            Ok(json!({"epoch": epoch, "threshold": t, "members": keys.len()}))
        }
        Some("chain-serve") => {
            // node1's stand behind the chain RPC, for operators on other
            // machines (through SSH tunnels: it binds to loopback). Only the
            // registry's enrol and revoke calls are relayed; on the AVM
            // network this is the network's API (calls go from each operator's wallet).
            let ch = chain::Chain::open(args.get(1).ok_or("chain-serve <chain.json> [listen addr]")?)?;
            if !ch.is_stand() {
                return Err("chain-serve needs a stand chain.json".into());
            }
            let addr = args.get(2).map(String::as_str).unwrap_or("127.0.0.1:9300");
            let server = tiny_http::Server::http(addr).map_err(|e| e.to_string())?;
            eprintln!("njd-node: chain rpc on {addr} for registry {}", ch.registry);
            for mut req in server.incoming_requests() {
                let reply = (|| -> Res<Value> {
                    let url = req.url().to_string();
                    match (req.method(), url.split('?').next().unwrap_or("")) {
                        (tiny_http::Method::Get, "/state") => {
                            let raw = url.split_once("address=").map(|x| x.1).ok_or("address=?")?;
                            let address = percent_decode(raw.split('&').next().unwrap_or(""))?;
                            Ok(json!({"raw_state": hex::encode(ch.raw_state(&address)?)}))
                        }
                        (tiny_http::Method::Post, "/call") => {
                            let mut body = String::new();
                            std::io::Read::read_to_string(&mut std::io::Read::take(req.as_reader(), 1 << 20), &mut body).map_err(die)?;
                            let v: Value = serde_json::from_str(&body).map_err(die)?;
                            let (address, method) = (v["address"].as_str().unwrap_or(""), v["method"].as_str().unwrap_or(""));
                            if address != ch.registry || !matches!(method, "registry.enroll" | "registry.revoke") {
                                return Err("only the registry's enroll and revoke are relayed".into());
                            }
                            let b = hex::decode(v["body"].as_str().unwrap_or("")).map_err(die)?;
                            ch.call(address, method, &b, v["block_time"].as_u64().ok_or("block_time")?)
                        }
                        _ => Err("not found".into()),
                    }
                })();
                let (code, v) = match reply {
                    Ok(v) => (200, v),
                    Err(e) => (400, json!({"error": e})),
                };
                let _ = req.respond(tiny_http::Response::from_string(v.to_string()).with_status_code(code));
            }
            Ok(json!({"stopped": true}))
        }
        Some("serve") => {
            // The upload endpoint stations post sealed records to (never
            // phones directly: a node would see their IP and timing). Only
            // records the station vouched for are filed (src/admission.rs).
            let usage = "serve <store dir> <chain.json> <admission policy.json> [listen addr] [--fingers=N]";
            let lay = layout(args.iter().find_map(|a| a.strip_prefix("--fingers=")).map(str::to_string).as_ref())?;
            let ch = chain::Chain::open(args.get(2).ok_or(usage)?)?;
            let registry = chain::address_bytes(&ch.registry)?;
            let st = store::Store::open(Path::new(args.get(1).ok_or(usage)?), registry)?;
            let policy = admission::Policy::open(Path::new(args.get(3).ok_or(usage)?))?;
            let addr = args.get(4).filter(|a| !a.starts_with("--")).map(String::as_str).unwrap_or("127.0.0.1:9310");
            let server = tiny_http::Server::http(addr).map_err(|e| e.to_string())?;
            eprintln!("njd-node: uploads on {addr}");
            const MAX_BUNDLE: u64 = 256 * 1024;
            for mut req in server.incoming_requests() {
                let url = req.url().to_string();
                let reply = (|| -> Res<Value> {
                    match (req.method(), url.as_str()) {
                        (tiny_http::Method::Get, "/health") => Ok(json!({"ok": true})),
                        (tiny_http::Method::Post, "/records") => {
                            // {"record": hex, "attestation": …, "agent": …}
                            let mut b = Vec::new();
                            std::io::Read::read_to_end(&mut std::io::Read::take(req.as_reader(), MAX_BUNDLE + 1), &mut b).map_err(die)?;
                            if b.len() as u64 > MAX_BUNDLE {
                                return Err("bundle too large".into());
                            }
                            let bundle: Value = serde_json::from_slice(&b).map_err(|_| "not a bundle (JSON with record, attestation, agent)")?;
                            let record = hex::decode(bundle["record"].as_str().unwrap_or("")).map_err(|_| "record must be hex")?;
                            // identity ‖ capture report ‖ an encrypted record of
                            // this registry's layout, exactly.
                            let ok = record.len() > 32 + REPORT_BYTES
                                && CaptureReport::from_bytes(&record[32..]).is_some()
                                && job_record(&record, &lay).is_ok();
                            if !ok {
                                return Err("not a sealed record".into());
                            }
                            let c = st.commitment(&record);
                            let evidence = json!({"attestation": bundle["attestation"], "agent": bundle["agent"]});
                            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
                            let vouched = admission::admit(&policy, &registry, &c, Some(&evidence), now).map_err(|e| format!("not admitted: {e}"))?;
                            st.put(&record)?;
                            st.put_evidence(&c, &evidence)?;
                            Ok(json!({"commitment": hex::encode(c), "vouched": vouched}))
                        }
                        (tiny_http::Method::Get, u) if u.starts_with("/records/") => {
                            let c = hex32(&json!(&u["/records/".len()..]))?;
                            Ok(json!({"held": st.get(&c).is_some()}))
                        }
                        _ => Err("not found".into()),
                    }
                })();
                let (code, v) = match reply {
                    Ok(v) => (200, v),
                    Err(e) => (400, json!({"error": e})),
                };
                let _ = req.respond(tiny_http::Response::from_string(v.to_string()).with_status_code(code));
            }
            Ok(json!({"stopped": true}))
        }
        Some("fetch-revocations") => {
            // Google's Android attestation revocation list, for the admission
            // policy's revocations_file (its age is bounded by the policy).
            let out = args.get(1).ok_or("fetch-revocations <out file>")?;
            let r = std::process::Command::new("curl")
                .args(["-sSf", "--max-time", "60", "-o", out, "https://android.googleapis.com/attestation/status"])
                .status()
                .map_err(die)?;
            if !r.success() {
                return Err("could not fetch the revocation list".into());
            }
            let n = read_json(out)?["entries"].as_object().map(|e| e.len()).unwrap_or(0);
            Ok(json!({"saved": out, "entries": n}))
        }
        Some("gc") => {
            // Records never enrolled within the limit are deleted: uploads
            // cost disk until a job enrols them, never matching time.
            let usage = "gc <store dir> <chain.json> [hours, default 24]";
            let ch = chain::Chain::open(args.get(2).ok_or(usage)?)?;
            let st = store::Store::open(Path::new(args.get(1).ok_or(usage)?), chain::address_bytes(&ch.registry)?)?;
            let hours: u64 = args.get(3).map(|h| h.parse().map_err(die)).transpose()?.unwrap_or(24);
            let view = ch.registry_view()?;
            // Removed enrolments' records stay: they are still compared.
            let enrolled: std::collections::HashSet<[u8; 32]> = view.enrolled().into_iter().map(|(_, rc)| rc).collect();
            let limit = std::time::Duration::from_secs(hours * 3600);
            let now = std::time::SystemTime::now();
            let mut deleted = 0;
            for (c, at) in st.list() {
                if !enrolled.contains(&c) && now.duration_since(at).unwrap_or_default() >= limit && st.remove(&c) {
                    deleted += 1;
                }
            }
            Ok(json!({"deleted": deleted, "enrolled": enrolled.len()}))
        }
        Some("vouch") => {
            // An agent vouches for a record: its signature over the record's
            // station challenge, as evidence for admission (src/admission.rs).
            let usage = "vouch <record> <chain.json> <agent key.json> <out evidence.json>";
            let record = fs::read(args.get(1).ok_or(usage)?).map_err(die)?;
            let a = [format!("--agent={}", args.get(3).ok_or(usage)?), format!("--chain={}", args.get(2).ok_or(usage)?)];
            let ev = demo_evidence(&a, &record)?.expect("agent given");
            fs::write(args.get(4).ok_or(usage)?, ev.to_string()).map_err(die)?;
            Ok(json!({"vouched_by": ev["agent"]["key"]}))
        }
        Some("put") => {
            let [dir, ch, file, ev] = [1, 2, 3, 4].map(|i| args.get(i).cloned().unwrap_or_default());
            let ch = chain::Chain::open(&ch)?;
            let st = store::Store::open(Path::new(&dir), chain::address_bytes(&ch.registry)?)?;
            let c = st.put(&fs::read(&file).map_err(die)?)?;
            if !ev.is_empty() {
                st.put_evidence(&c, &read_json(&ev)?)?;
            }
            Ok(json!({"commitment": hex::encode(c)}))
        }
        Some("approve") => {
            let usage = "approve <key.json> <chain.json> <action> [what]";
            let key = signing_key(args.get(1).ok_or(usage)?)?;
            let ch = chain::Chain::open(args.get(2).ok_or(usage)?)?;
            let raw = ch.raw_state(&ch.registry)?;
            approve::approve(&hybrid(&key), &ch.registry, &raw, args.get(3).ok_or(usage)?, args.get(4).map(String::as_str))
        }
        Some("submit") => {
            let usage = "submit <chain.json> <action> [what] --by=<approval.json>...";
            let (by, plain): (Vec<_>, Vec<_>) = args[1..].iter().partition(|a| a.starts_with("--by="));
            let ch = chain::Chain::open(plain.first().ok_or(usage)?)?;
            let action = plain.get(1).ok_or(usage)?;
            let approvals = by.iter().map(|p| read_json(&p["--by=".len()..])).collect::<Res<Vec<_>>>()?;
            let raw = ch.raw_state(&ch.registry)?;
            let (method, body) = approve::call(&ch.registry, &raw, action, plain.get(2).map(|s| s.as_str()), &approvals)?;
            ch.call(&ch.registry, &method, &body, now_secs() as u64)
        }
        Some("signup") => {
            // A demo person signs up to the app: the phone's STARK proof of
            // membership, sent from chain.json's wallet (on the network, the
            // account's own wallet would send it).
            let usage = "signup <chain.json> <demo person, e.g. 'demo identity stored'> <signal hex (32 bytes)>";
            let ch = chain::Chain::open(args.get(1).ok_or(usage)?)?;
            let registry = chain::address_bytes(&ch.registry)?;
            let secret = demo_secret(args.get(2).ok_or(usage)?, &registry);
            let signal: [u8; 32] = hex::decode(args.get(3).ok_or(usage)?).ok().and_then(|b| b.try_into().ok()).ok_or(usage)?;
            let raw = ch.raw_state(&ch.registry)?;
            let leaves = hus_registry_core::leaves(&raw).map_err(|e| format!("registry leaves: {e:?}"))?;
            let scope = hus_registry_core::scope_of(&registry);
            let t = Instant::now();
            let body = hus_sdk::membership::signup_body(&secret, &leaves, &scope, &signal, &mut rand::rngs::OsRng)
                .map_err(|e| format!("sign-up: {e:?}"))?;
            let prove = t.elapsed().as_secs_f64();
            let nullifier = hex::encode(&body[64..96]);
            let used_before = hus_registry_core::signups(&raw).map(|s| s.iter().any(|x| hex::encode(x.0) == nullifier)).unwrap_or(false);
            // Submitted even when the nullifier is used, so the registry's own
            // refusal shows (status "not applied").
            let mut r = ch.call(&ch.registry, "registry.signup", &body, now_secs() as u64)?;
            r["nullifier"] = json!(nullifier);
            r["nullifier_used_before"] = json!(used_before);
            r["prove_seconds"] = json!(prove);
            r["body_bytes"] = json!(body.len());
            Ok(r)
        }
        Some("audit") => {
            let [dir, ch] = [1, 2].map(|i| args.get(i).cloned().unwrap_or_default());
            let ch = chain::Chain::open(&ch)?;
            let st = store::Store::open(Path::new(&dir), chain::address_bytes(&ch.registry)?)?;
            let (_, enrolled) = ch.registry_enrolments()?;
            let missing: Vec<String> = enrolled.iter().filter(|(_, c)| st.get(c).is_none()).map(|(_, c)| hex::encode(c)).collect();
            Ok(json!({"enrolled": enrolled.len(), "held": enrolled.len() - missing.len(), "missing": missing}))
        }
        Some("consent") => {
            // Demo: an agent signs a person's consent to remove their own slot
            // with a fresh scan (what a station's attestation would carry).
            let usage = "consent <chain.json> <agent key.json> <registry index> <scan record> <valid seconds> <out request.json> [--for-index=N]";
            let ch = chain::Chain::open(args.get(1).ok_or(usage)?)?;
            let key = signing_key(args.get(2).ok_or(usage)?)?;
            let index = args.get(3).ok_or(usage)?.parse::<u32>().map_err(die)?;
            let registry = chain::address_bytes(&ch.registry)?;
            let scan = chain::record_commitment(&registry, &fs::read(args.get(4).ok_or(usage)?).map_err(die)?);
            let valid: i64 = args.get(5).ok_or(usage)?.parse().map_err(die)?;
            let expires = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64 + valid;
            // --for-index signs for another slot than the request names (a drill).
            let signed_for = args.iter().find_map(|a| a.strip_prefix("--for-index=")).map(|n| n.parse::<u32>().map_err(die)).transpose()?.unwrap_or(index);
            let view = ch.registry_view()?;
            let slot = view.all.get(signed_for as usize).ok_or("no such slot")?.1;
            let ch_c = hus_sdk::station::self_removal_challenge(&registry, signed_for, &slot, &scan, expires.max(0) as u64);
            let sig = ed25519_dalek::Signer::sign(&key, &ch_c).to_bytes();
            let req = json!({"kind": "self", "scan": hex::encode(scan), "expires": expires,
                "consent": admission::evidence_json(None, Some((&key.verifying_key().to_bytes(), &sig)))});
            fs::write(args.get(6).ok_or(usage)?, req.to_string()).map_err(die)?;
            Ok(json!({"slot": index, "expires": expires}))
        }
        Some("removal") => {
            // A remover listed in the registry's policy signs a request to
            // remove one enrolment for cause.
            let usage = "removal <chain.json> <remover key.json> <registry index> <fault|fraud|fake> <evidence file> <out request.json>";
            let ch = chain::Chain::open(args.get(1).ok_or(usage)?)?;
            let key = signing_key(args.get(2).ok_or(usage)?)?;
            let index = args.get(3).ok_or(usage)?.parse::<u32>().map_err(die)?;
            let reason = args.get(4).ok_or(usage)?;
            let evidence: [u8; 32] = Sha256::digest(fs::read(args.get(5).ok_or(usage)?).map_err(die)?).into();
            let registry = chain::address_bytes(&ch.registry)?;
            let view = ch.registry_view()?;
            let (_, _, rc) = view.active.iter().find(|(i, _, _)| *i == index).copied().ok_or("not an active enrolment")?;
            let req = admission::removal_request(&key, &registry, index, &rc, reason, &evidence)?;
            fs::write(args.get(6).ok_or(usage)?, req.to_string()).map_err(die)?;
            Ok(req)
        }
        Some("revoke") => {
            let usage = "revoke <committee.json> <me> <key.json> <chain.json> <store dir> <share dir> <registry index> \
                         --request=<request.json> --admission=<policy.json> [--share=<share.bin> --fingers=N]";
            if args.len() < 8 {
                return Err(usage.into());
            }
            let flag = |name: &str| args.iter().find_map(|a| a.strip_prefix(name)).map(str::to_string);
            let (c, me) = (committee(&args[1])?, args[2].parse::<usize>().map_err(die)?);
            let key = signing_key(&args[3])?;
            let ch = chain::Chain::open(&args[4])?;
            let registry = chain::address_bytes(&ch.registry)?;
            let st = store::Store::open(Path::new(&args[5]), registry)?;
            let _shares = store::Shares::open(Path::new(&args[6]))?;
            let index = args[7].parse::<u32>().map_err(die)?;
            let request = read_json(&flag("--request=").ok_or(usage)?)?;
            let policy = admission::Policy::open(Path::new(&flag("--admission=").ok_or(usage)?))?;
            check_committee(&c, &ch, me, &key)?;
            let view = ch.registry_view()?;
            let Some((_, _, rc)) = view.active.iter().find(|(i, _, _)| *i == index).copied() else {
                return Ok(json!({"operator": me, "outcome": "not an active enrolment", "index": index}));
            };
            let kind = request["kind"].as_str().unwrap_or_default().to_string();
            let (mut e, _, _) = join(&c, me, &key)?;
            agree_on_registry(&mut e, &view)?;
            // The same request at every operator.
            let req_hash: [u8; 32] = Sha256::digest(request.to_string()).into();
            let [hp, hn] = e.broadcast(req_hash.to_vec());
            if hp != req_hash || hn != req_hash {
                return Ok(json!({"operator": me, "outcome": "stopped: the operators hold different requests"}));
            }
            let refuse = |why: String| Ok(json!({"operator": me, "outcome": format!("refused: {why}"), "index": index, "kind": kind}));

            // Whatever the kind, removing a slot never frees its person to
            // enrol again: the record stays in the comparison.
            let mut detail = json!({});
            match kind.as_str() {
                // For cause (fault, fraud, fake): a listed remover's signature.
                "cause" => {
                    let checked = admission::check_removal(&policy, &registry, index, &rc, &request);
                    if !all_agree(&mut e, checked.is_ok()) {
                        return refuse(checked.err().unwrap_or("another operator refused the request".into()));
                    }
                    detail = checked.unwrap();
                }
                // The person themselves, by a fresh scan that matches the slot
                // (vouched for by a station like any enrolment); or a later
                // slot that matches an earlier one, a duplicate the committee
                // proves without anyone's say-so.
                "self" | "duplicate" => {
                    let other: [u8; 32] = if kind == "self" {
                        hex32(&request["scan"])?
                    } else {
                        let of = request["of"].as_u64().ok_or("a duplicate request names \"of\": an earlier index")? as u32;
                        if of >= index {
                            return refuse("a duplicate is the later slot; \"of\" must be earlier".into());
                        }
                        view.enrolled().get(of as usize).map(|x| x.1).ok_or("no enrolment at \"of\"")?
                    };
                    if other == rc {
                        return refuse("the comparison is with the slot itself".into());
                    }
                    let needed = [other, rc];
                    match sync_records(&mut e, me, &st, &needed)? {
                        Ok(_) => {}
                        Err(SyncGap::NoHolder(k) | SyncGap::Undelivered(k)) => return refuse(format!("record {} isn't available", hex::encode(needed[k]))),
                    }
                    if kind == "self" {
                        // The person's consent to remove this slot, with this
                        // fresh scan, not expired: signed by the station or an
                        // agent for exactly that (an enrolment's evidence
                        // won't do).
                        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
                        let consent = admission::check_self_removal(&policy, &registry, index, &rc, &request, now);
                        if !all_agree(&mut e, consent.is_ok()) {
                            return refuse(format!("no valid consent ({})", consent.err().unwrap_or("at another operator".into())));
                        }
                    }
                    let share = flag("--share=").ok_or("this request needs --share=<share.bin>")?;
                    let sk = share_from(me, &secret::read(Path::new(&share))?)?;
                    let lay = layout(flag("--fingers=").as_ref())?;
                    let load = |rc: &[u8; 32]| -> Res<Record> {
                        let r = st.get(rc).ok_or("record vanished")?;
                        job_record(&r, &lay)
                    };
                    let (slot, probe) = (load(&rc)?, load(&other)?);
                    let jc = coin(&mut e)?;
                    let th = threshold(1_000_000, DEFAULT_FALSE_REFUSAL_EXP);
                    let same = match match_records(&mut e, &sk, &RecordCipher::RECORDS, &lay, &slot, &probe, th, jc) {
                        Ok((same, _)) => same,
                        Err(a) => return Ok(json!({"operator": me, "outcome": format!("aborted: {a:?}"), "index": index})),
                    };
                    if !same {
                        return refuse(if kind == "self" { "the scan isn't the person enrolled in this slot" } else { "the two slots aren't the same person" }.into());
                    }
                    detail = if kind == "self" { json!({"scan": hex::encode(other)}) } else { json!({"duplicate_of": request["of"]}) };
                }
                _ => return refuse("a request is \"self\", \"duplicate\" or \"cause\"".into()),
            }

            // Every operator signs the same message (the registry's nonce
            // makes each revocation's signatures single-use); they submit two
            // with the leaf's path, in turn.
            let msg = chain::revoke_message(&registry, view.nonce, index);
            let mine = hybrid(&key).sign(&msg);
            let [sp, sn] = e.broadcast(mine.clone());
            let (prev, next) = ((me + 2) % 3, (me + 1) % 3);
            let mut sigs: Vec<(usize, Vec<u8>)> = vec![(me, mine), (prev, sp), (next, sn)];
            sigs.sort();
            for (i, s) in &sigs {
                if !hybrid_ok(&c.keys[*i], &msg, s) {
                    return Err(format!("operator {i} sent a bad signature"));
                }
            }
            // The request is kept beside the record, for audit.
            st.put_removal(&rc, &request)?;
            let mut result = json!({"operator": me, "outcome": "removed: signed", "index": index, "kind": kind, "detail": detail, "record": hex::encode(rc)});
            let mut body = index.to_le_bytes().to_vec();
            body.extend(chain::revoke_path(&view.raw, index)?);
            body.push(2);
            for (i, s) in sigs.iter().take(2) {
                body.push(*i as u8);
                body.extend_from_slice(s);
            }
            let r = submit_in_turn(&ch, me, "registry.revoke", &body, &view.raw)?;
            result["landed"] = r["landed"].clone();
            result["submitted"] = json!(r.get("status").cloned().unwrap_or_default());
            result["submitted_by"] = r["by"].clone();
            let after = ch.registry_view()?;
            result["active_after"] = json!(after.active.len());
            result["removed_after"] = json!(after.revoked.len());
            result["still_compared"] = json!(after.enrolled().len());
            Ok(result)
        }
        Some("reshuffle") => {
            if args.len() < 9 {
                return Err("reshuffle <committee.json> <me> <key.json> <share.bin> <chain.json> <store dir> <share dir> <epoch dir> [fingers]".into());
            }
            let (c, me) = (committee(&args[1])?, args[2].parse::<usize>().map_err(die)?);
            let key = signing_key(&args[3])?;
            let sk = share_from(me, &secret::read(Path::new(&args[4]))?)?;
            let ch = chain::Chain::open(&args[5])?;
            let st = store::Store::open(Path::new(&args[6]), chain::address_bytes(&ch.registry)?)?;
            let shares = store::Shares::open(Path::new(&args[7]))?;
            let lay = layout(args.get(9))?;
            let lanes = ring_values(&lay);
            let t = Instant::now();
            check_committee(&c, &ch, me, &key)?;
            let view = ch.registry_view()?;
            let enrolled = view.enrolled();
            let (mut e, sent, _) = join(&c, me, &key)?;
            agree_on_registry(&mut e, &view)?;
            // Kept shares all three agree on; the rest are converted first.
            let tags: Vec<[u8; 32]> = enrolled.iter().map(|(_, rc)| shares.tag(rc, me, lanes)).collect();
            let [tp, tn] = e.broadcast(tags.concat());
            if tp.len() != 32 * tags.len() || tn.len() != 32 * tags.len() {
                return Err("bad share tags message".into());
            }
            let th = threshold(1_000_000, DEFAULT_FALSE_REFUSAL_EXP);
            let mut converted = 0;
            for (k, (_, rc)) in enrolled.iter().enumerate() {
                if tags[k] != [0; 32] && tp[32 * k..32 * k + 32] == tags[k] && tn[32 * k..32 * k + 32] == tags[k] {
                    continue;
                }
                let raw = st.get(rc).ok_or_else(|| format!("record {} is missing here; sync records first", hex::encode(rc)))?;
                let rec = job_record(&raw, &lay)?;
                let jc = coin(&mut e)?;
                let s = screen(&mut e, &sk, &RecordCipher::RECORDS, &lay, &rec, &[], th, jc).map_err(|a| format!("aborted: {a:?}"))?;
                let tag: [u8; 32] = Sha256::digest([b"NJD-HUS-SHARES-v1".as_slice(), &jc, rc].concat()).into();
                shares.save(rc, me, &tag, &s.new_shares)?;
                converted += 1;
            }
            // The epoch holds irises only, each followed by the member's tag
            // (public until shuffled): fingers stay in the kept shares, in
            // registry order, for the full path.
            let iris_lanes = epoch_values(&lay);
            let kept: Vec<Arith> = enrolled
                .iter()
                .map(|(_, rc)| {
                    shares
                        .load(rc, me, lanes)
                        .map(|a| Arith::concat(&[&a.slice(0, iris_values(&lay)), &tag_values(rc)]))
                        .ok_or("share file vanished")
                })
                .collect::<Result<_, _>>()?;
            // The shuffle, a block of columns at a time, one MAC check at the end.
            let label = coin(&mut e)?;
            let mut macs = Macs::new(&mut e);
            let mut parts: Vec<Vec<Arith>> = vec![Vec::new(); kept.len()];
            const BLOCK: usize = 4096;
            for (b, off) in (0..iris_lanes).step_by(BLOCK).enumerate() {
                let len = BLOCK.min(iris_lanes - off);
                let block: Vec<Arith> = kept.iter().map(|a| a.slice(off, len)).collect();
                for (k, out) in shuffle_block(&mut e, &mut macs, &block, &label, b as u64).into_iter().enumerate() {
                    parts[k].push(out);
                }
            }
            if let Err(a) = verify_macs(&mut e, &mut macs, label) {
                return Ok(json!({"operator": me, "outcome": format!("aborted: {a:?}")}));
            }
            let positions: Vec<Arith> = parts.iter().map(|p| Arith::concat(&p.iter().collect::<Vec<_>>())).collect();
            let tag: [u8; 32] = Sha256::digest([b"NJD-HUS-EPOCH-v1".as_slice(), &label].concat()).into();
            let members: Vec<[u8; 32]> = enrolled.iter().map(|(_, rc)| *rc).collect();
            store::Epoch::write(Path::new(&args[8]), me, &tag, &members, &positions)?;
            Ok(json!({"operator": me, "outcome": "shuffled", "positions": positions.len(), "converted_first": converted,
                "epoch": hex::encode(&tag[..8]), "seconds": t.elapsed().as_secs_f64(),
                "bytes_sent": sent.load(std::sync::atomic::Ordering::Relaxed)}))
        }
        Some("enroll") => {
            if args.len() < 9 {
                return Err("enroll <committee.json> <me> <key.json> <share.bin> <chain.json> <store dir> <share dir> <commitment> [fingers]".into());
            }
            let (c, me) = (committee(&args[1])?, args[2].parse::<usize>().map_err(die)?);
            let key = signing_key(&args[3])?;
            let ch = chain::Chain::open(&args[5])?;
            // This epoch's committee first, so a wrong one is named as such.
            let node_epoch = check_committee(&c, &ch, me, &key)?;
            let sk = share_from(me, &secret::read(Path::new(&args[4]))?)?;
            let registry = chain::address_bytes(&ch.registry)?;
            let st = store::Store::open(Path::new(&args[6]), registry)?;
            let shares = store::Shares::open(Path::new(&args[7]))?;
            let new_c = hex32(&json!(args[8]))?;
            let lay = layout(args.get(9).filter(|a| !a.starts_with("--")))?;
            let policy = admission::Policy::open(Path::new(
                args.iter().find_map(|a| a.strip_prefix("--admission=")).ok_or("enroll needs --admission=<policy.json>")?,
            ))?;
            let t = Instant::now();

            // 1. The chain: who is enrolled, and the next index. Removed
            // enrolments stay in the comparison: a removed person can't enrol
            // again (an app may still hold their earlier pass).
            let view = ch.registry_view()?;
            let (index, enrolled) = (view.count, view.enrolled());
            if enrolled.iter().any(|(_, rc)| *rc == new_c) {
                return Ok(json!({"operator": me, "outcome": "already enrolled"}));
            }
            // Record 0 is the new one, then the enrolled ones in order.
            let needed: Vec<[u8; 32]> = std::iter::once(new_c).chain(enrolled.iter().map(|(_, rc)| *rc)).collect();

            // 2. Sync records.
            let (mut e, sent, channels) = join(&c, me, &key)?;
            if let Err(why) = agree_on_registry(&mut e, &view) {
                return Ok(json!({"operator": me, "outcome": format!("stopped: {why}")}));
            }
            let (prev, next) = ((me + 2) % 3, (me + 1) % 3);
            let received = match sync_records(&mut e, me, &st, &needed)? {
                Ok(n) => n,
                Err(SyncGap::NoHolder(0)) => return Ok(json!({"operator": me, "outcome": "no operator holds the new record"})),
                Err(SyncGap::NoHolder(k)) => {
                    return Ok(json!({"operator": me, "outcome": "stopped: an enrolled record is lost",
                        "record": hex::encode(needed[k]), "registry_index": k - 1}))
                }
                Err(SyncGap::Undelivered(k)) => {
                    return Ok(json!({"operator": me, "outcome": "stopped: a record wasn't delivered", "record": hex::encode(needed[k])}))
                }
            };

            // 3. Match against everyone enrolled.
            let load = |rc: &[u8; 32]| -> Res<(Vec<u8>, Record)> {
                let r = st.get(rc).ok_or("record vanished")?;
                let rec = job_record(&r, &lay)?;
                Ok((r, rec))
            };
            let (new_raw, new_rec) = load(&new_c)?;
            let identity: [u8; 32] = new_raw[..32].try_into().unwrap();
            // Admission: the station must have vouched for the new record.
            let vouched = match shared_admission(&mut e, &st, &policy, &registry, &new_c)? {
                Ok(v) => v,
                Err(why) => return Ok(json!({"operator": me, "outcome": format!("refused: not admitted ({why})")})),
            };
            if enrolled.iter().any(|(id, _)| *id == identity) {
                return Ok(json!({"operator": me, "outcome": "identity already enrolled"}));
            }
            // Ring shares kept from earlier jobs: usable only where all three
            // operators hold the same sharing (same tag); the rest are
            // converted again from their records, by everyone.
            let lanes = ring_values(&lay);
            // The epoch's shuffled store, if all three operators hold the same
            // one and all its members are still enrolled; flagged captures
            // (`--full`) are compared with everyone in full instead.
            // The full path: the station's capture report asks for it (an
            // unreadable report counts as asking), the committee's coin draws
            // an audit, or the operator forces it.
            let report = CaptureReport::from_bytes(&new_raw[32..]);
            let want_audit: u32 =
                args.iter().find_map(|a| a.strip_prefix("--audit=")).map(|n| n.parse::<u32>().map_err(die)).transpose()?.unwrap_or(20);
            let [ap, an] = e.broadcast(want_audit.to_le_bytes().to_vec());
            let rate = |b: &[u8]| -> u32 { b.try_into().map(u32::from_le_bytes).unwrap_or(0) };
            let audit_n = [want_audit, rate(&ap), rate(&an)].into_iter().filter(|&n| n > 0).min().unwrap_or(0);
            // An attempt that reached the audit coin and never finished (an
            // operator can abort once it sees the coin, or withhold its own
            // reveal) makes every retry take the full path. Marked before the
            // coin; any operator's mark counts, so one cheater can force the
            // full path (costly) but never avoid it.
            let retry = st.begin_attempt(&new_c)?;
            let [rp, rn] = e.broadcast(vec![retry as u8]);
            let retry_full = retry || rp == [1] || rn == [1];
            let audit_coin = coin(&mut e)?;
            let audited = audit_due(&audit_coin, audit_n);
            let forced = args.iter().any(|a| a == "--full");
            let full = forced || audited || retry_full || report.is_none_or(|r| r.needs_full());
            let epoch_dir = args.iter().find_map(|a| a.strip_prefix("--epoch=")).map(Path::new);
            let epoch = if full { None } else { epoch_dir.and_then(store::Epoch::open) };
            let mine_tag = epoch.as_ref().map(|ep| ep.tag).unwrap_or([0; 32]);
            let [ep, en] = e.broadcast(mine_tag.to_vec());
            let all_enrolled: std::collections::HashSet<[u8; 32]> = enrolled.iter().map(|(_, rc)| *rc).collect();
            // Every member must still be in the registry (removed ones stay).
            let epoch = epoch.filter(|x| mine_tag != [0; 32] && ep == mine_tag && en == mine_tag && x.members.iter().all(|m| all_enrolled.contains(m)));
            let (source, in_epoch) = match &epoch {
                Some(x) => (Some(x.source(me, epoch_values(&lay))?), x.members.iter().copied().collect::<std::collections::HashSet<_>>()),
                None => (None, std::collections::HashSet::new()),
            };
            // Stage 1 in concurrent groups, each on its own channel; the
            // operators use the smallest group count any of them asked for.
            let want: u8 = args.iter().find_map(|a| a.strip_prefix("--groups=")).map(|g| g.parse::<u8>().map_err(die)).transpose()?.unwrap_or(4).max(1);
            let [gp, gn] = e.broadcast(vec![want]);
            let groups_n = [want, *gp.first().unwrap_or(&1), *gn.first().unwrap_or(&1)].into_iter().min().unwrap().max(1) as usize;
            let mut forks: Vec<Engine> = match &source {
                Some(_) => (0..groups_n).map(|g| e.fork(g as u64, Some(Box::new(channels.open(1 + g as u16))))).collect(),
                None => Vec::new(),
            };
            let positions = source.as_ref().map(hus_sdk::mpc::job::PositionSource::len).unwrap_or(0);
            // Everyone else enrolled is "recent": compared in full.
            let enrolled: Vec<([u8; 32], [u8; 32])> = enrolled.iter().filter(|(_, rc)| !in_epoch.contains(rc)).copied().collect();
            let tags: Vec<[u8; 32]> = enrolled.iter().map(|(_, rc)| shares.tag(rc, me, lanes)).collect();
            let [tp, tn] = e.broadcast(tags.concat());
            if tp.len() != 32 * tags.len() || tn.len() != 32 * tags.len() {
                return Err("bad share tags message".into());
            }
            let usable: Vec<bool> =
                (0..tags.len()).map(|k| tags[k] != [0; 32] && tp[32 * k..32 * k + 32] == tags[k] && tn[32 * k..32 * k + 32] == tags[k]).collect();
            let mut kept = Vec::new();
            let mut recs = Vec::new();
            for (k, (_, rc)) in enrolled.iter().enumerate() {
                if usable[k] {
                    kept.push(shares.load(rc, me, lanes).ok_or("share file vanished")?);
                } else {
                    recs.push(load(rc)?.1);
                }
            }
            let (mut ki, mut ri) = (kept.iter(), recs.iter());
            let candidates: Vec<Candidate> =
                usable.iter().map(|&u| if u { Candidate::Shares(ki.next().unwrap()) } else { Candidate::Record(ri.next().unwrap()) }).collect();

            let base = coin(&mut e)?;
            let th = threshold(1_000_000, DEFAULT_FALSE_REFUSAL_EXP);
            let stage1 = source.as_ref().map(|x| Stage1 { source: x, groups: &mut forks, revoked: &[] });
            let s = match screen_epoch(&mut e, &sk, &RecordCipher::RECORDS, &lay, &new_rec, stage1, &candidates, th, base) {
                Ok(s) => s,
                Err(abort) => return Ok(json!({"operator": me, "outcome": format!("aborted: {abort:?}")})),
            };
            // Keep what was converted, tagged by this job's coin.
            let tag = |rc: &[u8; 32]| -> [u8; 32] { Sha256::digest([b"NJD-HUS-SHARES-v1".as_slice(), &base, rc].concat()).into() };
            let reconverted: Vec<&[u8; 32]> = enrolled.iter().zip(&usable).filter(|(_, u)| !**u).map(|((_, rc), _)| rc).collect();
            for (rc, a) in reconverted.iter().zip(&s.converted) {
                shares.save(rc, me, &tag(rc), a)?;
            }
            let summary = json!({"vouched": vouched, "retry_full": retry_full, "node_epoch": node_epoch, "report_reasons": report.map(|r| r.reasons), "audited": audited, "stage1_positions": positions, "stage1_groups": if positions > 0 { groups_n } else { 0 }, "close": s.close.len(), "recent": enrolled.len(), "full": full,
                "from_kept_shares": kept.len(), "converted": recs.len() + 1, "records_received": received, "and_gates": s.cost.and_gates});
            if s.duplicate {
                st.end_attempt(&new_c);
                return Ok(json!({"operator": me, "outcome": "refused: already registered", "job": summary,
                    "seconds": t.elapsed().as_secs_f64(), "bytes_sent": sent.load(std::sync::atomic::Ordering::Relaxed)}));
            }
            shares.save(&new_c, me, &tag(&new_c), &s.new_shares)?;

            // 4. New to this registry: every operator signs, and they submit in
            // turn from their own wallets.
            //
            // One signature per slot, ever: the slot is bound to this
            // enrolment durably before the signature leaves (a node that signs
            // two enrolments for one slot is slashed, landed or not), and only
            // while the slot is still the registry's next. If any operator has
            // the slot bound to another enrolment, nobody signs; that one's
            // signed body is submitted instead, which frees the next slot.
            let bound = st.bind_slot(index, &identity, &new_c)?;
            let now_view = ch.registry_view()?;
            if !all_agree(&mut e, bound.is_ok() && now_view.count == index) {
                let mut out = json!({"operator": me, "index": index, "job": summary,
                    "outcome": if now_view.count != index { "not signed: the registry moved on during the job; retry" }
                               else { "not signed: this slot is already signed for another enrolment" }});
                if now_view.count == index {
                    if let Some(body) = st.slot_body(index) {
                        let r = submit_in_turn(&ch, me, "registry.enroll", &body, &now_view.raw)?;
                        out["stalled_enrolment"] = json!({"submitted": r["status"], "by": r["by"], "landed": r["landed"]});
                    }
                }
                return Ok(out);
            }
            let msg = chain::enroll_message(&registry, index, &identity, &new_c);
            let mine = hybrid(&key).sign(&msg);
            let [sp, sn] = e.broadcast(mine.clone());
            let mut sigs: Vec<(usize, Vec<u8>)> = vec![(me, mine), (prev, sp), (next, sn)];
            sigs.sort();
            for (i, s) in &sigs {
                if !hybrid_ok(&c.keys[*i], &msg, s) {
                    return Err(format!("operator {i} sent a bad signature"));
                }
            }
            let mut result = json!({"operator": me, "outcome": "new: signed", "index": index,
                "job": summary, "seconds": t.elapsed().as_secs_f64(),
                "bytes_sent": sent.load(std::sync::atomic::Ordering::Relaxed)});
            let mut body = identity.to_vec();
            body.extend_from_slice(&new_c);
            body.push(2);
            for (i, s) in sigs.iter().take(2) {
                body.push(*i as u8);
                body.extend_from_slice(s);
            }
            // Kept, so a stalled enrolment can be submitted by anyone later.
            st.put_slot_body(index, &body)?;
            let r = submit_in_turn(&ch, me, "registry.enroll", &body, &view.raw)?;
            result["submitted"] = json!(r.get("status").cloned().unwrap_or_default());
            result["submitted_by"] = r["by"].clone();
            result["landed"] = r["landed"].clone();
            let (after, _) = ch.registry_enrolments()?;
            result["registry_count_after"] = json!(after);
            // Not on chain: the attempt marker stays, so a retry takes the full path.
            if r["landed"] == true {
                st.end_attempt(&new_c);
            }
            Ok(result)
        }
        _ => Err("usage: njd-node keygen | dkg | seal-demo | match | seal-store | seal-station | vouch | consent | committee-from | handover | handover-finish | chain-serve | serve | fetch-revocations | gc | put | audit | revoke | reshuffle | enroll | signup (see the source header)".into()),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // A link that closes or a peer that goes silent past the receive
    // deadline (src/net.rs) ends the job here as a typed abort: nothing was
    // signed after it, and what was staged is kept.
    std::panic::set_hook(Box::new(|info| {
        if let Some(l) = info.location() {
            eprintln!("njd-node: stopped at {}:{}", l.file(), l.line());
        }
    }));
    match std::panic::catch_unwind(|| run(&args)) {
        Ok(Ok(v)) => println!("{v}"),
        Ok(Err(e)) => {
            eprintln!("njd-node: {e}");
            std::process::exit(1);
        }
        Err(p) => {
            let why = p
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| p.downcast_ref::<&str>().map(|s| s.to_string()))
                .unwrap_or_default();
            println!("{}", json!({"outcome": format!("aborted: {why}")}));
            eprintln!("njd-node: aborted: {why}");
            std::process::exit(2);
        }
    }
}

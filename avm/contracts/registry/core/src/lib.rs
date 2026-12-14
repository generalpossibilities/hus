//! HUS registry state machine, independent of the AVM SDK so it can be tested
//! natively.
//!
//! A registry belongs to one app. It keeps:
//!
//! - the **app binding**: a hash of the one app allowed to ask the HUS app
//!   for sign-ups to this registry (`app_id`: platform, package name and
//!   signing certificate), set at init and never changed. The contract only
//!   stores it; the HUS app refuses every other caller;
//!
//! - a Poseidon2 (KoalaBear) Merkle tree of **identity commitments** (depth
//!   20), computed on chain, plus the last 32 roots;
//! - an append-only log of enrolments (identity commitment ‖ commitment to the
//!   person's biometric record shares), revocations and sign-ups (nullifier ‖
//!   signal).
//!
//! Biometric data never reaches the chain: the matching committee finds
//! duplicates off chain and signs what may enter. Operations:
//!
//! | Operation | Authorised by | Effect |
//! |---|---|---|
//! | `enroll` | t-of-n committee signatures over the next index | append to the tree |
//! | `revoke` | t-of-n over the operation counter | zero a leaf (with its path); forget older roots |
//! | `rotate` | t-of-n of the current committee | replace the committee |
//! | `signup` | a valid membership proof | record an unused nullifier |
//!
//! Committee messages name the registry's own address, so a signature for one
//! registry is useless on another. The nullifier scope is derived from that
//! address too (`scope_of`), so a proof made for a copy of a registry (same
//! enrolments, same root, another app binding) is useless on the original. Committee keys and signatures are hybrid
//! (`hus-hybrid-sig`): an Ed25519 key and an SLH-DSA-SHA2-128s key (64
//! bytes), and a signature counts only if both halves verify.
//!
//! Hashes, digests and the proof are `hus-membership`'s: a digest is 8
//! KoalaBear elements as 8 × u32 LE (32 bytes), each below the modulus.

#![cfg_attr(not(test), no_std)]
extern crate alloc;

pub mod tree;

use alloc::vec::Vec;
pub use hus_membership as membership;
use hus_membership::{digest_from_bytes, digest_to_bytes};
use tree::{Digest, DEPTH, EMPTY};

pub const MAGIC: [u8; 4] = *b"HUSR";
/// 3: the app binding, and the scope derived from the registry's address
/// (2 stored a chosen scope; 1 was Poseidon over BN254, Halo2 and Ed25519).
pub const VERSION: u8 = 3;
pub const MAX_COMMITTEE: usize = 16;
pub const HISTORY: usize = 32;
/// Log entry: tag (1) ‖ 64 bytes.
pub const ENTRY: usize = 65;

const O_MAGIC: usize = 32;
const O_VERSION: usize = 36;
const O_T: usize = 37;
const O_N: usize = 38;
const O_RING: usize = 39;
/// The app binding (`app_id`). Version 2 kept the scope here.
const O_APP: usize = 40;
const O_NONCE: usize = 72;
const O_COUNT: usize = 80;
const O_ENTRIES: usize = 84;
const O_ROOT: usize = 88;
const O_KEYS: usize = 120;
const O_HISTORY: usize = O_KEYS + KEY * MAX_COMMITTEE;
const O_FRONTIER: usize = O_HISTORY + 32 * HISTORY;
/// Owner (32, read by the runtime at offset 0) and the fixed fields above.
pub const HEADER_LEN: usize = O_FRONTIER + 32 * DEPTH;

pub const TAG_ENROLL: u8 = 1;
pub const TAG_REVOKE: u8 = 2;
pub const TAG_SIGNUP: u8 = 3;

pub use hus_hybrid_sig::{KEY, SIG};

/// Domain of the nullifier scope (`scope_of`).
pub const SCOPE_DOMAIN: &[u8] = b"HUS-SCOPE-v1";
/// Domain of the app binding (`app_id`).
pub const APP_DOMAIN: &[u8] = b"HUS-APP-v1";
/// An Android app: package name, and the SHA-256 of a signing certificate.
pub const PLATFORM_ANDROID: u8 = 1;

/// Domain of every committee message.
pub const DOMAIN: &[u8] = b"HUS-REGISTRY-v1";

/// This registry's address: dapp id ‖ account id.
pub type Address = [u8; 64];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidInput,
    BadState,
    /// A digest element is not below the KoalaBear modulus, or a digest is
    /// zero where an identity commitment is required.
    NotCanonical,
    BadSignatures,
    Duplicate,
    TreeFull,
    NoSuchLeaf,
    AlreadyRevoked,
    BadPath,
    WrongScope,
    UnknownRoot,
    NullifierUsed,
    InvalidProof,
}

/// What the registry needs from its host.
pub trait Env {
    fn ed25519_verify(&self, key: &[u8; 32], sig: &[u8; 64], msg: &[u8]) -> bool;
    /// The SLH-DSA half of a committee signature, hashing with `sha256`.
    fn pq_verify(&self, key: &[u8; 32], sig: &[u8], msg: &[u8]) -> bool {
        hus_hybrid_sig::verify_pq_with(key, sig, msg, |d| self.sha256(d))
    }
    /// SHA-256 (the contract: the runtime's precompile).
    fn sha256(&self, data: &[u8]) -> [u8; 32] {
        hus_hybrid_sig::sha256(data)
    }
    /// Verify the membership proof for `public` = root ‖ scope ‖ nullifier ‖
    /// signal (4 × 32 bytes; root and nullifier are digests, scope and
    /// signal any bytes): [`verify_proof`].
    fn verify_membership(&self, public: &[u8; 128], proof: &[u8]) -> bool;
}

/// A state change: the new header, and bytes appended to the log. Hosts write
/// it as two patches (or a full replacement).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Update {
    pub header: Vec<u8>,
    pub append: Vec<u8>,
}

impl Update {
    pub fn apply(&self, state: &[u8]) -> Vec<u8> {
        let mut s = self.header.clone();
        s.extend_from_slice(&state[HEADER_LEN..]);
        s.extend_from_slice(&self.append);
        s
    }
}

fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}

fn u64_at(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

fn arr32(b: &[u8], o: usize) -> [u8; 32] {
    b[o..o + 32].try_into().unwrap()
}

fn header_of(state: &[u8]) -> Result<Vec<u8>, Error> {
    if state.len() < HEADER_LEN
        || state[O_MAGIC..O_MAGIC + 4] != MAGIC
        || state[O_VERSION] != VERSION
    {
        return Err(Error::BadState);
    }
    let log = state.len() - HEADER_LEN;
    if log % ENTRY != 0 || log / ENTRY != u32_at(state, O_ENTRIES) as usize {
        return Err(Error::BadState);
    }
    Ok(state[..HEADER_LEN].to_vec())
}

fn entries(state: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
    state[HEADER_LEN..]
        .chunks_exact(ENTRY)
        .map(|e| (e[0], &e[1..]))
}

fn entry(tag: u8, a: &[u8; 32], b: &[u8; 32]) -> Vec<u8> {
    let mut e = Vec::with_capacity(ENTRY);
    e.push(tag);
    e.extend_from_slice(a);
    e.extend_from_slice(b);
    e
}

fn bump_entries(h: &mut [u8], by: u32) {
    let n = u32_at(h, O_ENTRIES) + by;
    h[O_ENTRIES..O_ENTRIES + 4].copy_from_slice(&n.to_le_bytes());
}

fn canonical(b: &[u8; 32]) -> Result<Digest, Error> {
    digest_from_bytes(b).ok_or(Error::NotCanonical)
}

/// Bytes the registry wrote itself (always canonical).
fn stored(b: &[u8; 32]) -> Digest {
    digest_from_bytes(b).unwrap_or(EMPTY)
}

fn frontier(h: &[u8]) -> [Digest; DEPTH] {
    core::array::from_fn(|i| stored(&arr32(h, O_FRONTIER + 32 * i)))
}

fn set_frontier(h: &mut [u8], f: &[Digest; DEPTH]) {
    for (i, v) in f.iter().enumerate() {
        h[O_FRONTIER + 32 * i..O_FRONTIER + 32 * i + 32].copy_from_slice(&digest_to_bytes(v));
    }
}

/// Set the root and remember it in the history ring.
fn set_root(h: &mut [u8], root: &[u8; 32]) {
    h[O_ROOT..O_ROOT + 32].copy_from_slice(root);
    let pos = h[O_RING] as usize % HISTORY;
    h[O_HISTORY + 32 * pos..O_HISTORY + 32 * pos + 32].copy_from_slice(root);
    h[O_RING] = ((pos + 1) % HISTORY) as u8;
}

/// Set the root and forget every earlier one.
fn reset_root(h: &mut [u8], root: &[u8; 32]) {
    h[O_HISTORY..O_HISTORY + 32 * HISTORY].fill(0);
    h[O_RING] = 0;
    set_root(h, root);
}

fn key_at(b: &[u8], o: usize) -> [u8; KEY] {
    b[o..o + KEY].try_into().unwrap()
}

fn committee(h: &[u8]) -> (usize, Vec<[u8; KEY]>) {
    let n = h[O_N] as usize;
    (
        h[O_T] as usize,
        (0..n).map(|i| key_at(h, O_KEYS + KEY * i)).collect(),
    )
}

/// Both halves of a hybrid signature (`hus-hybrid-sig`).
fn hybrid_verify(key: &[u8; KEY], sig: &[u8], msg: &[u8], env: &impl Env) -> bool {
    let (ek, pk) = key.split_at(32);
    let (es, ps) = sig.split_at(64);
    env.ed25519_verify(ek.try_into().unwrap(), es.try_into().unwrap(), msg)
        && env.pq_verify(pk.try_into().unwrap(), ps, msg)
}

/// `sigs` = count (u8) ‖ count × (key index (u8) ‖ hybrid signature (7,920)).
/// Every listed signature must be valid and from a distinct member, and at
/// least `t` of them are needed.
fn check_signatures(h: &[u8], msg: &[u8], sigs: &[u8], env: &impl Env) -> Result<(), Error> {
    let (t, keys) = committee(h);
    let count = *sigs.first().ok_or(Error::InvalidInput)? as usize;
    if sigs.len() != 1 + (1 + SIG) * count {
        return Err(Error::InvalidInput);
    }
    let mut seen = 0u32;
    let mut signers: Vec<&[u8; KEY]> = Vec::with_capacity(count);
    for s in sigs[1..].chunks_exact(1 + SIG) {
        let i = s[0] as usize;
        let key = keys.get(i).ok_or(Error::BadSignatures)?;
        if seen & (1 << i) != 0 || !hybrid_verify(key, &s[1..], msg, env) {
            return Err(Error::BadSignatures);
        }
        seen |= 1 << i;
        // Distinct keys, not just distinct indices (a second guard;
        // parse_committee already refuses repeated keys).
        if !signers.contains(&key) {
            signers.push(key);
        }
    }
    if signers.len() < t {
        return Err(Error::BadSignatures);
    }
    Ok(())
}

pub fn enroll_message(me: &Address, index: u32, identity: &[u8; 32], record: &[u8; 32]) -> Vec<u8> {
    let mut m = Vec::with_capacity(DOMAIN.len() + 7 + 64 + 4 + 64);
    m.extend_from_slice(DOMAIN);
    m.extend_from_slice(b"/enroll");
    m.extend_from_slice(me);
    m.extend_from_slice(&index.to_le_bytes());
    m.extend_from_slice(identity);
    m.extend_from_slice(record);
    m
}

pub fn revoke_message(me: &Address, nonce: u64, index: u32) -> Vec<u8> {
    let mut m = Vec::with_capacity(DOMAIN.len() + 7 + 64 + 12);
    m.extend_from_slice(DOMAIN);
    m.extend_from_slice(b"/revoke");
    m.extend_from_slice(me);
    m.extend_from_slice(&nonce.to_le_bytes());
    m.extend_from_slice(&index.to_le_bytes());
    m
}

pub fn rotate_message(me: &Address, nonce: u64, t: u8, keys: &[[u8; KEY]]) -> Vec<u8> {
    let mut m = Vec::with_capacity(DOMAIN.len() + 7 + 64 + 10 + KEY * keys.len());
    m.extend_from_slice(DOMAIN);
    m.extend_from_slice(b"/rotate");
    m.extend_from_slice(me);
    m.extend_from_slice(&nonce.to_le_bytes());
    m.push(t);
    m.push(keys.len() as u8);
    for k in keys {
        m.extend_from_slice(k);
    }
    m
}

/// Parse `t ‖ n ‖ n keys` at the start of `b`; returns (t, keys, bytes used).
fn parse_committee(b: &[u8]) -> Result<(u8, Vec<[u8; KEY]>, usize), Error> {
    let (&t, rest) = b.split_first().ok_or(Error::InvalidInput)?;
    let (&n, rest) = rest.split_first().ok_or(Error::InvalidInput)?;
    let n = n as usize;
    if t == 0 || t as usize > n || n > MAX_COMMITTEE || rest.len() < KEY * n {
        return Err(Error::InvalidInput);
    }
    let keys: Vec<[u8; KEY]> = (0..n).map(|i| key_at(rest, KEY * i)).collect();
    // Distinct, non-zero halves: one private key listed twice (even beside
    // two different keys of the other kind) would count as two signers and
    // lower the threshold.
    let half = |k: &[u8; KEY], h: usize| -> [u8; 32] { k[32 * h..32 * h + 32].try_into().unwrap() };
    for h in 0..2 {
        if keys.iter().any(|k| half(k, h) == [0; 32])
            || (1..n).any(|i| keys[..i].iter().any(|k| half(k, h) == half(&keys[i], h)))
        {
            return Err(Error::InvalidInput);
        }
    }
    Ok((t, keys, 2 + KEY * n))
}

fn set_committee(h: &mut [u8], t: u8, keys: &[[u8; KEY]]) {
    h[O_T] = t;
    h[O_N] = keys.len() as u8;
    h[O_KEYS..O_KEYS + KEY * MAX_COMMITTEE].fill(0);
    for (i, k) in keys.iter().enumerate() {
        h[O_KEYS + KEY * i..O_KEYS + KEY * i + KEY].copy_from_slice(k);
    }
}

fn bump_nonce(h: &mut [u8]) {
    let n = u64_at(h, O_NONCE) + 1;
    h[O_NONCE..O_NONCE + 8].copy_from_slice(&n.to_le_bytes());
}

/// The initial state. `init_data` = scope (32, any bytes) ‖ t ‖ n ‖ n ×
/// hybrid key (64).
/// `init_data` = app binding (platform (1) ‖ name length (1) ‖ name ‖
/// certificate SHA-256 (32)) ‖ committee (t ‖ n ‖ n keys).
pub fn init(owner: &[u8; 32], init_data: &[u8]) -> Result<Vec<u8>, Error> {
    let (app, used_app) = parse_app(init_data)?;
    let (t, keys, used) = parse_committee(&init_data[used_app..])?;
    if used_app + used != init_data.len() {
        return Err(Error::InvalidInput);
    }
    let mut h = alloc::vec![0u8; HEADER_LEN];
    h[..32].copy_from_slice(owner);
    h[O_MAGIC..O_MAGIC + 4].copy_from_slice(&MAGIC);
    h[O_VERSION] = VERSION;
    h[O_APP..O_APP + 32].copy_from_slice(&app);
    set_committee(&mut h, t, &keys);
    reset_root(&mut h, &digest_to_bytes(&tree::zeros()[DEPTH]));
    Ok(h)
}

/// `body` = identity commitment (32) ‖ record commitment (32) ‖ signatures.
pub fn enroll(state: &[u8], me: &Address, body: &[u8], env: &impl Env) -> Result<Update, Error> {
    let mut h = header_of(state)?;
    if body.len() < 65 {
        return Err(Error::InvalidInput);
    }
    let identity = arr32(body, 0);
    let record = arr32(body, 32);
    let leaf = canonical(&identity)?;
    if leaf == EMPTY {
        return Err(Error::NotCanonical);
    }
    let count = u32_at(&h, O_COUNT);
    if count >= tree::CAPACITY {
        return Err(Error::TreeFull);
    }
    check_signatures(
        &h,
        &enroll_message(me, count, &identity, &record),
        &body[64..],
        env,
    )?;
    if entries(state).any(|(tag, e)| tag == TAG_ENROLL && e[..32] == identity) {
        return Err(Error::Duplicate);
    }
    let mut f = frontier(&h);
    let root = tree::append(&mut f, count, leaf);
    set_frontier(&mut h, &f);
    set_root(&mut h, &digest_to_bytes(&root));
    h[O_COUNT..O_COUNT + 4].copy_from_slice(&(count + 1).to_le_bytes());
    bump_entries(&mut h, 1);
    Ok(Update {
        header: h,
        append: entry(TAG_ENROLL, &identity, &record),
    })
}

/// `body` = leaf index (u32) ‖ 20 sibling hashes (leaf upwards) ‖ signatures.
pub fn revoke(state: &[u8], me: &Address, body: &[u8], env: &impl Env) -> Result<Update, Error> {
    let mut h = header_of(state)?;
    const PATH: usize = 4 + 32 * DEPTH;
    if body.len() < PATH + 1 {
        return Err(Error::InvalidInput);
    }
    let index = u32_at(body, 0);
    let count = u32_at(&h, O_COUNT);
    if index >= count {
        return Err(Error::NoSuchLeaf);
    }
    let current = leaves(state)?[index as usize];
    if current == [0; 32] {
        return Err(Error::AlreadyRevoked);
    }
    let nonce = u64_at(&h, O_NONCE);
    check_signatures(&h, &revoke_message(me, nonce, index), &body[PATH..], env)?;
    let mut siblings = [EMPTY; DEPTH];
    for (i, s) in siblings.iter_mut().enumerate() {
        *s = canonical(&arr32(body, 4 + 32 * i))?;
    }
    let (old_root, _) = tree::climb(index, stored(&current), &siblings);
    if digest_to_bytes(&old_root) != arr32(&h, O_ROOT) {
        return Err(Error::BadPath);
    }
    let (new_root, nodes) = tree::climb(index, EMPTY, &siblings);
    let mut f = frontier(&h);
    tree::patch_frontier(&mut f, count, index, &nodes);
    set_frontier(&mut h, &f);
    // Older roots still contain the revoked leaf: forget them.
    reset_root(&mut h, &digest_to_bytes(&new_root));
    bump_nonce(&mut h);
    bump_entries(&mut h, 1);
    let mut idx = [0u8; 32];
    idx[..4].copy_from_slice(&index.to_le_bytes());
    Ok(Update {
        header: h,
        append: entry(TAG_REVOKE, &idx, &[0; 32]),
    })
}

/// `body` = t ‖ n ‖ n × key ‖ signatures of the current committee.
pub fn rotate(state: &[u8], me: &Address, body: &[u8], env: &impl Env) -> Result<Update, Error> {
    let mut h = header_of(state)?;
    let (t, keys, used) = parse_committee(body)?;
    let nonce = u64_at(&h, O_NONCE);
    check_signatures(&h, &rotate_message(me, nonce, t, &keys), &body[used..], env)?;
    set_committee(&mut h, t, &keys);
    bump_nonce(&mut h);
    Ok(Update {
        header: h,
        append: Vec::new(),
    })
}

/// `body` = public (root ‖ scope ‖ nullifier ‖ signal, 4 × 32) ‖ proof. The
/// scope must be this registry's (`scope_of(me)`).
pub fn signup(state: &[u8], me: &Address, body: &[u8], env: &impl Env) -> Result<Update, Error> {
    let mut h = header_of(state)?;
    if body.len() <= 128 {
        return Err(Error::InvalidInput);
    }
    let public: &[u8; 128] = body[..128].try_into().unwrap();
    let (root, scope, nullifier, signal) = (
        arr32(public, 0),
        arr32(public, 32),
        arr32(public, 64),
        arr32(public, 96),
    );
    // Root and nullifier are digests; scope and signal any 32 bytes.
    let _ = canonical(&root)?;
    let _ = canonical(&nullifier)?;
    if scope != scope_with(me, |d| env.sha256(d)) {
        return Err(Error::WrongScope);
    }
    if root == [0; 32] || !(0..HISTORY).any(|i| arr32(&h, O_HISTORY + 32 * i) == root) {
        return Err(Error::UnknownRoot);
    }
    if entries(state).any(|(tag, e)| tag == TAG_SIGNUP && e[..32] == nullifier) {
        return Err(Error::NullifierUsed);
    }
    if !env.verify_membership(public, &body[128..]) {
        return Err(Error::InvalidProof);
    }
    bump_entries(&mut h, 1);
    Ok(Update {
        header: h,
        append: entry(TAG_SIGNUP, &nullifier, &signal),
    })
}

/// Reading: the committee's threshold and keys, in signature-index order.
pub fn committee_of(state: &[u8]) -> Result<(usize, Vec<[u8; KEY]>), Error> {
    Ok(committee(&header_of(state)?))
}

/// Current leaf values in tree order (revoked ones are zero): what a client
/// needs to build a membership path.
pub fn leaves(state: &[u8]) -> Result<Vec<[u8; 32]>, Error> {
    header_of(state)?;
    let mut out = Vec::new();
    for (tag, e) in entries(state) {
        match tag {
            TAG_ENROLL => out.push(arr32(e, 0)),
            TAG_REVOKE => {
                let i = u32::from_le_bytes(e[..4].try_into().unwrap()) as usize;
                *out.get_mut(i).ok_or(Error::BadState)? = [0; 32];
            }
            _ => {}
        }
    }
    Ok(out)
}

/// Nullifiers and their signals, in sign-up order.
pub fn signups(state: &[u8]) -> Result<Vec<([u8; 32], [u8; 32])>, Error> {
    header_of(state)?;
    Ok(entries(state)
        .filter(|(t, _)| *t == TAG_SIGNUP)
        .map(|(_, e)| (arr32(e, 0), arr32(e, 32)))
        .collect())
}

pub fn root(state: &[u8]) -> Result<[u8; 32], Error> {
    Ok(arr32(&header_of(state)?, O_ROOT))
}

/// The nullifier scope of the registry at `me`: SHA-256(`SCOPE_DOMAIN` ‖
/// dapp id ‖ account id).
pub fn scope_of(me: &Address) -> [u8; 32] {
    scope_with(me, hus_hybrid_sig::sha256)
}

fn scope_with(me: &Address, sha256: impl Fn(&[u8]) -> [u8; 32]) -> [u8; 32] {
    let mut m = Vec::with_capacity(SCOPE_DOMAIN.len() + 64);
    m.extend_from_slice(SCOPE_DOMAIN);
    m.extend_from_slice(me);
    sha256(&m)
}

/// The app binding: SHA-256(`APP_DOMAIN` ‖ platform ‖ name length ‖ name ‖
/// certificate SHA-256). For Android, the name is the package name and the
/// certificate any one in the app's signing lineage.
pub fn app_id(platform: u8, name: &[u8], cert: &[u8; 32]) -> [u8; 32] {
    let mut m = Vec::with_capacity(APP_DOMAIN.len() + 2 + name.len() + 32);
    m.extend_from_slice(APP_DOMAIN);
    m.push(platform);
    m.push(name.len() as u8);
    m.extend_from_slice(name);
    m.extend_from_slice(cert);
    hus_hybrid_sig::sha256(&m)
}

/// Reading: the registry's app binding (`app_id`).
pub fn app(state: &[u8]) -> Result<[u8; 32], Error> {
    Ok(arr32(&header_of(state)?, O_APP))
}

/// An app binding at the start of `b`: its `app_id` and the bytes it used.
fn parse_app(b: &[u8]) -> Result<([u8; 32], usize), Error> {
    let (&platform, rest) = b.split_first().ok_or(Error::InvalidInput)?;
    let (&len, rest) = rest.split_first().ok_or(Error::InvalidInput)?;
    let len = len as usize;
    if platform != PLATFORM_ANDROID || rest.len() < len + 32 {
        return Err(Error::InvalidInput);
    }
    let (name, cert) = (&rest[..len], arr32(rest, len));
    // An Android package name: two or more segments of [A-Za-z0-9_], each
    // starting with a letter.
    let segments_ok = name.split(|&c| c == b'.').all(|seg| {
        seg.first().is_some_and(u8::is_ascii_alphabetic)
            && seg.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
    });
    if !name.contains(&b'.') || !segments_ok || cert == [0; 32] {
        return Err(Error::InvalidInput);
    }
    Ok((app_id(platform, name, &cert), 2 + len + 32))
}

/// The sibling path for `index` from a list of current leaves (client side).
pub fn path(leaves: &[[u8; 32]], index: usize) -> [[u8; 32]; DEPTH] {
    let l: Vec<Digest> = leaves.iter().map(stored).collect();
    tree::path(&l, index).map(|d| digest_to_bytes(&d))
}

/// The root over a list of leaves (client side, and tests).
pub fn root_of(leaves: &[[u8; 32]]) -> [u8; 32] {
    let l: Vec<Digest> = leaves.iter().map(stored).collect();
    digest_to_bytes(&tree::root_of(&l))
}

/// The identity commitment of `secret` (`hus_membership::identity`).
pub fn identity_commitment(secret: &Digest) -> [u8; 32] {
    digest_to_bytes(&hus_membership::identity(secret))
}

/// The membership check behind [`Env::verify_membership`]: `public` = root ‖
/// scope ‖ nullifier ‖ signal, `proof` a `hus_membership` proof.
pub fn verify_proof(public: &[u8; 128], proof: &[u8]) -> bool {
    let p = hus_membership::Public {
        root: arr32(public, 0),
        scope: arr32(public, 32),
        nullifier: arr32(public, 64),
        signal: arr32(public, 96),
    };
    hus_membership::verify(&p, proof)
}

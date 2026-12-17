//! HUS registry state machine, independent of the AVM SDK so it can be tested
//! natively.
//!
//! A registry serves one app or one contract, chosen at init for good:
//!
//! - **app-bound** (`KIND_ANDROID`): a hash of the one app allowed to ask the
//!   HUS app for sign-ups to this registry (`app_id`: platform, package name
//!   and signing certificate). The contract only stores it; the HUS app
//!   refuses every other caller. One sign-up per person, for good;
//! - **contract-bound** (`KIND_CONTRACT`): for a coin or any contract used
//!   through many apps. Any app may ask, and the person approves the account
//!   in the HUS app. On each sign-up the registry itself tells the bound
//!   contract (the *consumer*) which account the person chose, so the rule is
//!   enforced on chain and no app can skip it. A person has one link at a
//!   time and may renew it or move it to another account.
//!
//! It keeps:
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
//! | `signup` | a valid membership proof | app-bound: record an unused nullifier; contract-bound: set the person's link and tell the consumer |
//! | `bind_consumer` | t-of-n over the counter, once | name a contract-bound registry's consumer |
//! | `announce` | nobody: it repeats what the log says | tell the consumer about a link again |
//! | `propose_upgrade` | t-of-n over the counter | start the public wait for new code |
//! | `upgrade` | nobody: the proposal, `UPGRADE_DELAY` old | switch to that exact code |
//! | `cancel_upgrade` | t-of-n over the counter | drop the proposal |
//! | `lock` | t-of-n over the counter | no upgrade, ever again |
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
/// 4: contract-bound registries and upgrades by the committee. 3: the app binding, and the scope derived from the registry's address
/// (2 stored a chosen scope; 1 was Poseidon over BN254, Halo2 and Ed25519).
pub const VERSION: u8 = 4;
pub const MAX_COMMITTEE: usize = 16;
/// The highest threshold: 8 hybrid signatures (63 KB) are the most that fit
/// the network's 64 KB message body. A higher one could never act.
pub const MAX_THRESHOLD: usize = 8;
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
const O_KIND: usize = O_FRONTIER + 32 * DEPTH;
const O_LOCKED: usize = O_KIND + 1;
/// The consumer's address; zero until `bind_consumer`.
const O_CONSUMER: usize = O_LOCKED + 1;
/// The proposed upgrade: code id ‖ code hash ‖ block time of the proposal.
/// All zero without one.
const O_UPGRADE: usize = O_CONSUMER + 64;
const O_UPGRADE_AT: usize = O_UPGRADE + 64;
/// Owner (32, read by the runtime at offset 0) and the fixed fields above.
pub const HEADER_LEN: usize = O_UPGRADE_AT + 4;

pub const TAG_ENROLL: u8 = 1;
pub const TAG_REVOKE: u8 = 2;
pub const TAG_SIGNUP: u8 = 3;
/// A contract-bound registry's sign-up: nullifier (32) ‖ the link signal's
/// first 24 bytes ‖ sequence (u32) ‖ block time (u32). Rewritten in place
/// when the person renews or moves it, so a person takes one entry.
pub const TAG_LINK: u8 = 4;

pub use hus_hybrid_sig::{KEY, SIG};

/// Domain of the nullifier scope (`scope_of`).
pub const SCOPE_DOMAIN: &[u8] = b"HUS-SCOPE-v1";
/// Domain of the app binding (`app_id`).
pub const APP_DOMAIN: &[u8] = b"HUS-APP-v1";
/// An Android app: package name, and the SHA-256 of a signing certificate.
pub const PLATFORM_ANDROID: u8 = 1;
/// App-bound (init data starts with `PLATFORM_ANDROID`).
pub const KIND_ANDROID: u8 = PLATFORM_ANDROID;
/// Contract-bound: any app may ask, the consumer contract is told.
pub const KIND_CONTRACT: u8 = 2;

/// Domain of a link's signal (`link_signal`).
pub const LINK_DOMAIN: &[u8] = b"HUS-LINK-v1";
/// The consumer's method, part of the interface every consumer implements:
/// `hash_u64_le("hus.verified")`. Its argument is ABI `bytes` holding a
/// [`Notice`].
pub const VERIFIED_METHOD: u64 = 0xe0be_2257_d1b7_07c5;
/// The first byte of a [`Notice`]. A new format would get a new number, and
/// consumers refuse numbers they don't know.
pub const NOTICE_VERSION: u8 = 1;
/// Bytes of an encoded [`Notice`].
pub const NOTICE: usize = 1 + 32 + 64 + 4 + 4;

/// How long a proposed upgrade stays public before it can run. In the code,
/// not in the state: nobody can shorten it for one registry.
pub const UPGRADE_DELAY: u32 = 30 * 86_400;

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
    /// The call is for the other kind of registry.
    WrongKind,
    /// A contract-bound registry without its consumer yet.
    NotBound,
    AlreadyBound,
    /// The link's sequence isn't the next one (a replayed or stale proof).
    BadSequence,
    /// `announce` of something the log doesn't say.
    NoSuchLink,
    /// Upgrades are locked for good.
    Locked,
    /// No such proposal, or not this one.
    NoSuchUpgrade,
    /// The proposal's public wait isn't over.
    TooEarly,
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

/// What a contract-bound registry tells its consumer: the person behind
/// `nullifier` chose `account`, with a proof accepted at block time `time`.
/// `seq` grows with every renewal or move; messages may arrive out of order
/// or twice, so a consumer keeps the highest and ignores the rest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Notice {
    pub nullifier: [u8; 32],
    pub account: Address,
    pub seq: u32,
    pub time: u32,
}

impl Notice {
    pub fn to_bytes(&self) -> [u8; NOTICE] {
        let mut b = [0u8; NOTICE];
        b[0] = NOTICE_VERSION;
        b[1..33].copy_from_slice(&self.nullifier);
        b[33..97].copy_from_slice(&self.account);
        b[97..101].copy_from_slice(&self.seq.to_le_bytes());
        b[101..].copy_from_slice(&self.time.to_le_bytes());
        b
    }

    pub fn from_bytes(b: &[u8]) -> Option<Notice> {
        if b.len() != NOTICE || b[0] != NOTICE_VERSION {
            return None;
        }
        Some(Notice {
            nullifier: arr32(b, 1),
            account: b[33..97].try_into().unwrap(),
            seq: u32_at(b, 97),
            time: u32_at(b, 101),
        })
    }
}

/// A state change: the new header, log entries rewritten in place (offset in
/// the state, bytes), and bytes appended to the log. Hosts write it as
/// patches (or a full replacement), then send `notify` to the consumer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Update {
    pub header: Vec<u8>,
    pub writes: Vec<(usize, Vec<u8>)>,
    pub append: Vec<u8>,
    pub notify: Option<(Address, Notice)>,
}

impl Update {
    pub fn apply(&self, state: &[u8]) -> Vec<u8> {
        let mut s = self.header.clone();
        s.extend_from_slice(&state[HEADER_LEN..]);
        for (at, b) in &self.writes {
            s[*at..*at + b.len()].copy_from_slice(b);
        }
        s.extend_from_slice(&self.append);
        s
    }

    /// Only the header changes.
    fn header(header: Vec<u8>) -> Self {
        Update {
            header,
            writes: Vec::new(),
            append: Vec::new(),
            notify: None,
        }
    }

    /// The header changes and one entry is appended.
    fn append(header: Vec<u8>, append: Vec<u8>) -> Self {
        Update {
            append,
            ..Self::header(header)
        }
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

/// A committee message that names the counter and `what` it approves.
fn counter_message(op: &[u8], me: &Address, nonce: u64, what: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(DOMAIN.len() + op.len() + 64 + 8 + what.len());
    m.extend_from_slice(DOMAIN);
    m.extend_from_slice(op);
    m.extend_from_slice(me);
    m.extend_from_slice(&nonce.to_le_bytes());
    m.extend_from_slice(what);
    m
}

pub fn bind_consumer_message(me: &Address, nonce: u64, consumer: &Address) -> Vec<u8> {
    counter_message(b"/consumer", me, nonce, consumer)
}

/// `code` = selected code id (32) ‖ code hash (32).
pub fn propose_upgrade_message(me: &Address, nonce: u64, code: &[u8; 64]) -> Vec<u8> {
    counter_message(b"/upgrade", me, nonce, code)
}

pub fn cancel_upgrade_message(me: &Address, nonce: u64) -> Vec<u8> {
    counter_message(b"/cancel-upgrade", me, nonce, &[])
}

pub fn lock_message(me: &Address, nonce: u64) -> Vec<u8> {
    counter_message(b"/lock", me, nonce, &[])
}

/// The signal of a link: the proof is bound to the account and the sequence
/// (and, through its scope, to the registry), so it can't be moved to
/// another account or used again after a later one.
pub fn link_signal(account: &Address, seq: u32) -> [u8; 32] {
    let mut m = Vec::with_capacity(LINK_DOMAIN.len() + 68);
    m.extend_from_slice(LINK_DOMAIN);
    m.extend_from_slice(account);
    m.extend_from_slice(&seq.to_le_bytes());
    hus_hybrid_sig::sha256(&m)
}

/// Parse `t ‖ n ‖ n keys` at the start of `b`; returns (t, keys, bytes used).
fn parse_committee(b: &[u8]) -> Result<(u8, Vec<[u8; KEY]>, usize), Error> {
    let (&t, rest) = b.split_first().ok_or(Error::InvalidInput)?;
    let (&n, rest) = rest.split_first().ok_or(Error::InvalidInput)?;
    let n = n as usize;
    if t == 0
        || t as usize > n
        || t as usize > MAX_THRESHOLD
        || n > MAX_COMMITTEE
        || rest.len() < KEY * n
    {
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

/// The initial state. `init_data` = binding ‖ committee (t ‖ n ‖ n × hybrid
/// key (64)). The binding is an app (platform (1) ‖ name length (1) ‖ name ‖
/// certificate SHA-256 (32)), or the single byte `KIND_CONTRACT`: the
/// consumer is named later by `bind_consumer`, because its own address may
/// depend on this registry's.
pub fn init(owner: &[u8; 32], init_data: &[u8]) -> Result<Vec<u8>, Error> {
    let contract = init_data.first() == Some(&KIND_CONTRACT);
    let (app, used_app) = if contract {
        ([0u8; 32], 1)
    } else {
        parse_app(init_data)?
    };
    let (t, keys, used) = parse_committee(&init_data[used_app..])?;
    if used_app + used != init_data.len() {
        return Err(Error::InvalidInput);
    }
    let mut h = alloc::vec![0u8; HEADER_LEN];
    h[..32].copy_from_slice(owner);
    h[O_MAGIC..O_MAGIC + 4].copy_from_slice(&MAGIC);
    h[O_VERSION] = VERSION;
    h[O_APP..O_APP + 32].copy_from_slice(&app);
    h[O_KIND] = if contract {
        KIND_CONTRACT
    } else {
        KIND_ANDROID
    };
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
    Ok(Update::append(h, entry(TAG_ENROLL, &identity, &record)))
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
    Ok(Update::append(h, entry(TAG_REVOKE, &idx, &[0; 32])))
}

/// `body` = t ‖ n ‖ n × key ‖ signatures of the current committee.
pub fn rotate(state: &[u8], me: &Address, body: &[u8], env: &impl Env) -> Result<Update, Error> {
    let mut h = header_of(state)?;
    let (t, keys, used) = parse_committee(body)?;
    let nonce = u64_at(&h, O_NONCE);
    check_signatures(&h, &rotate_message(me, nonce, t, &keys), &body[used..], env)?;
    set_committee(&mut h, t, &keys);
    bump_nonce(&mut h);
    Ok(Update::header(h))
}

/// App-bound: `body` = public (root ‖ scope ‖ nullifier ‖ signal, 4 × 32) ‖
/// proof. Contract-bound: public ‖ account (64) ‖ sequence (u32) ‖ proof,
/// with the signal `link_signal(account, sequence)`. The scope must be this
/// registry's (`scope_of(me)`). `now` is the block time.
pub fn signup(
    state: &[u8],
    me: &Address,
    body: &[u8],
    now: u32,
    env: &impl Env,
) -> Result<Update, Error> {
    let mut h = header_of(state)?;
    let linked = h[O_KIND] == KIND_CONTRACT;
    let proof_at = if linked { 128 + 64 + 4 } else { 128 };
    if body.len() <= proof_at {
        return Err(Error::InvalidInput);
    }
    let consumer = if linked {
        Some(consumer_in(&h).ok_or(Error::NotBound)?)
    } else {
        None
    };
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
    let Some(consumer) = consumer else {
        if entries(state).any(|(tag, e)| tag == TAG_SIGNUP && e[..32] == nullifier) {
            return Err(Error::NullifierUsed);
        }
        if !env.verify_membership(public, &body[proof_at..]) {
            return Err(Error::InvalidProof);
        }
        bump_entries(&mut h, 1);
        return Ok(Update::append(h, entry(TAG_SIGNUP, &nullifier, &signal)));
    };
    let account: Address = body[128..192].try_into().unwrap();
    let seq = u32_at(body, 192);
    let old = find_link(state, &nullifier);
    if account == [0; 64] || signal != link_signal(&account, seq) {
        return Err(Error::InvalidInput);
    }
    if old.map_or(0, |(_, l)| l.seq).checked_add(1) != Some(seq) {
        return Err(Error::BadSequence);
    }
    if !env.verify_membership(public, &body[proof_at..]) {
        return Err(Error::InvalidProof);
    }
    let mut b = [0u8; 32];
    b[..24].copy_from_slice(&signal[..24]);
    b[24..28].copy_from_slice(&seq.to_le_bytes());
    b[28..].copy_from_slice(&now.to_le_bytes());
    let e = entry(TAG_LINK, &nullifier, &b);
    let mut u = match old {
        Some((i, _)) => Update {
            writes: alloc::vec![(HEADER_LEN + ENTRY * i, e)],
            ..Update::header(h)
        },
        None => {
            bump_entries(&mut h, 1);
            Update::append(h, e)
        }
    };
    u.notify = Some((
        consumer,
        Notice {
            nullifier,
            account,
            seq,
            time: now,
        },
    ));
    Ok(u)
}

/// `body` = nullifier (32) ‖ account (64) ‖ sequence (u32): tells the
/// consumer again about a link the log holds, with the time it was made.
/// Anyone may call it, e.g. when the first message ran out of fuel.
pub fn announce(state: &[u8], body: &[u8]) -> Result<Update, Error> {
    let h = header_of(state)?;
    if h[O_KIND] != KIND_CONTRACT {
        return Err(Error::WrongKind);
    }
    let consumer = consumer_in(&h).ok_or(Error::NotBound)?;
    if body.len() != 32 + 64 + 4 {
        return Err(Error::InvalidInput);
    }
    let nullifier = arr32(body, 0);
    let account: Address = body[32..96].try_into().unwrap();
    let seq = u32_at(body, 96);
    let (_, link) = find_link(state, &nullifier).ok_or(Error::NoSuchLink)?;
    if link.seq != seq || !link.is_to(&account) {
        return Err(Error::NoSuchLink);
    }
    let notice = Notice {
        nullifier,
        account,
        seq,
        time: link.time,
    };
    Ok(Update {
        notify: Some((consumer, notice)),
        ..Update::header(h)
    })
}

/// `body` = consumer address (64) ‖ signatures. Once, for a contract-bound
/// registry.
pub fn bind_consumer(
    state: &[u8],
    me: &Address,
    body: &[u8],
    env: &impl Env,
) -> Result<Update, Error> {
    let mut h = header_of(state)?;
    if h[O_KIND] != KIND_CONTRACT {
        return Err(Error::WrongKind);
    }
    if consumer_in(&h).is_some() {
        return Err(Error::AlreadyBound);
    }
    if body.len() < 65 {
        return Err(Error::InvalidInput);
    }
    let consumer: Address = body[..64].try_into().unwrap();
    if consumer == [0; 64] || consumer == *me {
        return Err(Error::InvalidInput);
    }
    let nonce = u64_at(&h, O_NONCE);
    check_signatures(
        &h,
        &bind_consumer_message(me, nonce, &consumer),
        &body[64..],
        env,
    )?;
    h[O_CONSUMER..O_CONSUMER + 64].copy_from_slice(&consumer);
    bump_nonce(&mut h);
    Ok(Update::header(h))
}

/// `body` = selected code id (32) ‖ code hash (32) ‖ signatures. Starts the
/// public wait at `now`, the block time; a new proposal replaces the old one
/// and waits from the start. It survives a rotation: committees change more
/// often than the wait, and the new one can cancel it.
pub fn propose_upgrade(
    state: &[u8],
    me: &Address,
    body: &[u8],
    now: u32,
    env: &impl Env,
) -> Result<Update, Error> {
    let mut h = header_of(state)?;
    if h[O_LOCKED] != 0 {
        return Err(Error::Locked);
    }
    if body.len() < 65 || now == 0 {
        return Err(Error::InvalidInput);
    }
    let code: [u8; 64] = body[..64].try_into().unwrap();
    if code[..32] == [0; 32] || code[32..] == [0; 32] {
        return Err(Error::InvalidInput);
    }
    let nonce = u64_at(&h, O_NONCE);
    check_signatures(
        &h,
        &propose_upgrade_message(me, nonce, &code),
        &body[64..],
        env,
    )?;
    h[O_UPGRADE..O_UPGRADE + 64].copy_from_slice(&code);
    h[O_UPGRADE_AT..O_UPGRADE_AT + 4].copy_from_slice(&now.to_le_bytes());
    bump_nonce(&mut h);
    Ok(Update::header(h))
}

fn clear_upgrade(h: &mut [u8]) {
    h[O_UPGRADE..O_UPGRADE_AT + 4].fill(0);
}

/// `body` = signatures. Drops the proposal.
pub fn cancel_upgrade(
    state: &[u8],
    me: &Address,
    body: &[u8],
    env: &impl Env,
) -> Result<Update, Error> {
    let mut h = header_of(state)?;
    if pending_in(&h).is_none() {
        return Err(Error::NoSuchUpgrade);
    }
    let nonce = u64_at(&h, O_NONCE);
    check_signatures(&h, &cancel_upgrade_message(me, nonce), body, env)?;
    clear_upgrade(&mut h);
    bump_nonce(&mut h);
    Ok(Update::header(h))
}

/// `body` = signatures. No upgrade can be proposed or run any more, and
/// nothing undoes it.
pub fn lock(state: &[u8], me: &Address, body: &[u8], env: &impl Env) -> Result<Update, Error> {
    let mut h = header_of(state)?;
    if h[O_LOCKED] != 0 {
        return Err(Error::Locked);
    }
    let nonce = u64_at(&h, O_NONCE);
    check_signatures(&h, &lock_message(me, nonce), body, env)?;
    clear_upgrade(&mut h);
    h[O_LOCKED] = 1;
    bump_nonce(&mut h);
    Ok(Update::header(h))
}

/// `body` = the proposal's code id ‖ code hash. Anyone may send it once the
/// wait is over at block time `now`. Returns the change (the proposal is
/// cleared; the rest of the state is the new code's to read and convert)
/// and the code to switch to.
pub fn upgrade(state: &[u8], body: &[u8], now: u32) -> Result<(Update, Pending), Error> {
    let mut h = header_of(state)?;
    if h[O_LOCKED] != 0 {
        return Err(Error::Locked);
    }
    let p = pending_in(&h).ok_or(Error::NoSuchUpgrade)?;
    if body.len() != 64 || body[..32] != p.code_id || body[32..] != p.code_hash {
        return Err(Error::NoSuchUpgrade);
    }
    if now < p.ready_at {
        return Err(Error::TooEarly);
    }
    clear_upgrade(&mut h);
    Ok((Update::header(h), p))
}

/// A proposed upgrade.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pending {
    /// AVM's selected code id, and the hash of the code itself.
    pub code_id: [u8; 32],
    pub code_hash: [u8; 32],
    /// The earliest block time it can run.
    pub ready_at: u32,
}

fn pending_in(h: &[u8]) -> Option<Pending> {
    let at = u32_at(h, O_UPGRADE_AT);
    (at != 0).then(|| Pending {
        code_id: arr32(h, O_UPGRADE),
        code_hash: arr32(h, O_UPGRADE + 32),
        ready_at: at.saturating_add(UPGRADE_DELAY),
    })
}

/// Reading: the proposed upgrade, if any.
pub fn pending_upgrade(state: &[u8]) -> Result<Option<Pending>, Error> {
    Ok(pending_in(&header_of(state)?))
}

/// Reading: whether upgrades are locked for good.
pub fn locked(state: &[u8]) -> Result<bool, Error> {
    Ok(header_of(state)?[O_LOCKED] != 0)
}

/// Reading: the operation counter committee messages name.
pub fn nonce(state: &[u8]) -> Result<u64, Error> {
    Ok(u64_at(&header_of(state)?, O_NONCE))
}

/// Reading: `KIND_ANDROID` or `KIND_CONTRACT`.
pub fn kind(state: &[u8]) -> Result<u8, Error> {
    Ok(header_of(state)?[O_KIND])
}

fn consumer_in(h: &[u8]) -> Option<Address> {
    let a: Address = h[O_CONSUMER..O_CONSUMER + 64].try_into().unwrap();
    (a != [0; 64]).then_some(a)
}

/// Reading: a contract-bound registry's consumer, once bound.
pub fn consumer(state: &[u8]) -> Result<Option<Address>, Error> {
    Ok(consumer_in(&header_of(state)?))
}

/// A person's link in a contract-bound registry's log. The account isn't
/// stored, only what checks it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Link {
    signal: [u8; 24],
    pub seq: u32,
    /// Block time of the proof.
    pub time: u32,
}

impl Link {
    /// Whether the link is to `account`.
    pub fn is_to(&self, account: &Address) -> bool {
        link_signal(account, self.seq)[..24] == self.signal
    }
}

/// The entry index and link of `nullifier`.
fn find_link(state: &[u8], nullifier: &[u8; 32]) -> Option<(usize, Link)> {
    entries(state)
        .enumerate()
        .find(|(_, (tag, e))| *tag == TAG_LINK && e[..32] == *nullifier)
        .map(|(i, (_, e))| {
            (
                i,
                Link {
                    signal: e[32..56].try_into().unwrap(),
                    seq: u32_at(e, 56),
                    time: u32_at(e, 60),
                },
            )
        })
}

/// Reading: the link of `nullifier`.
pub fn link(state: &[u8], nullifier: &[u8; 32]) -> Result<Option<Link>, Error> {
    header_of(state)?;
    Ok(find_link(state, nullifier).map(|(_, l)| l))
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

/// Reading: an app-bound registry's binding (`app_id`); zero otherwise.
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

//! HUS record store state machine, independent of the AVM SDK so it can be
//! tested natively.
//!
//! One registry's encrypted enrolment records live in a family of record
//! store accounts (**shards**), each holding up to `capacity` fixed-size
//! records. See `docs/decentralised-custody.md`.
//!
//! - The phone **appends** its record directly: anyone may append, but every
//!   record has exactly the registry's record length, so a shard's size is
//!   bounded and an append costs its sender. The contract computes the
//!   record's commitment itself (`SHA-256("HUS-RECORD-v2" ‖ registry ‖
//!   record)`), which the enrolment challenge binds.
//! - The custody committee reads records from state: count, then fixed-size
//!   slots. Nobody contacts a node.
//! - The committee **revokes** a slot with t-of-n signatures; the bytes stay
//!   (the chain can't forget them) but are excluded from matching.
//! - The committee **rotates** to the next epoch's members with t-of-n
//!   signatures of the current ones.
//!
//! Committee keys and signatures are hybrid (`hus-hybrid-sig`): Ed25519 and
//! SLH-DSA-SHA2-128s keys (64 bytes); a signature counts only if both halves
//! verify.
//!
//! Records are opaque here: `scheme (1) ‖ capsule ‖ nonce ‖ body`, encrypted
//! under the registry's threshold key.

#![cfg_attr(not(test), no_std)]
extern crate alloc;

use alloc::vec::Vec;

pub const MAGIC: [u8; 4] = *b"HUSS";
/// 2: hybrid (Ed25519 + SLH-DSA) committee keys; 1 was Ed25519 alone.
pub const VERSION: u8 = 2;
pub const MAX_COMMITTEE: usize = 16;
/// Per slot: state (1: 0 live, 1 revoked) ‖ commitment (32) ‖ record.
pub const SLOT_HEAD: usize = 33;

pub const DOMAIN: &[u8] = b"HUS-RECORD-STORE-v1";
pub const RECORD_DOMAIN: &[u8] = b"HUS-RECORD-v2";

const O_MAGIC: usize = 32;
const O_VERSION: usize = 36;
const O_T: usize = 37;
const O_N: usize = 38;
const O_REGISTRY: usize = 40;
const O_SHARD: usize = 104;
const O_RECORD_LEN: usize = 108;
const O_CAPACITY: usize = 112;
const O_COUNT: usize = 116;
const O_EPOCH: usize = 120;
const O_KEYS: usize = 128;
/// Owner (32, read by the runtime at offset 0) and the fixed fields.
pub const HEADER_LEN: usize = O_KEYS + KEY * MAX_COMMITTEE;

pub use hus_hybrid_sig::{KEY, SIG};

pub type Address = [u8; 64];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidInput,
    BadState,
    WrongLength,
    Full,
    BadSignatures,
    NoSuchSlot,
    AlreadyRevoked,
}

pub trait Env {
    fn ed25519_verify(&self, key: &[u8; 32], sig: &[u8; 64], msg: &[u8]) -> bool;
    /// The SLH-DSA half of a committee signature, hashing with `sha256`.
    fn pq_verify(&self, key: &[u8; 32], sig: &[u8], msg: &[u8]) -> bool {
        hus_hybrid_sig::verify_pq_with(key, sig, msg, |d| self.sha256(d))
    }
    fn sha256(&self, data: &[u8]) -> [u8; 32];
}

/// A state change as byte ranges to overwrite or append (offset, bytes);
/// hosts write them as patches or apply them to a full copy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Update {
    /// The new header (offset 0).
    pub header: Vec<u8>,
    /// `(offset, bytes)` overwrites after the header, sorted, disjoint.
    pub writes: Vec<(usize, Vec<u8>)>,
    /// Bytes appended at the end.
    pub append: Vec<u8>,
}

impl Update {
    pub fn apply(&self, state: &[u8]) -> Vec<u8> {
        let mut s = state.to_vec();
        s[..HEADER_LEN].copy_from_slice(&self.header);
        for (o, b) in &self.writes {
            s[*o..*o + b.len()].copy_from_slice(b);
        }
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

fn put32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}

/// The validated header.
fn header_of(state: &[u8]) -> Result<Vec<u8>, Error> {
    if state.len() < HEADER_LEN
        || state[O_MAGIC..O_MAGIC + 4] != MAGIC
        || state[O_VERSION] != VERSION
    {
        return Err(Error::BadState);
    }
    let slot = SLOT_HEAD + u32_at(state, O_RECORD_LEN) as usize;
    if state.len() != HEADER_LEN + slot * u32_at(state, O_COUNT) as usize {
        return Err(Error::BadState);
    }
    Ok(state[..HEADER_LEN].to_vec())
}

/// Init data: registry (64) ‖ shard (u32) ‖ record length (u32) ‖ capacity
/// (u32) ‖ t (u8) ‖ n (u8) ‖ n × hybrid key (64).
pub fn init(owner: &[u8; 32], data: &[u8]) -> Result<Vec<u8>, Error> {
    if data.len() < 78 {
        return Err(Error::InvalidInput);
    }
    let (t, n) = (data[76] as usize, data[77] as usize);
    let record_len = u32_at(data, 68);
    if n == 0
        || n > MAX_COMMITTEE
        || t == 0
        || t > n
        || data.len() != 78 + KEY * n
        || record_len == 0
        || u32_at(data, 72) == 0
    {
        return Err(Error::InvalidInput);
    }
    if !distinct_keys(&data[78..]) {
        return Err(Error::InvalidInput);
    }
    let mut h = alloc::vec![0u8; HEADER_LEN];
    h[..32].copy_from_slice(owner);
    h[O_MAGIC..O_MAGIC + 4].copy_from_slice(&MAGIC);
    h[O_VERSION] = VERSION;
    h[O_T] = t as u8;
    h[O_N] = n as u8;
    h[O_REGISTRY..O_REGISTRY + 64].copy_from_slice(&data[..64]);
    h[O_SHARD..O_SHARD + 12].copy_from_slice(&data[64..76]);
    h[O_KEYS..O_KEYS + KEY * n].copy_from_slice(&data[78..]);
    Ok(h)
}

pub fn record_commitment(env: &impl Env, registry: &Address, record: &[u8]) -> [u8; 32] {
    let mut m = Vec::with_capacity(RECORD_DOMAIN.len() + 64 + record.len());
    m.extend_from_slice(RECORD_DOMAIN);
    m.extend_from_slice(registry);
    m.extend_from_slice(record);
    env.sha256(&m)
}

/// Append a record (the whole body is the record).
pub fn append(state: &[u8], record: &[u8], env: &impl Env) -> Result<Update, Error> {
    let mut h = header_of(state)?;
    if record.len() != u32_at(&h, O_RECORD_LEN) as usize {
        return Err(Error::WrongLength);
    }
    let count = u32_at(&h, O_COUNT);
    if count >= u32_at(&h, O_CAPACITY) {
        return Err(Error::Full);
    }
    let registry: Address = h[O_REGISTRY..O_REGISTRY + 64].try_into().unwrap();
    let mut slot = Vec::with_capacity(SLOT_HEAD + record.len());
    slot.push(0);
    slot.extend_from_slice(&record_commitment(env, &registry, record));
    slot.extend_from_slice(record);
    put32(&mut h, O_COUNT, count + 1);
    Ok(Update {
        header: h,
        writes: Vec::new(),
        append: slot,
    })
}

/// Distinct, non-zero halves (one private key listed twice, even beside two
/// different keys of the other kind, would count as two signers).
fn distinct_keys(keys: &[u8]) -> bool {
    (0..2).all(|h| {
        let ks: Vec<&[u8]> = keys
            .chunks_exact(KEY)
            .map(|k| &k[32 * h..32 * h + 32])
            .collect();
        !ks.iter().any(|k| k.iter().all(|&b| b == 0))
            && (1..ks.len()).all(|i| !ks[..i].contains(&ks[i]))
    })
}

fn check_signatures(h: &[u8], msg: &[u8], sigs: &[u8], env: &impl Env) -> Result<(), Error> {
    let (t, n) = (h[O_T] as usize, h[O_N] as usize);
    let count = *sigs.first().ok_or(Error::InvalidInput)? as usize;
    if sigs.len() != 1 + (1 + SIG) * count {
        return Err(Error::InvalidInput);
    }
    let mut seen = 0u32;
    for s in sigs[1..].chunks_exact(1 + SIG) {
        let i = s[0] as usize;
        if i >= n || seen & (1 << i) != 0 {
            return Err(Error::BadSignatures);
        }
        let key = &h[O_KEYS + KEY * i..O_KEYS + KEY * i + KEY];
        let (es, ps) = s[1..].split_at(64);
        if !env.ed25519_verify(key[..32].try_into().unwrap(), es.try_into().unwrap(), msg)
            || !env.pq_verify(key[32..].try_into().unwrap(), ps, msg)
        {
            return Err(Error::BadSignatures);
        }
        seen |= 1 << i;
    }
    if (seen.count_ones() as usize) < t {
        return Err(Error::BadSignatures);
    }
    Ok(())
}

/// What the committee signs to revoke `slot` of the store at `me`.
pub fn revoke_message(me: &Address, slot: u32) -> Vec<u8> {
    let mut m = Vec::with_capacity(DOMAIN.len() + 7 + 64 + 4);
    m.extend_from_slice(DOMAIN);
    m.extend_from_slice(b"/revoke");
    m.extend_from_slice(me);
    m.extend_from_slice(&slot.to_le_bytes());
    m
}

/// Body: slot (u32) ‖ signatures.
pub fn revoke(state: &[u8], me: &Address, body: &[u8], env: &impl Env) -> Result<Update, Error> {
    let h = header_of(state)?;
    let slot = u32_at(body.get(..4).ok_or(Error::InvalidInput)?, 0);
    check_signatures(&h, &revoke_message(me, slot), &body[4..], env)?;
    if slot >= u32_at(&h, O_COUNT) {
        return Err(Error::NoSuchSlot);
    }
    let at = HEADER_LEN + slot as usize * (SLOT_HEAD + u32_at(&h, O_RECORD_LEN) as usize);
    if state[at] != 0 {
        return Err(Error::AlreadyRevoked);
    }
    Ok(Update {
        header: h,
        writes: alloc::vec![(at, alloc::vec![1u8])],
        append: Vec::new(),
    })
}

/// What the current committee signs to hand over to `keys` with threshold
/// `t` at `epoch` (which must exceed the current one).
pub fn rotate_message(me: &Address, epoch: u64, t: u8, keys: &[[u8; KEY]]) -> Vec<u8> {
    let mut m = Vec::with_capacity(DOMAIN.len() + 7 + 64 + 10 + KEY * keys.len());
    m.extend_from_slice(DOMAIN);
    m.extend_from_slice(b"/rotate");
    m.extend_from_slice(me);
    m.extend_from_slice(&epoch.to_le_bytes());
    m.push(t);
    m.push(keys.len() as u8);
    for k in keys {
        m.extend_from_slice(k);
    }
    m
}

/// Body: epoch (u64) ‖ t (u8) ‖ n (u8) ‖ n × key ‖ signatures of the current
/// committee.
pub fn rotate(state: &[u8], me: &Address, body: &[u8], env: &impl Env) -> Result<Update, Error> {
    let mut h = header_of(state)?;
    if body.len() < 10 {
        return Err(Error::InvalidInput);
    }
    let epoch = u64_at(body, 0);
    let (t, n) = (body[8] as usize, body[9] as usize);
    if n == 0
        || n > MAX_COMMITTEE
        || t == 0
        || t > n
        || body.len() < 10 + KEY * n
        || !distinct_keys(&body[10..10 + KEY * n])
    {
        return Err(Error::InvalidInput);
    }
    let keys: Vec<[u8; KEY]> = body[10..10 + KEY * n]
        .chunks_exact(KEY)
        .map(|k| k.try_into().unwrap())
        .collect();
    if epoch <= u64_at(&h, O_EPOCH) {
        return Err(Error::BadSignatures);
    }
    check_signatures(
        &h,
        &rotate_message(me, epoch, t as u8, &keys),
        &body[10 + KEY * n..],
        env,
    )?;
    h[O_T] = t as u8;
    h[O_N] = n as u8;
    h[O_EPOCH..O_EPOCH + 8].copy_from_slice(&epoch.to_le_bytes());
    h[O_KEYS..O_KEYS + KEY * MAX_COMMITTEE].fill(0);
    h[O_KEYS..O_KEYS + KEY * n].copy_from_slice(&body[10..10 + KEY * n]);
    Ok(Update {
        header: h,
        writes: Vec::new(),
        append: Vec::new(),
    })
}

/// Reading: the number of records.
pub fn count(state: &[u8]) -> Result<u32, Error> {
    header_of(state).map(|h| u32_at(&h, O_COUNT))
}

/// Reading: slot `i` as (revoked, commitment, record).
pub fn slot(state: &[u8], i: u32) -> Result<(bool, [u8; 32], &[u8]), Error> {
    let h = header_of(state)?;
    if i >= u32_at(&h, O_COUNT) {
        return Err(Error::NoSuchSlot);
    }
    let len = u32_at(&h, O_RECORD_LEN) as usize;
    let at = HEADER_LEN + i as usize * (SLOT_HEAD + len);
    Ok((
        state[at] != 0,
        state[at + 1..at + 33].try_into().unwrap(),
        &state[at + 33..at + 33 + len],
    ))
}

/// The largest capacity whose full state, plus one appended record's
/// message, stays under `limit` bytes (the account data or input envelope
/// cap), leaving `overhead` for the envelope.
pub fn capacity_for(record_len: usize, limit: usize, overhead: usize) -> usize {
    (limit - HEADER_LEN - record_len - overhead) / (SLOT_HEAD + record_len)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hus_hybrid_sig::Signer as SigningKey;
    use sha2::Digest;

    struct Host;
    impl Env for Host {
        fn ed25519_verify(&self, key: &[u8; 32], sig: &[u8; 64], msg: &[u8]) -> bool {
            ed25519_dalek::VerifyingKey::from_bytes(key)
                .and_then(|k| k.verify_strict(msg, &ed25519_dalek::Signature::from_bytes(sig)))
                .is_ok()
        }
        fn sha256(&self, data: &[u8]) -> [u8; 32] {
            sha2::Sha256::digest(data).into()
        }
    }

    const ME: Address = [7u8; 64];
    const REG: Address = [9u8; 64];

    fn keys(seed: u8) -> Vec<SigningKey> {
        (0..3u8)
            .map(|i| SigningKey::from_secret(&[seed + i; 32]))
            .collect()
    }

    fn sigs(keys: &[SigningKey], who: &[u8], msg: &[u8]) -> Vec<u8> {
        let mut s = vec![who.len() as u8];
        for &i in who {
            s.push(i);
            s.extend(keys[i as usize].sign(msg));
        }
        s
    }

    fn fresh(record_len: u32, capacity: u32) -> (Vec<u8>, Vec<SigningKey>) {
        let k = keys(0x60);
        let mut d = REG.to_vec();
        d.extend(0u32.to_le_bytes());
        d.extend(record_len.to_le_bytes());
        d.extend(capacity.to_le_bytes());
        d.extend([2u8, 3]);
        for key in &k {
            d.extend_from_slice(&key.public());
        }
        (init(&[1; 32], &d).unwrap(), k)
    }

    #[test]
    fn a_committee_cannot_list_one_key_twice() {
        let k = keys(0x60);
        let mut d = REG.to_vec();
        d.extend(0u32.to_le_bytes());
        d.extend(100u32.to_le_bytes());
        d.extend(3u32.to_le_bytes());
        d.extend([2u8, 3]);
        for key in [&k[0], &k[0], &k[2]] {
            d.extend_from_slice(&key.public());
        }
        assert_eq!(init(&[1; 32], &d), Err(Error::InvalidInput));
    }

    #[test]
    fn append_until_full_and_read_back() {
        let (mut s, _) = fresh(100, 3);
        for i in 0..3u8 {
            s = append(&s, &[i; 100], &Host).unwrap().apply(&s);
        }
        assert_eq!(count(&s), Ok(3));
        assert_eq!(append(&s, &[9; 100], &Host), Err(Error::Full));
        let (revoked, c, rec) = slot(&s, 1).unwrap();
        assert!(!revoked);
        assert_eq!(rec, &[1u8; 100][..]);
        assert_eq!(c, record_commitment(&Host, &REG, &[1; 100]));
        assert_eq!(slot(&s, 3), Err(Error::NoSuchSlot));
    }

    #[test]
    fn wrong_length_is_refused() {
        let (s, _) = fresh(100, 3);
        assert_eq!(append(&s, &[0; 99], &Host), Err(Error::WrongLength));
        assert_eq!(append(&s, &[0; 101], &Host), Err(Error::WrongLength));
    }

    #[test]
    fn revoke_needs_t_signatures_and_happens_once() {
        let (mut s, k) = fresh(50, 4);
        for i in 0..2u8 {
            s = append(&s, &[i; 50], &Host).unwrap().apply(&s);
        }
        let msg = revoke_message(&ME, 1);
        let body = |who: &[u8]| {
            let mut b = 1u32.to_le_bytes().to_vec();
            b.extend(sigs(&k, who, &msg));
            b
        };
        assert_eq!(
            revoke(&s, &ME, &body(&[0]), &Host),
            Err(Error::BadSignatures)
        );
        assert_eq!(
            revoke(&s, &ME, &body(&[0, 0]), &Host),
            Err(Error::BadSignatures)
        );
        assert_eq!(
            revoke(&s, &[8; 64], &body(&[0, 2]), &Host),
            Err(Error::BadSignatures),
            "another store"
        );
        let u = revoke(&s, &ME, &body(&[0, 2]), &Host).unwrap();
        assert_eq!(u.writes.len(), 1);
        s = u.apply(&s);
        assert!(slot(&s, 1).unwrap().0);
        assert!(!slot(&s, 0).unwrap().0);
        assert_eq!(
            revoke(&s, &ME, &body(&[0, 2]), &Host),
            Err(Error::AlreadyRevoked)
        );
        // A slot past the end.
        let mut b = 5u32.to_le_bytes().to_vec();
        b.extend(sigs(&k, &[0, 1], &revoke_message(&ME, 5)));
        assert_eq!(revoke(&s, &ME, &b, &Host), Err(Error::NoSuchSlot));
    }

    #[test]
    fn rotation_hands_over_to_the_next_epoch_only() {
        let (s, old) = fresh(10, 2);
        let new = keys(0x70);
        let new_keys: Vec<[u8; KEY]> = new.iter().map(|k| k.public()).collect();
        let body = |epoch: u64, signers: &[SigningKey], who: &[u8]| {
            let mut b = epoch.to_le_bytes().to_vec();
            b.extend([2u8, 3]);
            for k in &new_keys {
                b.extend_from_slice(k);
            }
            b.extend(sigs(
                signers,
                who,
                &rotate_message(&ME, epoch, 2, &new_keys),
            ));
            b
        };
        assert_eq!(
            rotate(&s, &ME, &body(1, &new, &[0, 1]), &Host),
            Err(Error::BadSignatures),
            "new keys can't self-appoint"
        );
        let s2 = rotate(&s, &ME, &body(1, &old, &[0, 1]), &Host)
            .unwrap()
            .apply(&s);
        assert_eq!(
            rotate(&s2, &ME, &body(1, &new, &[0, 1]), &Host),
            Err(Error::BadSignatures),
            "same epoch again"
        );
        // The new committee now revokes; the old one can't.
        let s3 = append(&s2, &[1; 10], &Host).unwrap().apply(&s2);
        let mut b = 0u32.to_le_bytes().to_vec();
        b.extend(sigs(&old, &[0, 1], &revoke_message(&ME, 0)));
        assert_eq!(revoke(&s3, &ME, &b, &Host), Err(Error::BadSignatures));
        let mut b = 0u32.to_le_bytes().to_vec();
        b.extend(sigs(&new, &[1, 2], &revoke_message(&ME, 0)));
        assert!(revoke(&s3, &ME, &b, &Host).is_ok());
    }

    #[test]
    fn capacity_at_the_one_mib_limit() {
        // A version-3 record: 1 + 12 + 96 (capsule) + 24,576 bytes.
        let len = 24_685;
        let cap = capacity_for(len, 1 << 20, 4096);
        assert_eq!(cap, 41);
        // A full shard plus the message appending to it fit the 1 MiB input cap.
        assert!(HEADER_LEN + cap * (SLOT_HEAD + len) + len + 4096 <= 1 << 20);
        assert_eq!(capacity_for(len, 4 << 20, 4096), 168);
    }
}

//! An example consumer of a contract-bound HUS registry: a coin that each
//! verified person can claim once a day. Copy the parts you need; any coin,
//! vote or airdrop can use the same interface.
//!
//! The whole integration is [`verified`]:
//!
//! 1. it accepts a notice only when the message's sender is the HUS registry
//!    named at init. No app, user or operator can send one;
//! 2. it keys everything a person may do only once by the **nullifier**, the
//!    person's anonymous id in that registry, and never by the account. More
//!    wallets, phones or apps don't give a person a second allowance;
//! 3. it keeps the highest sequence and ignores older or repeated notices
//!    (messages can arrive twice or out of order);
//! 4. it stops trusting a link that is older than [`MAX_AGE`], so someone the
//!    registry has since revoked drops out: they can't renew.
//!
//! [`claim`] then pays only accounts with a fresh record. Holding or sending
//! the coin needs no HUS at all.
//!
//! State: owner key slot (32, zero) ‖ magic (4) ‖ registry (64) ‖ records of
//! [`RECORD`] bytes.
#![cfg_attr(not(test), no_std)]
extern crate alloc;

use alloc::vec::Vec;

pub const MAGIC: [u8; 4] = *b"HUSC";
pub const HEADER: usize = 32 + 4 + 64;
/// nullifier (32) ‖ account (64) ‖ sequence (u32) ‖ verified at (u32) ‖ last
/// claim (u32) ‖ claimed so far (u64).
pub const RECORD: usize = 32 + 64 + 4 + 4 + 4 + 8;

/// The notice a registry sends to `hus.verified`: version (1) ‖ nullifier
/// (32) ‖ account (64) ‖ sequence (u32 LE) ‖ block time of the proof (u32 LE).
pub const NOTICE: usize = 105;
pub const NOTICE_VERSION: u8 = 1;

/// A person proves again at least this often to keep claiming.
pub const MAX_AGE: u32 = 90 * 86_400;
pub const DAY: u32 = 86_400;
pub const REWARD: u64 = 100;

pub type Address = [u8; 64];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidInput,
    BadState,
    /// `hus.verified` from anyone but the HUS registry.
    NotHus,
    /// Not newer than what the record already holds.
    OldNotice,
    /// Another person's record already uses this account.
    AccountTaken,
    /// The account belongs to no verified person.
    NotVerified,
    /// The person must prove again in the HUS app.
    Expired,
    /// This person already claimed within the day.
    AlreadyClaimed,
}

/// One person's record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Record {
    pub nullifier: [u8; 32],
    pub account: Address,
    pub seq: u32,
    pub verified_at: u32,
    pub last_claim: u32,
    pub claimed: u64,
}

fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}

impl Record {
    fn read(b: &[u8]) -> Record {
        Record {
            nullifier: b[..32].try_into().unwrap(),
            account: b[32..96].try_into().unwrap(),
            seq: u32_at(b, 96),
            verified_at: u32_at(b, 100),
            last_claim: u32_at(b, 104),
            claimed: u64::from_le_bytes(b[108..116].try_into().unwrap()),
        }
    }

    fn bytes(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(RECORD);
        b.extend_from_slice(&self.nullifier);
        b.extend_from_slice(&self.account);
        b.extend_from_slice(&self.seq.to_le_bytes());
        b.extend_from_slice(&self.verified_at.to_le_bytes());
        b.extend_from_slice(&self.last_claim.to_le_bytes());
        b.extend_from_slice(&self.claimed.to_le_bytes());
        b
    }
}

fn registry_of(state: &[u8]) -> Result<Address, Error> {
    if state.len() < HEADER
        || state[32..36] != MAGIC
        || !(state.len() - HEADER).is_multiple_of(RECORD)
    {
        return Err(Error::BadState);
    }
    Ok(state[36..HEADER].try_into().unwrap())
}

/// Reading: every record.
pub fn records(state: &[u8]) -> Result<Vec<Record>, Error> {
    registry_of(state)?;
    Ok(state[HEADER..]
        .chunks_exact(RECORD)
        .map(Record::read)
        .collect())
}

/// `data` = the HUS registry's address (64), fixed for good.
pub fn init(data: &[u8]) -> Result<Vec<u8>, Error> {
    if data.len() != 64 || data == [0; 64] {
        return Err(Error::InvalidInput);
    }
    let mut s = alloc::vec![0u8; 32];
    s.extend_from_slice(&MAGIC);
    s.extend_from_slice(data);
    Ok(s)
}

fn put(state: &[u8], at: Option<usize>, r: &Record) -> Vec<u8> {
    let mut s = state.to_vec();
    match at {
        Some(i) => s[HEADER + RECORD * i..HEADER + RECORD * (i + 1)].copy_from_slice(&r.bytes()),
        None => s.extend(r.bytes()),
    }
    s
}

/// `hus.verified`: the new state. `from` is the message's sender.
pub fn verified(state: &[u8], from: Option<&Address>, notice: &[u8]) -> Result<Vec<u8>, Error> {
    if from != Some(&registry_of(state)?) {
        return Err(Error::NotHus);
    }
    if notice.len() != NOTICE || notice[0] != NOTICE_VERSION {
        return Err(Error::InvalidInput);
    }
    let nullifier: [u8; 32] = notice[1..33].try_into().unwrap();
    let account: Address = notice[33..97].try_into().unwrap();
    let (seq, time) = (u32_at(notice, 97), u32_at(notice, 101));
    let all = records(state)?;
    if all
        .iter()
        .any(|r| r.account == account && r.nullifier != nullifier)
    {
        return Err(Error::AccountTaken);
    }
    let at = all.iter().position(|r| r.nullifier == nullifier);
    let r = match at.map(|i| all[i]) {
        Some(old) if old.seq >= seq => return Err(Error::OldNotice),
        // The same person on a new account: what they claimed stays with them.
        Some(old) => Record {
            account,
            seq,
            verified_at: time,
            ..old
        },
        None => Record {
            nullifier,
            account,
            seq,
            verified_at: time,
            last_claim: 0,
            claimed: 0,
        },
    };
    Ok(put(state, at, &r))
}

/// `coin.claim`: the account sending the message claims its person's daily
/// reward.
pub fn claim(state: &[u8], from: Option<&Address>, now: u32) -> Result<Vec<u8>, Error> {
    let all = records(state)?;
    let from = from.ok_or(Error::NotVerified)?;
    let i = all
        .iter()
        .position(|r| r.account == *from)
        .ok_or(Error::NotVerified)?;
    let mut r = all[i];
    if now.saturating_sub(r.verified_at) > MAX_AGE {
        return Err(Error::Expired);
    }
    if r.last_claim != 0 && now < r.last_claim.saturating_add(DAY) {
        return Err(Error::AlreadyClaimed);
    }
    r.last_claim = now;
    r.claimed = r.claimed.saturating_add(REWARD);
    Ok(put(state, Some(i), &r))
}

#[cfg(test)]
mod tests {
    use super::*;

    const HUS: Address = [9; 64];
    const A: Address = [1; 64];
    const B: Address = [2; 64];
    const T: u32 = 1_800_000_000;

    /// The registry's own encoder, so the two can't drift apart.
    fn notice(person: u8, account: Address, seq: u32, time: u32) -> Vec<u8> {
        hus_registry_core::Notice {
            nullifier: [person; 32],
            account,
            seq,
            time,
        }
        .to_bytes()
        .to_vec()
    }

    #[test]
    fn only_the_hus_registry_can_verify_anyone() {
        let s = init(&HUS).unwrap();
        for from in [Some(&A), Some(&[0; 64]), None] {
            assert_eq!(verified(&s, from, &notice(7, A, 1, T)), Err(Error::NotHus));
        }
        assert_eq!(claim(&s, Some(&A), T), Err(Error::NotVerified));
        let s = verified(&s, Some(&HUS), &notice(7, A, 1, T)).unwrap();
        assert!(claim(&s, Some(&A), T).is_ok());
        assert_eq!(claim(&s, Some(&B), T), Err(Error::NotVerified));
        assert_eq!(claim(&s, None, T), Err(Error::NotVerified));
    }

    #[test]
    fn a_person_has_one_allowance_whatever_account_they_use() {
        let s = init(&HUS).unwrap();
        let s = verified(&s, Some(&HUS), &notice(7, A, 1, T)).unwrap();
        let s = claim(&s, Some(&A), T).unwrap();
        // Moving to another account doesn't reset the day, or the total.
        let s = verified(&s, Some(&HUS), &notice(7, B, 2, T + 10)).unwrap();
        assert_eq!(claim(&s, Some(&A), T + 20), Err(Error::NotVerified));
        assert_eq!(claim(&s, Some(&B), T + 20), Err(Error::AlreadyClaimed));
        let s = claim(&s, Some(&B), T + DAY).unwrap();
        let r = records(&s).unwrap();
        assert_eq!((r.len(), r[0].claimed), (1, 2 * REWARD));
        // Late or repeated notices change nothing.
        for seq in [1, 2] {
            assert_eq!(
                verified(&s, Some(&HUS), &notice(7, A, seq, T)),
                Err(Error::OldNotice)
            );
        }
        // Another person can't share the account.
        assert_eq!(
            verified(&s, Some(&HUS), &notice(8, B, 1, T)),
            Err(Error::AccountTaken)
        );
    }

    #[test]
    fn a_link_must_be_renewed() {
        let s = init(&HUS).unwrap();
        let s = verified(&s, Some(&HUS), &notice(7, A, 1, T)).unwrap();
        assert!(claim(&s, Some(&A), T + MAX_AGE).is_ok());
        let late = T + MAX_AGE + 1;
        assert_eq!(claim(&s, Some(&A), late), Err(Error::Expired));
        let s = verified(&s, Some(&HUS), &notice(7, A, 2, late)).unwrap();
        assert!(claim(&s, Some(&A), late).is_ok());
    }

    #[test]
    fn malformed_input_is_refused() {
        assert_eq!(init(&[1; 63]), Err(Error::InvalidInput));
        assert_eq!(init(&[0; 64]), Err(Error::InvalidInput));
        let s = init(&HUS).unwrap();
        let mut n = notice(7, A, 1, T);
        n[0] = 2;
        assert_eq!(verified(&s, Some(&HUS), &n), Err(Error::InvalidInput));
        n.pop();
        assert_eq!(verified(&s, Some(&HUS), &n), Err(Error::InvalidInput));
        assert_eq!(claim(&s[..50], Some(&A), T), Err(Error::BadState));
    }
}

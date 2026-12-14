//! A person's biometric record as it leaves the phone: secret-shared, one
//! share per matching operator, and bound by commitments to the capture
//! session and to the person's credential.
//!
//! ```text
//! template          = canonical bytes of PersonCodes, fixed length (TEMPLATE_LEN)
//! share_1..share_k  = XOR secret sharing of the template (any k − 1 look random)
//! c_i               = SHA-256(SHARE_DOMAIN ‖ i ‖ salt_i ‖ share_i)
//! record_commitment = SHA-256(RECORD_DOMAIN ‖ k ‖ c_1 ‖ … ‖ c_k)
//! challenge         = SHA-256(CHALLENGE_DOMAIN ‖ registry ‖ session_nonce
//!                             ‖ identity_commitment ‖ record_commitment)
//! ```
//!
//! One scan can enrol the person in up to 8 apps. Their challenges are
//! shuffled among random filler ([`session_slots`]); the agent signs each
//! slot separately and the phone attests each with a fresh hardware key. The
//! agent learns neither which apps nor how many, and the operators of one
//! app see nothing that also appears in another app's enrolment. The capture
//! that passed liveness, the shares the operators compare and the credential
//! entering the registry stay tied together: none can be swapped for
//! another. Each operator checks that its share opens `c_i` and that the
//! commitments give `record_commitment` ([`OperatorBundle::check`]) before
//! matching, and signs the registry enrolment of (identity commitment,
//! record commitment) only if every check passed and no one matched.
//!
//! Raw images never leave the phone; this record does, but only as shares:
//! one operator, or any k − 1 together, learn nothing about the template.

use alloc::vec::Vec;
use sha2::{Digest, Sha256};

use crate::person::{PersonCodes, Slot};

pub const TEMPLATE_VERSION: u8 = 2;
pub const SHARE_DOMAIN: &[u8] = b"HUS-RECORD-SHARE-v1";
pub const RECORD_DOMAIN: &[u8] = b"HUS-RECORD-v1";
pub const CHALLENGE_DOMAIN: &[u8] = b"HUS-ENROL-CHALLENGE-v1";
/// Operators a record may be shared across.
pub const MAX_OPERATORS: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordError {
    /// Fewer than 2 or more than [`MAX_OPERATORS`] operators.
    OperatorCount,
    /// A share doesn't open its commitment, or the commitments don't give
    /// the record commitment.
    Mismatch,
    /// Shares of different lengths, a missing index, or an index out of range.
    Malformed,
    /// A record too long for [`TEMPLATE_LEN`] (codes larger than the defaults).
    TooLong,
}

/// Bytes of every template. Large enough for both irises and all ten
/// fingers at the default code sizes (8,837 bytes); shorter records are
/// zero-padded, so a share's length doesn't tell an operator which parts a
/// person lacks.
pub const TEMPLATE_LEN: usize = 9216;

const SLOT_SKIPPED: u8 = 0;
const SLOT_MISSING: u8 = 1;
const SLOT_CODE: u8 = 2;

/// The canonical template: version, then 12 slots (left iris, right iris,
/// the ten fingers in [`Finger::ALL`](crate::person::Finger::ALL) order),
/// each a tag (0 skipped, 1 missing, 2 code) and for a code a u32 LE length
/// and the code in its own byte format; then zeros up to [`TEMPLATE_LEN`].
pub fn template_bytes(p: &PersonCodes) -> Result<Vec<u8>, RecordError> {
    fn slot<T>(out: &mut Vec<u8>, s: &Slot<T>, bytes: impl Fn(&T) -> Vec<u8>) {
        match s {
            Slot::Skipped => out.push(SLOT_SKIPPED),
            Slot::Missing => out.push(SLOT_MISSING),
            Slot::Code(c) => {
                let b = bytes(c);
                out.push(SLOT_CODE);
                out.extend_from_slice(&(b.len() as u32).to_le_bytes());
                out.extend_from_slice(&b);
            }
        }
    }
    let mut out = alloc::vec![TEMPLATE_VERSION];
    for s in &p.irises {
        slot(&mut out, s, |c| c.to_bytes());
    }
    for s in &p.fingers {
        slot(&mut out, s, |c| c.to_bytes());
    }
    if out.len() > TEMPLATE_LEN {
        return Err(RecordError::TooLong);
    }
    out.resize(TEMPLATE_LEN, 0);
    Ok(out)
}

/// Decode a template made by [`template_bytes`].
pub fn parse_template(b: &[u8]) -> Result<PersonCodes, RecordError> {
    use crate::fingerprint::FingerCode;
    use crate::iris::IrisCode;
    if b.len() != TEMPLATE_LEN || b[0] != TEMPLATE_VERSION {
        return Err(RecordError::Malformed);
    }
    let mut rest = &b[1..];
    fn next<'a, T>(
        rest: &mut &'a [u8],
        parse: impl Fn(&[u8]) -> Option<T>,
    ) -> Result<Slot<T>, RecordError> {
        let (&tag, tail) = rest.split_first().ok_or(RecordError::Malformed)?;
        *rest = tail;
        match tag {
            SLOT_SKIPPED => Ok(Slot::Skipped),
            SLOT_MISSING => Ok(Slot::Missing),
            SLOT_CODE => {
                let len = u32::from_le_bytes(
                    rest.get(..4)
                        .ok_or(RecordError::Malformed)?
                        .try_into()
                        .unwrap(),
                ) as usize;
                let part = rest.get(4..4 + len).ok_or(RecordError::Malformed)?;
                *rest = &rest[4 + len..];
                parse(part).map(Slot::Code).ok_or(RecordError::Malformed)
            }
            _ => Err(RecordError::Malformed),
        }
    }
    let iris = |b: &[u8]| IrisCode::from_bytes(b).ok();
    let finger = |b: &[u8]| FingerCode::from_bytes(b).ok();
    let irises = [next(&mut rest, iris)?, next(&mut rest, iris)?];
    let mut fingers: [Slot<FingerCode>; 10] = core::array::from_fn(|_| Slot::Skipped);
    for f in fingers.iter_mut() {
        *f = next(&mut rest, finger)?;
    }
    if rest.iter().any(|&x| x != 0) {
        return Err(RecordError::Malformed);
    }
    Ok(PersonCodes { irises, fingers })
}

/// One operator's share.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Share {
    /// 1-based operator index.
    pub index: u8,
    pub salt: [u8; 32],
    pub bytes: Vec<u8>,
}

pub fn share_commitment(s: &Share) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(SHARE_DOMAIN);
    h.update([s.index]);
    h.update(s.salt);
    h.update((s.bytes.len() as u32).to_le_bytes());
    h.update(&s.bytes);
    h.finalize().into()
}

pub fn record_commitment(share_commitments: &[[u8; 32]]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(RECORD_DOMAIN);
    h.update([share_commitments.len() as u8]);
    for c in share_commitments {
        h.update(c);
    }
    h.finalize().into()
}

/// What the phone's attestation and the agent's signature must carry.
/// `registry` is the registry's address (dapp id ‖ account id); the
/// committee issues `session_nonce` for this enrolment only.
pub fn enrollment_challenge(
    registry: &[u8; 64],
    session_nonce: &[u8; 32],
    identity_commitment: &[u8; 32],
    record_commitment: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(CHALLENGE_DOMAIN);
    h.update(registry);
    h.update(session_nonce);
    h.update(identity_commitment);
    h.update(record_commitment);
    h.finalize().into()
}

/// Enrolment challenges one scan session covers (unused slots hold random
/// filler).
pub const SESSION_SLOTS: usize = 8;

/// The slots of a scan session: the real enrolment challenges at random
/// positions, every other slot random. Fails with more than
/// [`SESSION_SLOTS`] challenges.
///
/// The agent signs every slot separately
/// ([`agent_statement`](crate::assurance::agent_statement)), and the phone
/// attests every slot with a fresh hardware key, so the agent sees 8
/// random-looking values and learns neither which apps nor how many, while
/// the operators of one app receive signatures over their own challenge
/// only. No signed value is shared between two apps' enrolments, so
/// operators of different apps have nothing in common to link a person by.
pub fn session_slots(
    challenges: &[[u8; 32]],
    rng: &mut impl rand::RngCore,
) -> Result<[[u8; 32]; SESSION_SLOTS], RecordError> {
    if challenges.len() > SESSION_SLOTS {
        return Err(RecordError::Malformed);
    }
    let mut slots = [[0u8; 32]; SESSION_SLOTS];
    for s in slots.iter_mut() {
        rng.fill_bytes(s);
    }
    // Fisher–Yates over slot positions; the first challenges.len() positions
    // get the real challenges.
    let mut order: [usize; SESSION_SLOTS] = core::array::from_fn(|i| i);
    for i in (1..SESSION_SLOTS).rev() {
        let j = (rng.next_u32() as usize) % (i + 1);
        order.swap(i, j);
    }
    for (c, &pos) in challenges.iter().zip(&order) {
        slots[pos] = *c;
    }
    Ok(slots)
}

/// Everything one operator receives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperatorBundle {
    pub share: Share,
    /// c_1..c_k, for every operator.
    pub commitments: Vec<[u8; 32]>,
    pub record_commitment: [u8; 32],
}

impl OperatorBundle {
    /// The operator's checks before it matches: its share opens its
    /// commitment, and the commitments give the record commitment.
    pub fn check(&self) -> Result<(), RecordError> {
        let i = self.share.index as usize;
        if i == 0 || i > self.commitments.len() {
            return Err(RecordError::Malformed);
        }
        if share_commitment(&self.share) != self.commitments[i - 1]
            || record_commitment(&self.commitments) != self.record_commitment
        {
            return Err(RecordError::Mismatch);
        }
        Ok(())
    }
}

/// A record split for `operators` operators: their bundles (index i at
/// position i − 1) and the record commitment.
pub struct SharedRecord {
    pub bundles: Vec<OperatorBundle>,
    pub record_commitment: [u8; 32],
}

/// XOR-share `template` for `operators` operators. `rng` must be a
/// cryptographic RNG: every share but the last, and every salt, comes from it.
pub fn share_template(
    template: &[u8],
    operators: usize,
    rng: &mut impl rand::RngCore,
) -> Result<SharedRecord, RecordError> {
    if !(2..=MAX_OPERATORS).contains(&operators) {
        return Err(RecordError::OperatorCount);
    }
    let mut last = template.to_vec();
    let mut shares = Vec::with_capacity(operators);
    for i in 1..operators {
        let mut bytes = alloc::vec![0u8; template.len()];
        rng.fill_bytes(&mut bytes);
        for (l, b) in last.iter_mut().zip(&bytes) {
            *l ^= b;
        }
        let mut salt = [0u8; 32];
        rng.fill_bytes(&mut salt);
        shares.push(Share {
            index: i as u8,
            salt,
            bytes,
        });
    }
    let mut salt = [0u8; 32];
    rng.fill_bytes(&mut salt);
    shares.push(Share {
        index: operators as u8,
        salt,
        bytes: last,
    });
    let commitments: Vec<[u8; 32]> = shares.iter().map(share_commitment).collect();
    let record = record_commitment(&commitments);
    let bundles = shares
        .into_iter()
        .map(|share| OperatorBundle {
            share,
            commitments: commitments.clone(),
            record_commitment: record,
        })
        .collect();
    Ok(SharedRecord {
        bundles,
        record_commitment: record,
    })
}

/// XOR of all shares (indices 1..=k, each once): the template.
pub fn reconstruct(shares: &[Share]) -> Result<Vec<u8>, RecordError> {
    let k = shares.len();
    if !(2..=MAX_OPERATORS).contains(&k) {
        return Err(RecordError::OperatorCount);
    }
    let len = shares[0].bytes.len();
    let mut seen = 0u32;
    let mut out = alloc::vec![0u8; len];
    for s in shares {
        let i = s.index as usize;
        if i == 0 || i > k || seen & (1 << i) != 0 || s.bytes.len() != len {
            return Err(RecordError::Malformed);
        }
        seen |= 1 << i;
        for (o, b) in out.iter_mut().zip(&s.bytes) {
            *o ^= b;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;

    fn template() -> Vec<u8> {
        (0..3000u32).map(|i| (i * 31 % 251) as u8).collect()
    }

    #[test]
    fn shares_reconstruct_and_each_operator_check_passes() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(1);
        let t = template();
        let r = share_template(&t, 3, &mut rng).unwrap();
        assert_eq!(r.bundles.len(), 3);
        for b in &r.bundles {
            b.check().unwrap();
            assert_eq!(b.record_commitment, r.record_commitment);
        }
        let shares: Vec<Share> = r.bundles.iter().map(|b| b.share.clone()).collect();
        assert_eq!(reconstruct(&shares).unwrap(), t);
        // Missing one share, the XOR is not the template.
        assert_ne!(reconstruct(&shares[..2]).unwrap(), t);
    }

    #[test]
    fn a_changed_share_or_commitment_is_caught() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(2);
        let r = share_template(&template(), 3, &mut rng).unwrap();
        let mut b = r.bundles[1].clone();
        b.share.bytes[10] ^= 1;
        assert_eq!(b.check(), Err(RecordError::Mismatch));
        let mut b = r.bundles[0].clone();
        b.commitments[2][0] ^= 1; // another operator's commitment altered
        assert_eq!(b.check(), Err(RecordError::Mismatch));
        let mut b = r.bundles[2].clone();
        b.share.index = 9;
        assert_eq!(b.check(), Err(RecordError::Malformed));
    }

    #[test]
    fn the_same_template_shares_differently_each_time() {
        let t = template();
        let a = share_template(&t, 3, &mut rand::rngs::StdRng::seed_from_u64(3)).unwrap();
        let b = share_template(&t, 3, &mut rand::rngs::StdRng::seed_from_u64(4)).unwrap();
        assert_ne!(a.record_commitment, b.record_commitment);
        assert_ne!(a.bundles[0].share.bytes, b.bundles[0].share.bytes);
        // A single share is not the template, and doesn't correlate with it.
        let s = &a.bundles[0].share.bytes;
        let same = s.iter().zip(&t).filter(|(x, y)| x == y).count();
        assert!(same < t.len() / 50, "{same} of {} bytes equal", t.len());
    }

    #[test]
    fn the_challenge_binds_every_part() {
        let base = enrollment_challenge(&[1; 64], &[2; 32], &[3; 32], &[4; 32]);
        assert_ne!(
            base,
            enrollment_challenge(&[9; 64], &[2; 32], &[3; 32], &[4; 32])
        );
        assert_ne!(
            base,
            enrollment_challenge(&[1; 64], &[9; 32], &[3; 32], &[4; 32])
        );
        assert_ne!(
            base,
            enrollment_challenge(&[1; 64], &[2; 32], &[9; 32], &[4; 32])
        );
        assert_ne!(
            base,
            enrollment_challenge(&[1; 64], &[2; 32], &[3; 32], &[9; 32])
        );
    }

    #[test]
    fn a_session_hides_the_apps_and_shares_nothing_between_them() {
        use crate::assurance::agent_statement;
        let mut rng = rand::rngs::StdRng::seed_from_u64(6);
        let a = enrollment_challenge(&[1; 64], &[2; 32], &[3; 32], &[4; 32]);
        let b = enrollment_challenge(&[5; 64], &[6; 32], &[7; 32], &[8; 32]);
        let slots = session_slots(&[a, b], &mut rng).unwrap();
        assert!(slots.contains(&a) && slots.contains(&b));
        // Each app's operators get a statement over their own challenge.
        assert_ne!(agent_statement(&a), agent_statement(&b));
        // Positions are shuffled and the filler differs each session.
        let again = session_slots(&[a, b], &mut rng).unwrap();
        assert_ne!(slots, again);
        assert!(session_slots(&[a; SESSION_SLOTS + 1], &mut rng).is_err());
        assert!(session_slots(&[a; SESSION_SLOTS], &mut rng).is_ok());
    }

    #[test]
    fn operator_count_is_bounded() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(5);
        assert!(share_template(&template(), 1, &mut rng).is_err());
        assert!(share_template(&template(), MAX_OPERATORS + 1, &mut rng).is_err());
        assert!(share_template(&template(), MAX_OPERATORS, &mut rng).is_ok());
    }
}

//! A person's biometric record as it leaves the phone: secret-shared, one
//! share per matching operator, and bound by commitments to the capture
//! session and to the person's credential.
//!
//! ```text
//! template          = canonical bytes of PersonCodes (both irises, four fingers)
//! share_1..share_k  = XOR secret sharing of the template (any k − 1 look random)
//! c_i               = SHA-256(SHARE_DOMAIN ‖ i ‖ salt_i ‖ share_i)
//! record_commitment = SHA-256(RECORD_DOMAIN ‖ k ‖ c_1 ‖ … ‖ c_k)
//! challenge         = SHA-256(CHALLENGE_DOMAIN ‖ registry ‖ session_nonce
//!                             ‖ identity_commitment ‖ record_commitment)
//! ```
//!
//! The phone's hardware attestation and the agent's signature carry a scan
//! **session digest** over up to 8 such challenges (real ones shuffled among
//! random filler, [`session_digest`]), so the agent learns neither which apps
//! the person enrols in nor how many, while the capture that passed liveness,
//! the shares the operators compare and the credential entering the registry
//! stay tied together: none can be swapped for another. Each operator checks that its share opens
//! `c_i` and that the commitments give `record_commitment`
//! ([`OperatorBundle::check`]) before matching, and signs the registry
//! enrolment of (identity commitment, record commitment) only if every check
//! passed and no one matched.
//!
//! Raw images never leave the phone; this record does, but only as shares:
//! one operator, or any k − 1 together, learn nothing about the template.

use alloc::vec::Vec;
use sha2::{Digest, Sha256};

use crate::person::PersonCodes;

pub const TEMPLATE_VERSION: u8 = 1;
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
}

/// The canonical template: version ‖ left iris ‖ right iris ‖ left thumb ‖
/// right thumb ‖ left index ‖ right index, each code in its own byte format
/// with a u32 LE length prefix.
pub fn template_bytes(p: &PersonCodes) -> Vec<u8> {
    let mut out = alloc::vec![TEMPLATE_VERSION];
    let mut push = |b: Vec<u8>| {
        out.extend_from_slice(&(b.len() as u32).to_le_bytes());
        out.extend_from_slice(&b);
    };
    push(p.left_iris.to_bytes());
    push(p.right_iris.to_bytes());
    for f in &p.fingers {
        push(f.to_bytes());
    }
    out
}

/// Decode a template made by [`template_bytes`].
pub fn parse_template(b: &[u8]) -> Result<PersonCodes, RecordError> {
    use crate::fingerprint::FingerCode;
    use crate::iris::IrisCode;
    let (&version, mut rest) = b.split_first().ok_or(RecordError::Malformed)?;
    if version != TEMPLATE_VERSION {
        return Err(RecordError::Malformed);
    }
    let mut next = || -> Result<&[u8], RecordError> {
        let len = u32::from_le_bytes(rest.get(..4).ok_or(RecordError::Malformed)?.try_into().unwrap()) as usize;
        let part = rest.get(4..4 + len).ok_or(RecordError::Malformed)?;
        rest = &rest[4 + len..];
        Ok(part)
    };
    let iris = |b: &[u8]| IrisCode::from_bytes(b).map_err(|_| RecordError::Malformed);
    let finger = |b: &[u8]| FingerCode::from_bytes(b).map_err(|_| RecordError::Malformed);
    let left_iris = iris(next()?)?;
    let right_iris = iris(next()?)?;
    let fingers = [finger(next()?)?, finger(next()?)?, finger(next()?)?, finger(next()?)?];
    if !rest.is_empty() {
        return Err(RecordError::Malformed);
    }
    Ok(PersonCodes { left_iris, right_iris, fingers })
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

/// Domain of a scan-session digest.
pub const SESSION_DOMAIN: &[u8] = b"HUS-SCAN-SESSION-v1";
/// Enrolment challenges one scan session covers (unused slots hold random
/// filler).
pub const SESSION_SLOTS: usize = 8;

/// The slots of a scan session: the real enrolment challenges at random
/// positions, every other slot random. Fails with more than
/// [`SESSION_SLOTS`] challenges.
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

/// What the agent co-signs and the phone's hardware attests for one scan
/// session. It hides which registries (apps) the person enrols in, and how
/// many: the agent sees only this digest.
pub fn session_digest(salt: &[u8; 32], slots: &[[u8; 32]; SESSION_SLOTS]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(SESSION_DOMAIN);
    h.update(salt);
    for s in slots {
        h.update(s);
    }
    h.finalize().into()
}

/// An operator's check that the signed session covers its enrolment: the
/// salt and slots give the digest, and one slot is its challenge. The other
/// slots are hashes it can't attribute to any registry.
pub fn session_covers(salt: &[u8; 32], slots: &[[u8; 32]; SESSION_SLOTS], digest: &[u8; 32], challenge: &[u8; 32]) -> bool {
    session_digest(salt, slots) == *digest && slots.contains(challenge)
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
pub fn share_template(template: &[u8], operators: usize, rng: &mut impl rand::RngCore) -> Result<SharedRecord, RecordError> {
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
        shares.push(Share { index: i as u8, salt, bytes });
    }
    let mut salt = [0u8; 32];
    rng.fill_bytes(&mut salt);
    shares.push(Share { index: operators as u8, salt, bytes: last });
    let commitments: Vec<[u8; 32]> = shares.iter().map(share_commitment).collect();
    let record = record_commitment(&commitments);
    let bundles = shares
        .into_iter()
        .map(|share| OperatorBundle { share, commitments: commitments.clone(), record_commitment: record })
        .collect();
    Ok(SharedRecord { bundles, record_commitment: record })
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
        assert_ne!(base, enrollment_challenge(&[9; 64], &[2; 32], &[3; 32], &[4; 32]));
        assert_ne!(base, enrollment_challenge(&[1; 64], &[9; 32], &[3; 32], &[4; 32]));
        assert_ne!(base, enrollment_challenge(&[1; 64], &[2; 32], &[9; 32], &[4; 32]));
        assert_ne!(base, enrollment_challenge(&[1; 64], &[2; 32], &[3; 32], &[9; 32]));
    }

    #[test]
    fn a_session_hides_the_apps_but_covers_each_enrolment() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(6);
        let a = enrollment_challenge(&[1; 64], &[2; 32], &[3; 32], &[4; 32]);
        let b = enrollment_challenge(&[5; 64], &[6; 32], &[7; 32], &[8; 32]);
        let slots = session_slots(&[a, b], &mut rng).unwrap();
        let salt = [9u8; 32];
        let d = session_digest(&salt, &slots);
        assert!(session_covers(&salt, &slots, &d, &a));
        assert!(session_covers(&salt, &slots, &d, &b));
        let other = enrollment_challenge(&[1; 64], &[2; 32], &[3; 32], &[5; 32]);
        assert!(!session_covers(&salt, &slots, &d, &other), "a challenge not in the session");
        let mut changed = slots;
        changed[0][0] ^= 1;
        assert!(!session_covers(&salt, &changed, &d, &a), "slots altered after signing");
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

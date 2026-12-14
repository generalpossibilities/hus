//! How a scan was supervised, what each registry demands, and the signed
//! captures that stop fake scanners.
//!
//! Two assurance levels:
//!
//! - [`Assurance::SelfScan`]: the person plugs approved scanners into their
//!   own phone, alone. Each capture is signed inside the scanner
//!   ([`capture_statement`]), and the attested HUS app accepts only
//!   captures signed by an approved, unrevoked scanner key for this session
//!   ([`ApprovedScanners::verify`]). A board pretending to be a scanner has
//!   no such key. Nobody but the person sees the enrolment.
//! - [`Assurance::AgentSupervised`]: as above, and an agent watched the scan
//!   and signs each enrolment slot ([`agent_statement`]). This stops fake
//!   body parts that a scanner's own detection misses, confirms declared
//!   missing parts in exception records, and makes a dishonest agent
//!   accountable: their key can be rate-limited and revoked.
//!
//! A registry's [`Policy`] names the lowest level it accepts. High-stakes
//! apps (votes, airdrops) can require agents; others accept self-scans.
//!
//! **Scanner keys never leave the phone.** A person who owns their scanner
//! would otherwise carry the same scanner key into every app, which colluding
//! operators of two apps could use to link them. So the app checks scanner
//! signatures itself and sends operators nothing about the scanner except a
//! **usage tag**: the hash of the scanner's BLS signature over (registry,
//! month, slot k), with k below the registry's quota ([`sign_usage`],
//! [`usage_tag`]). A BLS signature is unique — one key has exactly one valid
//! signature per message — so the app can check that the tag is *the* tag of
//! slot k, and a scanner has only `quota` tags per registry per month.
//! Operators refuse a tag they have seen ([`UsageLedger`]), so one scanner —
//! even one whose keys were extracted — can enrol at most `quota` people per
//! app per month. Operators see only the hash: without the scanner's public
//! key and signature they can't link its tags in two registries or two
//! months to each other or to the scanner.

use alloc::vec::Vec;
use sha2::{Digest, Sha256};

use crate::person::Profile;

pub const CAPTURE_DOMAIN: &[u8] = b"HUS-SCANNER-CAPTURE-v1";
pub const AGENT_DOMAIN: &[u8] = b"HUS-AGENT-SLOT-v1";
pub const USAGE_DOMAIN: &[u8] = b"HUS-SCANNER-USAGE-v1";
pub const USAGE_STATEMENT_DOMAIN: &[u8] = b"HUS-SCANNER-USAGE-STATEMENT-v1";
/// Length of a usage epoch: 30 days.
pub const EPOCH_SECONDS: u64 = 30 * 24 * 3600;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Assurance {
    SelfScan = 1,
    AgentSupervised = 2,
}

impl Assurance {
    pub fn id(self) -> u8 {
        self as u8
    }

    pub fn from_id(id: u8) -> Option<Self> {
        match id {
            1 => Some(Assurance::SelfScan),
            2 => Some(Assurance::AgentSupervised),
            _ => None,
        }
    }
}

/// What one registry accepts. Set by the app in its registry's init data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    pub min_assurance: Assurance,
    /// Enrolments one scanner may make in this registry per epoch. A
    /// household needs a few; a shared community scanner more.
    pub scanner_quota: u32,
}

impl Default for Policy {
    /// Self-scans accepted (the easiest to use), 16 enrolments per scanner
    /// per month.
    fn default() -> Self {
        Policy {
            min_assurance: Assurance::SelfScan,
            scanner_quota: 16,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyError {
    /// The registry demands agent supervision.
    AssuranceTooLow,
    /// Exception records always need an agent, whatever the registry allows.
    ExceptionNeedsAgent,
}

impl Policy {
    pub fn accepts(&self, assurance: Assurance, profile: Profile) -> Result<(), PolicyError> {
        if assurance < self.min_assurance {
            return Err(PolicyError::AssuranceTooLow);
        }
        if profile == Profile::Exception && assurance < Assurance::AgentSupervised {
            return Err(PolicyError::ExceptionNeedsAgent);
        }
        Ok(())
    }
}

/// What a scanner signs for one capture: the app's fresh nonce for this scan
/// session, the record slot (0 left iris, 1 right iris, 2.. fingers in
/// [`Finger::ALL`](crate::person::Finger::ALL) order), the scanner's
/// monotonic capture counter and the SHA-256 of the image it delivered.
pub fn capture_statement(
    session_nonce: &[u8; 32],
    slot: u8,
    counter: u64,
    image: &[u8],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(CAPTURE_DOMAIN);
    h.update(session_nonce);
    h.update([slot]);
    h.update(counter.to_le_bytes());
    h.update(Sha256::digest(image));
    h.finalize().into()
}

/// A capture as the app receives it from a scanner.
pub struct SignedCapture<'a> {
    pub scanner: [u8; 32],
    pub slot: u8,
    pub counter: u64,
    pub image: &'a [u8],
    pub signature: [u8; 64],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureError {
    /// Not an approved scanner key, or a revoked one.
    UnknownScanner,
    BadSignature,
    /// A scanner's counter didn't increase: a replayed capture or a cloned key.
    Replayed,
}

/// The scanner keys an app accepts: published by the scanner certification
/// process (a vendor's devices, each key generated in the scanner's secure
/// element), with revocations for keys found extracted or misused.
#[derive(Debug, Clone, Default)]
pub struct ApprovedScanners {
    approved: Vec<ScannerKeys>,
    revoked: Vec<[u8; 32]>,
}

/// One approved scanner's public keys, both generated in its secure element.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScannerKeys {
    /// Ed25519: signs captures and usage statements.
    pub capture: [u8; 32],
    /// BLS12-381 G1, compressed: signs usage slots.
    pub usage: [u8; 48],
}

impl ApprovedScanners {
    /// `revoked` lists capture keys.
    pub fn new(approved: Vec<ScannerKeys>, revoked: Vec<[u8; 32]>) -> Self {
        ApprovedScanners { approved, revoked }
    }

    fn find(&self, capture_key: &[u8; 32]) -> Option<&ScannerKeys> {
        if self.revoked.contains(capture_key) {
            return None;
        }
        self.approved.iter().find(|k| k.capture == *capture_key)
    }

    pub fn is_approved(&self, capture_key: &[u8; 32]) -> bool {
        self.find(capture_key).is_some()
    }

    /// Check every capture of one scan session: an approved scanner signed
    /// it for this session, and each scanner's counter strictly increases.
    pub fn verify(
        &self,
        session_nonce: &[u8; 32],
        captures: &[SignedCapture<'_>],
    ) -> Result<(), CaptureError> {
        use ed25519_dalek::{Signature, VerifyingKey};
        let mut last: Vec<([u8; 32], u64)> = Vec::new();
        for c in captures {
            if !self.is_approved(&c.scanner) {
                return Err(CaptureError::UnknownScanner);
            }
            let key =
                VerifyingKey::from_bytes(&c.scanner).map_err(|_| CaptureError::UnknownScanner)?;
            let msg = capture_statement(session_nonce, c.slot, c.counter, c.image);
            key.verify_strict(&msg, &Signature::from_bytes(&c.signature))
                .map_err(|_| CaptureError::BadSignature)?;
            match last.iter_mut().find(|(k, _)| *k == c.scanner) {
                Some((_, n)) if c.counter <= *n => return Err(CaptureError::Replayed),
                Some((_, n)) => *n = c.counter,
                None => last.push((c.scanner, c.counter)),
            }
        }
        Ok(())
    }
}

/// The usage epoch of a Unix time.
pub fn epoch_of(unix_seconds: u64) -> u32 {
    (unix_seconds / EPOCH_SECONDS) as u32
}

/// Domain separation tag for hashing usage messages to G2.
pub const USAGE_DST: &[u8] = b"HUS-SCANNER-USAGE-V1_BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_";
pub const USAGE_TAG_DOMAIN: &[u8] = b"HUS-SCANNER-USAGE-TAG-v1";

fn usage_point(registry: &[u8; 64], epoch: u32, k: u32) -> bls12_381::G2Projective {
    use bls12_381::hash_to_curve::{ExpandMsgXmd, HashToCurve};
    let mut m = Vec::with_capacity(USAGE_DOMAIN.len() + 72);
    m.extend_from_slice(USAGE_DOMAIN);
    m.extend_from_slice(registry);
    m.extend_from_slice(&epoch.to_le_bytes());
    m.extend_from_slice(&k.to_le_bytes());
    <bls12_381::G2Projective as HashToCurve<ExpandMsgXmd<sha2_09::Sha256>>>::hash_to_curve(
        &m, USAGE_DST,
    )
}

/// What the scanner computes in its secure element for its `k`-th
/// enrolment in `registry` during `epoch`: a BLS signature (min-pk: key in
/// G1, signature in G2, compressed).
pub fn sign_usage(
    usage_secret: &bls12_381::Scalar,
    registry: &[u8; 64],
    epoch: u32,
    k: u32,
) -> [u8; 96] {
    bls12_381::G2Affine::from(usage_point(registry, epoch, k) * usage_secret).to_compressed()
}

/// The public key of a usage secret (compressed G1).
pub fn usage_public(usage_secret: &bls12_381::Scalar) -> [u8; 48] {
    bls12_381::G1Affine::from(bls12_381::G1Affine::generator() * usage_secret).to_compressed()
}

/// The tag operators see: a hash of the usage signature.
pub fn usage_tag(usage_signature: &[u8; 96]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(USAGE_TAG_DOMAIN);
    h.update(usage_signature);
    h.finalize().into()
}

/// What the scanner signs with its capture key to tie a usage tag to this
/// session.
pub fn usage_statement(session_nonce: &[u8; 32], registry: &[u8; 64], tag: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(USAGE_STATEMENT_DOMAIN);
    h.update(session_nonce);
    h.update(registry);
    h.update(tag);
    h.finalize().into()
}

/// A usage proof as the app receives it from the scanner.
pub struct SignedUsage {
    /// The scanner's capture key (identifies its approved entry).
    pub scanner: [u8; 32],
    pub epoch: u32,
    pub k: u32,
    pub usage_signature: [u8; 96],
    /// Capture-key signature over [`usage_statement`].
    pub session_signature: [u8; 64],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsageError {
    UnknownScanner,
    BadSignature,
    /// Not the current epoch.
    WrongEpoch,
    /// The scanner has used up this registry's quota for the epoch.
    OverQuota,
    /// An operator has already seen this tag.
    TagSeen,
}

impl ApprovedScanners {
    /// The app's check of a scanner's usage tag before it is sent to the
    /// operators: an approved scanner signed it for this session and
    /// registry, in the current epoch, below the registry's quota.
    pub fn verify_usage(
        &self,
        u: &SignedUsage,
        session_nonce: &[u8; 32],
        registry: &[u8; 64],
        current_epoch: u32,
        policy: &Policy,
    ) -> Result<[u8; 32], UsageError> {
        use bls12_381::{pairing, G1Affine, G2Affine};
        use ed25519_dalek::{Signature, VerifyingKey};
        let keys = self.find(&u.scanner).ok_or(UsageError::UnknownScanner)?;
        if u.epoch != current_epoch {
            return Err(UsageError::WrongEpoch);
        }
        if u.k >= policy.scanner_quota {
            return Err(UsageError::OverQuota);
        }
        let pk = Option::<G1Affine>::from(G1Affine::from_compressed(&keys.usage))
            .ok_or(UsageError::UnknownScanner)?;
        let sig = Option::<G2Affine>::from(G2Affine::from_compressed(&u.usage_signature))
            .ok_or(UsageError::BadSignature)?;
        if bool::from(pk.is_identity()) || bool::from(sig.is_identity()) {
            return Err(UsageError::BadSignature);
        }
        let h = G2Affine::from(usage_point(registry, u.epoch, u.k));
        if pairing(&pk, &h) != pairing(&G1Affine::generator(), &sig) {
            return Err(UsageError::BadSignature);
        }
        let tag = usage_tag(&u.usage_signature);
        let key = VerifyingKey::from_bytes(&u.scanner).map_err(|_| UsageError::UnknownScanner)?;
        key.verify_strict(
            &usage_statement(session_nonce, registry, &tag),
            &Signature::from_bytes(&u.session_signature),
        )
        .map_err(|_| UsageError::BadSignature)?;
        Ok(tag)
    }
}

/// An operator's record of the usage tags it has accepted, per registry and
/// epoch. A repeated tag means a scanner trying to exceed its quota.
#[derive(Debug, Clone, Default)]
pub struct UsageLedger {
    seen: Vec<(u32, [u8; 32])>,
}

impl UsageLedger {
    /// Record `tag` for `epoch`; refuse it if already seen. Older epochs
    /// are dropped.
    pub fn admit(&mut self, epoch: u32, tag: [u8; 32]) -> Result<(), UsageError> {
        self.seen.retain(|(e, _)| *e + 1 >= epoch);
        if self.seen.contains(&(epoch, tag)) {
            return Err(UsageError::TagSeen);
        }
        self.seen.push((epoch, tag));
        Ok(())
    }
}

/// What an agent signs for one enrolment slot of a scan session (see
/// [`session_slots`](crate::record::session_slots)): each slot separately,
/// so the operators of one app receive a signature over their own challenge
/// only, and nothing that appears in another app's enrolment.
pub fn agent_statement(slot: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(AGENT_DOMAIN);
    h.update(slot);
    h.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn scanner(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn usage_secret(seed: u8) -> bls12_381::Scalar {
        bls12_381::Scalar::from(1000 + seed as u64)
            * bls12_381::Scalar::from(0x1234_5678_9abc_def1u64)
    }

    fn keys(seed: u8) -> ScannerKeys {
        ScannerKeys {
            capture: scanner(seed).verifying_key().to_bytes(),
            usage: usage_public(&usage_secret(seed)),
        }
    }

    fn signed<'a>(
        k: &SigningKey,
        nonce: &[u8; 32],
        slot: u8,
        counter: u64,
        image: &'a [u8],
    ) -> SignedCapture<'a> {
        SignedCapture {
            scanner: k.verifying_key().to_bytes(),
            slot,
            counter,
            image,
            signature: k
                .sign(&capture_statement(nonce, slot, counter, image))
                .to_bytes(),
        }
    }

    #[test]
    fn only_approved_scanners_signing_this_session_pass() {
        let (iris, finger, fake) = (scanner(1), scanner(2), scanner(3));
        let list = ApprovedScanners::new(alloc::vec![keys(1), keys(2)], alloc::vec![]);
        let nonce = [7u8; 32];
        let (eye, thumb) = (alloc::vec![10u8; 64], alloc::vec![20u8; 64]);
        let good = [
            signed(&iris, &nonce, 0, 5, &eye),
            signed(&iris, &nonce, 1, 6, &eye),
            signed(&finger, &nonce, 2, 1, &thumb),
        ];
        assert_eq!(list.verify(&nonce, &good), Ok(()));

        // A board pretending to be a scanner.
        assert_eq!(
            list.verify(&nonce, &[signed(&fake, &nonce, 0, 1, &eye)]),
            Err(CaptureError::UnknownScanner)
        );
        // A capture signed for another session.
        assert_eq!(
            list.verify(&[8; 32], &good[..1]),
            Err(CaptureError::BadSignature)
        );
        // An image swapped after signing.
        let mut swapped = signed(&iris, &nonce, 0, 5, &eye);
        swapped.image = &thumb;
        assert_eq!(
            list.verify(&nonce, &[swapped]),
            Err(CaptureError::BadSignature)
        );
        // The same capture twice.
        assert_eq!(
            list.verify(
                &nonce,
                &[
                    signed(&iris, &nonce, 0, 5, &eye),
                    signed(&iris, &nonce, 1, 5, &eye)
                ]
            ),
            Err(CaptureError::Replayed)
        );
        // A revoked key.
        let list = ApprovedScanners::new(
            alloc::vec![keys(1)],
            alloc::vec![iris.verifying_key().to_bytes()],
        );
        assert_eq!(
            list.verify(&nonce, &good[..1]),
            Err(CaptureError::UnknownScanner)
        );
    }

    #[test]
    fn a_scanner_can_enrol_at_most_its_quota_per_registry_per_month() {
        let k_sign = scanner(1);
        let secret = usage_secret(1);
        let list = ApprovedScanners::new(alloc::vec![keys(1)], alloc::vec![]);
        let policy = Policy {
            scanner_quota: 3,
            ..Policy::default()
        };
        let (reg_a, reg_b) = ([1u8; 64], [2u8; 64]);
        let epoch = epoch_of(1_800_000_000);
        let usage = |reg: &[u8; 64], nonce: &[u8; 32], k: u32, epoch: u32| {
            let usage_signature = sign_usage(&secret, reg, epoch, k);
            let tag = usage_tag(&usage_signature);
            SignedUsage {
                scanner: k_sign.verifying_key().to_bytes(),
                epoch,
                k,
                usage_signature,
                session_signature: k_sign.sign(&usage_statement(nonce, reg, &tag)).to_bytes(),
            }
        };
        let mut ledger = UsageLedger::default();
        for k in 0..3 {
            let nonce = [k as u8; 32];
            let tag = list
                .verify_usage(
                    &usage(&reg_a, &nonce, k, epoch),
                    &nonce,
                    &reg_a,
                    epoch,
                    &policy,
                )
                .unwrap();
            assert_eq!(ledger.admit(epoch, tag), Ok(()));
        }
        // A fourth: k = 3 is over quota, and reusing k = 0 repeats its tag.
        let n = [9u8; 32];
        assert_eq!(
            list.verify_usage(&usage(&reg_a, &n, 3, epoch), &n, &reg_a, epoch, &policy),
            Err(UsageError::OverQuota)
        );
        let again = list
            .verify_usage(&usage(&reg_a, &n, 0, epoch), &n, &reg_a, epoch, &policy)
            .unwrap();
        assert_eq!(ledger.admit(epoch, again), Err(UsageError::TagSeen));

        // Even with the keys extracted, a made-up signature for k = 0 isn't
        // accepted: only the one true signature is.
        let mut forged = usage(&reg_a, &n, 0, epoch);
        forged.usage_signature = sign_usage(&usage_secret(2), &reg_a, epoch, 0);
        let tag = usage_tag(&forged.usage_signature);
        forged.session_signature = k_sign.sign(&usage_statement(&n, &reg_a, &tag)).to_bytes();
        assert_eq!(
            list.verify_usage(&forged, &n, &reg_a, epoch, &policy),
            Err(UsageError::BadSignature)
        );
        // A slot signed for another registry.
        let mut moved = usage(&reg_b, &n, 1, epoch);
        let tag = usage_tag(&moved.usage_signature);
        moved.session_signature = k_sign.sign(&usage_statement(&n, &reg_a, &tag)).to_bytes();
        assert_eq!(
            list.verify_usage(&moved, &n, &reg_a, epoch, &policy),
            Err(UsageError::BadSignature)
        );
        // Tied to its session; current epoch only.
        assert_eq!(
            list.verify_usage(
                &usage(&reg_a, &n, 1, epoch),
                &[8; 32],
                &reg_a,
                epoch,
                &policy
            ),
            Err(UsageError::BadSignature)
        );
        assert_eq!(
            list.verify_usage(&usage(&reg_a, &n, 1, epoch), &n, &reg_a, epoch + 1, &policy),
            Err(UsageError::WrongEpoch)
        );

        // Tags of one scanner in two registries or two months differ.
        let t = |reg: &[u8; 64], e: u32| usage_tag(&sign_usage(&secret, reg, e, 0));
        assert_ne!(t(&reg_a, epoch), t(&reg_b, epoch));
        assert_ne!(t(&reg_a, epoch), t(&reg_a, epoch + 1));
        // Next month the ledger accepts this scanner again.
        assert_eq!(ledger.admit(epoch + 1, t(&reg_a, epoch + 1)), Ok(()));
    }

    #[test]
    fn policy_levels() {
        let open = Policy::default();
        assert_eq!(open.accepts(Assurance::SelfScan, Profile::Standard), Ok(()));
        assert_eq!(
            open.accepts(Assurance::SelfScan, Profile::Exception),
            Err(PolicyError::ExceptionNeedsAgent)
        );
        assert_eq!(
            open.accepts(Assurance::AgentSupervised, Profile::Exception),
            Ok(())
        );
        let strict = Policy {
            min_assurance: Assurance::AgentSupervised,
            ..Policy::default()
        };
        assert_eq!(
            strict.accepts(Assurance::SelfScan, Profile::Standard),
            Err(PolicyError::AssuranceTooLow)
        );
        assert_eq!(
            strict.accepts(Assurance::AgentSupervised, Profile::Standard),
            Ok(())
        );
        assert_eq!(Assurance::from_id(2), Some(Assurance::AgentSupervised));
        assert_eq!(Assurance::from_id(0), None);
    }
}

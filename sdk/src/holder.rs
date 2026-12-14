//! Holder checks: is the person using a credential the person who enrolled?
//!
//! Uniqueness alone doesn't stop someone from enrolling honestly and then
//! selling or renting their credential. So the phone keeps the person's own
//! template (encrypted under a hardware-backed key, never sent anywhere), and
//! before an action an app marks as important it asks for a quick re-scan of
//! a few parts chosen at random ([`holder_challenge`]). The phone compares
//! them with its stored template ([`holder_check`]); only on success does
//! the attested app produce the membership proof. The comparison is one to
//! one and happens on the phone: nothing biometric leaves it, and no operator
//! takes part.
//!
//! Which parts are asked for comes from the app's nonce, so a seller can't
//! hand over a pre-recorded set: the buyer would have to bring the seller's
//! body each time.

use alloc::vec::Vec;
use sha2::{Digest, Sha256};

use crate::person::{compare_people, Eye, Finger, PersonCodes, Slot};

pub const HOLDER_DOMAIN: &[u8] = b"HUS-HOLDER-CHECK-v1";

/// One part to re-scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    Iris(Eye),
    Finger(Finger),
}

/// The parts to re-scan for this check: one iris if the record has any,
/// otherwise two fingers, picked from the app's nonce among the parts the
/// stored record has. `None` if the record has neither.
pub fn holder_challenge(stored: &PersonCodes, app_nonce: &[u8; 32]) -> Option<Vec<Part>> {
    let mut h = Sha256::new();
    h.update(HOLDER_DOMAIN);
    h.update(app_nonce);
    let seed: [u8; 32] = h.finalize().into();
    let irises: Vec<Eye> = stored.present_irises().map(|(e, _)| e).collect();
    if !irises.is_empty() {
        return Some(alloc::vec![Part::Iris(
            irises[seed[0] as usize % irises.len()]
        )]);
    }
    let mut fingers: Vec<Finger> = stored.present_fingers().map(|(f, _)| f).collect();
    if fingers.len() < 2 {
        return None;
    }
    let a = fingers.remove(seed[1] as usize % fingers.len());
    let b = fingers[seed[2] as usize % fingers.len()];
    Some(alloc::vec![Part::Finger(a), Part::Finger(b)])
}

/// Whether the fresh scan of the challenged parts is the stored person: the
/// iris matches, or both fingers do.
pub fn holder_check(stored: &PersonCodes, fresh: &PersonCodes, challenge: &[Part]) -> bool {
    // Only the challenged parts count.
    let mut only = PersonCodes {
        irises: [Slot::Skipped, Slot::Skipped],
        fingers: core::array::from_fn(|_| Slot::Skipped),
    };
    for p in challenge {
        match *p {
            Part::Iris(e) => match fresh.iris(e) {
                Some(c) => only.irises[e as usize] = Slot::Code(c.clone()),
                None => return false,
            },
            Part::Finger(f) => match fresh.finger(f) {
                Some(c) => only.fingers[f as usize] = Slot::Code(c.clone()),
                None => return false,
            },
        }
    }
    let m = compare_people(&only, stored);
    let needed = challenge
        .iter()
        .filter(|p| matches!(p, Part::Finger(_)))
        .count()
        .max(1);
    m.iris_matches >= 1 || m.finger_matches >= needed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::person::tests::{body, capture, capture_exception};

    #[test]
    fn the_enrolled_person_passes_and_someone_else_does_not() {
        let owner = body(40);
        let stored = capture(&owner, 0);
        let c = holder_challenge(&stored, &[1; 32]).unwrap();
        assert!(matches!(c[..], [Part::Iris(_)]));
        assert!(holder_check(&stored, &capture(&owner, 1), &c));
        assert!(
            !holder_check(&stored, &capture(&body(41), 1), &c),
            "a buyer's own eye"
        );
    }

    #[test]
    fn without_irises_two_random_fingers_are_asked_for() {
        let owner = body(42);
        let stored = capture_exception(&owner, 0, &Eye::ALL, &[]);
        let c = holder_challenge(&stored, &[2; 32]).unwrap();
        assert_eq!(c.len(), 2);
        assert_ne!(c[0], c[1]);
        let fresh = capture_exception(&owner, 1, &Eye::ALL, &[]);
        assert!(holder_check(&stored, &fresh, &c));
        assert!(!holder_check(
            &stored,
            &capture_exception(&body(43), 1, &Eye::ALL, &[]),
            &c
        ));
        // Different nonces pick different parts.
        let picks: Vec<_> = (0..16u8)
            .map(|n| holder_challenge(&stored, &[n; 32]).unwrap())
            .collect();
        assert!(picks.iter().any(|p| *p != picks[0]));
    }

    #[test]
    fn a_missing_challenged_part_fails() {
        let owner = body(44);
        let stored = capture(&owner, 0);
        let c = [
            Part::Finger(Finger::LeftThumb),
            Part::Finger(Finger::RightThumb),
        ];
        let mut fresh = capture(&owner, 1);
        fresh.fingers[Finger::RightThumb as usize] = Slot::Missing;
        assert!(!holder_check(&stored, &fresh, &c));
    }
}

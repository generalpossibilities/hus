//! One person's enrolment record — both irises and four fingers (both
//! thumbs and both index fingers) — and the decision whether a new record
//! is a person already registered.
//!
//! The rule is built against the ways a returning person might try to pass
//! as new:
//!
//! - every new capture is compared with **all** of a stored person's
//!   captures of the same modality, not only the one with the same label,
//!   so presenting the right thumb as the left one, or the fingers in
//!   another order, changes nothing;
//! - a record whose own irises or fingers match each other is refused
//!   ([`check_record`]), so one finger scanned four times can't dilute the
//!   evidence;
//! - a duplicate needs **two independent matches** among the six
//!   biometrics, or one very strong iris match. A single borderline match
//!   happens by chance as a registry grows (each registration is compared
//!   with everyone in it); two rarely do, while a real returning person
//!   typically matches on all six.
//!
//! Thresholds come from synthetic data and are **not yet calibrated** on
//! our scanners' images.

use crate::fingerprint::{is_same_finger_code, FingerCode, FINGER_CODE_MAX_SHIFT};
use crate::iris::{is_same_iris, IrisCode, DEFAULT_MAX_SHIFT};

/// An iris match this strong is a duplicate on its own (same-eye captures
/// score about 0.10–0.14, different eyes no lower than about 0.35).
pub const STRONG_IRIS: f32 = 0.25;
/// Independent matches that make a duplicate.
pub const MIN_MATCHES: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Finger {
    LeftThumb,
    RightThumb,
    LeftIndex,
    RightIndex,
}

impl Finger {
    pub const ALL: [Finger; 4] = [Finger::LeftThumb, Finger::RightThumb, Finger::LeftIndex, Finger::RightIndex];
}

/// Everything captured for one person. `fingers` is in [`Finger::ALL`]
/// order.
#[derive(Debug, Clone, PartialEq)]
pub struct PersonCodes {
    pub left_iris: IrisCode,
    pub right_iris: IrisCode,
    pub fingers: [FingerCode; 4],
}

#[derive(Debug, Clone, PartialEq)]
pub enum RecordError {
    /// The two iris captures are the same eye.
    SameEyeTwice,
    /// Two finger captures are the same finger.
    SameFingerTwice(Finger, Finger),
    /// A pair of captures couldn't be compared (shapes differ or too little
    /// valid in common), so the record can't be checked.
    Incomparable,
}

/// Refuse a record whose captures aren't six different biometrics.
pub fn check_record(p: &PersonCodes) -> Result<(), RecordError> {
    let m = p.left_iris.compare(&p.right_iris, DEFAULT_MAX_SHIFT).ok_or(RecordError::Incomparable)?;
    if is_same_iris(&m) {
        return Err(RecordError::SameEyeTwice);
    }
    for i in 0..4 {
        for j in i + 1..4 {
            let m = p.fingers[i].compare(&p.fingers[j], FINGER_CODE_MAX_SHIFT).ok_or(RecordError::Incomparable)?;
            if is_same_finger_code(&m) {
                return Err(RecordError::SameFingerTwice(Finger::ALL[i], Finger::ALL[j]));
            }
        }
    }
    Ok(())
}

/// How a new record compares with one stored person.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PersonMatch {
    /// Stored irises matched, each by a different new iris (0–2).
    pub iris_matches: usize,
    /// Stored fingers matched, each by a different new finger (0–4).
    pub finger_matches: usize,
    /// The lowest normalized iris distance over all pairings.
    pub best_iris: f32,
}

impl PersonMatch {
    pub fn is_duplicate(&self) -> bool {
        self.iris_matches + self.finger_matches >= MIN_MATCHES || self.best_iris < STRONG_IRIS
    }
}

/// Compare a new record with a stored one.
pub fn compare_people(new: &PersonCodes, stored: &PersonCodes) -> PersonMatch {
    // Iris: all four pairings, matched one-to-one (best first).
    let new_irises = [&new.left_iris, &new.right_iris];
    let stored_irises = [&stored.left_iris, &stored.right_iris];
    let mut iris_pairs: [[Option<f32>; 2]; 2] = [[None; 2]; 2];
    let mut best_iris = 1.0f32;
    for (i, a) in new_irises.iter().enumerate() {
        for (j, b) in stored_irises.iter().enumerate() {
            if let Some(m) = a.compare(b, DEFAULT_MAX_SHIFT) {
                best_iris = best_iris.min(m.hd_norm);
                iris_pairs[i][j] = is_same_iris(&m).then_some(m.hd_norm);
            }
        }
    }
    let iris_matches = one_to_one(&iris_pairs);

    let mut finger_pairs: [[Option<f32>; 4]; 4] = [[None; 4]; 4];
    for (i, a) in new.fingers.iter().enumerate() {
        for (j, b) in stored.fingers.iter().enumerate() {
            if let Some(m) = a.compare(b, FINGER_CODE_MAX_SHIFT) {
                finger_pairs[i][j] = is_same_finger_code(&m).then_some(m.hd_norm);
            }
        }
    }
    let finger_matches = one_to_one(&finger_pairs);
    PersonMatch { iris_matches, finger_matches, best_iris }
}

/// Greedy one-to-one count of matching pairs, strongest (lowest distance)
/// first: one stored capture can't be matched by two new ones.
fn one_to_one<const N: usize>(pairs: &[[Option<f32>; N]; N]) -> usize {
    let mut all: alloc::vec::Vec<(f32, usize, usize)> = alloc::vec::Vec::new();
    for (i, row) in pairs.iter().enumerate() {
        for (j, d) in row.iter().enumerate() {
            if let Some(d) = d {
                all.push((*d, i, j));
            }
        }
    }
    all.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(core::cmp::Ordering::Equal));
    let (mut used_i, mut used_j) = ([false; N], [false; N]);
    let mut n = 0;
    for (_, i, j) in all {
        if !used_i[i] && !used_j[j] {
            used_i[i] = true;
            used_j[j] = true;
            n += 1;
        }
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fingerprint::synth::{impression, master, Press, IMP_H, IMP_W};
    use crate::fingerprint::{fingerprint_code, FingerCodeParams, FingerImage};
    use crate::iris::synth::{render, Scene, Texture};
    use crate::iris::{iris_code, Circle, GrayImage, IrisCodeParams};

    /// A synthetic person: two iris textures and four finger masters.
    struct Body {
        eyes: [Texture; 2],
        fingers: [crate::fingerprint::synth::Master; 4],
    }

    fn body(id: u64) -> Body {
        Body {
            eyes: [Texture::new(1000 + 2 * id), Texture::new(1001 + 2 * id)],
            fingers: core::array::from_fn(|k| master(2000 + 4 * id + k as u64)),
        }
    }

    fn iris(t: &Texture, sc: &Scene) -> IrisCode {
        let px = render(t, sc);
        iris_code(&GrayImage::new(sc.width, sc.height, &px).unwrap(), &IrisCodeParams::default()).unwrap().0
    }

    fn finger(m: &crate::fingerprint::synth::Master, p: &Press) -> FingerCode {
        let px = impression(m, p);
        fingerprint_code(&FingerImage::new(IMP_W, IMP_H, &px).unwrap(), &FingerCodeParams::default()).unwrap()
    }

    /// Capture a body; `visit` varies pose, pressure and noise.
    fn capture(b: &Body, visit: u64) -> PersonCodes {
        let sc = if visit == 0 {
            Scene::standard()
        } else {
            Scene {
                pupil: Circle { x: 300.0, y: 252.0, r: 50.0 },
                iris: Circle { x: 303.0, y: 249.0, r: 112.0 },
                rotation: 0.04,
                noise: 6.0,
                upper_lid: Some(249.0 - 0.65 * 112.0),
                noise_seed: 7 + visit,
                ..Scene::standard()
            }
        };
        let press = |k: u64| {
            if visit == 0 {
                Press { seed: 50 + k, ..Press::clean() }
            } else {
                Press { rotation: 0.15, dx: 10.0, dy: -8.0, distortion: 2.0, noise: 9.0, dry: 0.2, seed: 60 + k + visit }
            }
        };
        PersonCodes {
            left_iris: iris(&b.eyes[0], &sc),
            right_iris: iris(&b.eyes[1], &sc),
            fingers: core::array::from_fn(|k| finger(&b.fingers[k], &press(k as u64))),
        }
    }

    #[test]
    fn a_returning_person_is_a_duplicate_even_with_fingers_swapped() {
        let b = body(1);
        let stored = capture(&b, 0);
        check_record(&stored).unwrap();
        let again = capture(&b, 1);
        let m = compare_people(&again, &stored);
        assert!(m.is_duplicate(), "{m:?}");
        assert_eq!(m.iris_matches, 2, "{m:?}");

        // Thumbs presented as each other, index fingers swapped, eyes swapped.
        let mut swapped = again.clone();
        swapped.fingers.swap(0, 1);
        swapped.fingers.swap(2, 3);
        core::mem::swap(&mut swapped.left_iris, &mut swapped.right_iris);
        let s = compare_people(&swapped, &stored);
        assert_eq!((s.iris_matches, s.finger_matches), (m.iris_matches, m.finger_matches), "{s:?}");
        assert!(s.is_duplicate());
    }

    #[test]
    fn different_people_are_not_duplicates() {
        let people: alloc::vec::Vec<PersonCodes> = (10..15).map(|id| capture(&body(id), 0)).collect();
        for p in &people {
            check_record(p).unwrap();
        }
        for i in 0..people.len() {
            for j in 0..people.len() {
                if i != j {
                    let m = compare_people(&people[i], &people[j]);
                    assert!(!m.is_duplicate(), "people {i} and {j}: {m:?}");
                }
            }
        }
    }

    #[test]
    fn a_record_with_one_eye_or_one_finger_twice_is_refused() {
        let b = body(3);
        let good = capture(&b, 0);
        let mut one_eye = good.clone();
        one_eye.right_iris = one_eye.left_iris.clone();
        assert_eq!(check_record(&one_eye), Err(RecordError::SameEyeTwice));
        let mut one_finger = good.clone();
        one_finger.fingers[3] = finger(&b.fingers[0], &Press { seed: 99, ..Press::clean() });
        assert_eq!(check_record(&one_finger), Err(RecordError::SameFingerTwice(Finger::LeftThumb, Finger::RightIndex)));
    }

    #[test]
    #[ignore = "diagnostic; run with --release"]
    fn vote_statistics() {
        let mut genuine = alloc::vec::Vec::new();
        for id in 20..24 {
            let b = body(id);
            let m = compare_people(&capture(&b, 1), &capture(&b, 0));
            genuine.push((m.iris_matches, m.finger_matches));
        }
        let people: alloc::vec::Vec<PersonCodes> = (30..42).map(|id| capture(&body(id), 0)).collect();
        let mut finger_votes = [0usize; 5];
        let mut iris_votes = [0usize; 3];
        let mut best = 1.0f32;
        for i in 0..people.len() {
            for j in 0..people.len() {
                if i != j {
                    let m = compare_people(&people[i], &people[j]);
                    finger_votes[m.finger_matches] += 1;
                    iris_votes[m.iris_matches] += 1;
                    best = best.min(m.best_iris);
                }
            }
        }
        std::println!("genuine (iris, finger) matches: {genuine:?}");
        std::println!("impostors: finger votes {finger_votes:?}, iris votes {iris_votes:?}, best iris {best:.3}");
    }

    #[test]
    fn a_persons_record_round_trips_through_shares() {
        use crate::record::{parse_template, reconstruct, share_template, template_bytes};
        use rand::SeedableRng;
        let stored = capture(&body(5), 0);
        let t = template_bytes(&stored);
        assert_eq!(template_bytes(&stored), t, "deterministic");
        assert_eq!(parse_template(&t).unwrap(), stored);
        let shared = share_template(&t, 3, &mut rand::rngs::StdRng::seed_from_u64(9)).unwrap();
        let shares: Vec<_> = shared.bundles.iter().map(|b| b.share.clone()).collect();
        let back = parse_template(&reconstruct(&shares).unwrap()).unwrap();
        assert!(compare_people(&capture(&body(5), 1), &back).is_duplicate());
        assert!(parse_template(&t[..t.len() - 1]).is_err());
        let mut v = t.clone();
        v[0] = 9;
        assert!(parse_template(&v).is_err());
    }
}

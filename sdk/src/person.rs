//! One person's enrolment record and the decision whether a new record is a
//! person already registered.
//!
//! **The standard record** is both irises and four fingers (both thumbs and
//! both index fingers).
//!
//! **An exception record** is for people who can't give that: a missing
//! finger or eye, an eye condition, or prints worn too smooth to read. Such
//! a person gives every part they have — both irises if present and all ten
//! fingers — and the parts they lack are declared [`Slot::Missing`]. An
//! exception record needs an agent's supervision ([`Assurance`]): a person
//! has to see that a declared part really is missing. Without that, someone
//! could enrol once with eyes and thumbs and again "without" them, using
//! only other fingers, so that the two records share nothing to compare.
//! With every present part required, a second record shares with the first
//! every part that wasn't falsely declared missing, and the agent sees eyes
//! and hands.
//!
//! The comparison is built against the ways a returning person might try to
//! pass as new:
//!
//! - every new capture is compared with **all** of a stored person's
//!   captures of the same modality, not only the one with the same label, so
//!   presenting the right thumb as the left one, or the fingers in another
//!   order, changes nothing;
//! - a record whose own irises or fingers match each other is refused
//!   ([`check_record`]), so one finger scanned four times can't dilute the
//!   evidence;
//! - a duplicate needs an iris match plus one more match, or one very strong
//!   iris match, or **three** matching fingers. Irises carry the most
//!   evidence (about 249 independent degrees of freedom each); a fingerprint
//!   code carries far less, so two chance finger matches become likely as a
//!   registry grows to millions (each registration is compared with everyone
//!   in it) and fingers alone must agree three times. Finger votes still
//!   matter: a returning person hiding their irises behind patterned lenses
//!   is caught by their fingers, and a real returning person typically
//!   matches on every part.
//!
//! Thresholds come from synthetic data and are **not yet calibrated** on our
//! scanners' images.

use alloc::vec::Vec;

use crate::assurance::Assurance;
use crate::fingerprint::{is_same_finger_code, FingerCode, FINGER_CODE_MAX_SHIFT};
use crate::iris::{is_same_iris, IrisCode, DEFAULT_MAX_SHIFT};

/// An iris match this strong is a duplicate on its own (same-eye captures
/// score about 0.10–0.14, different eyes no lower than about 0.35).
pub const STRONG_IRIS: f32 = 0.25;
/// Independent matches that make a duplicate when at least one is an iris.
pub const MIN_MATCHES: usize = 2;
/// Matching fingers that make a duplicate without any iris match.
pub const FINGER_ONLY_MATCHES: usize = 3;
/// Present parts an exception record needs when it doesn't have both
/// irises: with fewer, two independent matches become too likely to miss a
/// returning person or too easy to reach by chance.
pub const EXCEPTION_MIN_PARTS: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Eye {
    Left,
    Right,
}

impl Eye {
    pub const ALL: [Eye; 2] = [Eye::Left, Eye::Right];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Finger {
    LeftThumb,
    RightThumb,
    LeftIndex,
    RightIndex,
    LeftMiddle,
    RightMiddle,
    LeftRing,
    RightRing,
    LeftLittle,
    RightLittle,
}

impl Finger {
    /// The fingers of a standard record, in template order.
    pub const STANDARD: [Finger; 4] = [
        Finger::LeftThumb,
        Finger::RightThumb,
        Finger::LeftIndex,
        Finger::RightIndex,
    ];
    /// All ten, standard ones first; `fingers[i]` of a record is `ALL[i]`.
    pub const ALL: [Finger; 10] = [
        Finger::LeftThumb,
        Finger::RightThumb,
        Finger::LeftIndex,
        Finger::RightIndex,
        Finger::LeftMiddle,
        Finger::RightMiddle,
        Finger::LeftRing,
        Finger::RightRing,
        Finger::LeftLittle,
        Finger::RightLittle,
    ];
}

/// One part of a record.
#[derive(Debug, Clone, PartialEq)]
pub enum Slot<T> {
    /// Captured.
    Code(T),
    /// The person lacks this part or it can't be read; an agent confirmed it.
    Missing,
    /// Not captured because a standard record doesn't need it.
    Skipped,
}

impl<T> Slot<T> {
    pub fn code(&self) -> Option<&T> {
        match self {
            Slot::Code(c) => Some(c),
            _ => None,
        }
    }
}

/// Everything captured for one person. `irises[i]` is [`Eye::ALL`]`[i]`,
/// `fingers[i]` is [`Finger::ALL`]`[i]`.
#[derive(Debug, Clone, PartialEq)]
pub struct PersonCodes {
    pub irises: [Slot<IrisCode>; 2],
    pub fingers: [Slot<FingerCode>; 10],
}

impl PersonCodes {
    /// A standard record: both irises and the four [`Finger::STANDARD`]
    /// fingers.
    pub fn standard(left_iris: IrisCode, right_iris: IrisCode, fingers: [FingerCode; 4]) -> Self {
        let [a, b, c, d] = fingers;
        PersonCodes {
            irises: [Slot::Code(left_iris), Slot::Code(right_iris)],
            fingers: [
                Slot::Code(a),
                Slot::Code(b),
                Slot::Code(c),
                Slot::Code(d),
                Slot::Skipped,
                Slot::Skipped,
                Slot::Skipped,
                Slot::Skipped,
                Slot::Skipped,
                Slot::Skipped,
            ],
        }
    }

    pub fn iris(&self, e: Eye) -> Option<&IrisCode> {
        self.irises[e as usize].code()
    }

    pub fn finger(&self, f: Finger) -> Option<&FingerCode> {
        self.fingers[f as usize].code()
    }

    /// Captured irises, with their eye.
    pub fn present_irises(&self) -> impl Iterator<Item = (Eye, &IrisCode)> {
        Eye::ALL
            .into_iter()
            .zip(&self.irises)
            .filter_map(|(e, s)| s.code().map(|c| (e, c)))
    }

    /// Captured fingers, with their label.
    pub fn present_fingers(&self) -> impl Iterator<Item = (Finger, &FingerCode)> {
        Finger::ALL
            .into_iter()
            .zip(&self.fingers)
            .filter_map(|(f, s)| s.code().map(|c| (f, c)))
    }

    /// Which kind of record this is, or why it is neither.
    pub fn profile(&self) -> Result<Profile, RecordError> {
        let standard = self.irises.iter().all(|s| s.code().is_some())
            && Finger::STANDARD.iter().all(|&f| self.finger(f).is_some());
        if standard {
            return Ok(Profile::Standard);
        }
        let skipped = self.irises.iter().any(|s| matches!(s, Slot::Skipped))
            || self.fingers.iter().any(|s| matches!(s, Slot::Skipped));
        if skipped {
            return Err(RecordError::Incomplete);
        }
        let irises = self.present_irises().count();
        let parts = irises + self.present_fingers().count();
        if irises < 2 && parts < EXCEPTION_MIN_PARTS {
            return Err(RecordError::TooFewParts);
        }
        Ok(Profile::Exception)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    /// Both irises and the four standard fingers.
    Standard,
    /// Every part the person has, the rest confirmed missing by an agent.
    Exception,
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
    /// Not a standard record, and some part was neither captured nor
    /// declared missing: an exception record must give every part it can.
    Incomplete,
    /// Too few parts left to tell this person from others reliably. They
    /// need another way to prove uniqueness than these two biometrics.
    TooFewParts,
    /// An exception record needs an agent-supervised scan.
    NeedsAgent,
}

/// Refuse a record that isn't a valid standard or exception record for this
/// assurance, or whose captures aren't all different biometrics.
pub fn check_record(p: &PersonCodes, assurance: Assurance) -> Result<Profile, RecordError> {
    let profile = p.profile()?;
    if profile == Profile::Exception && assurance < Assurance::AgentSupervised {
        return Err(RecordError::NeedsAgent);
    }
    let irises: Vec<_> = p.present_irises().collect();
    if let [(_, a), (_, b)] = irises[..] {
        let m = a
            .compare(b, DEFAULT_MAX_SHIFT)
            .ok_or(RecordError::Incomparable)?;
        if is_same_iris(&m) {
            return Err(RecordError::SameEyeTwice);
        }
    }
    let fingers: Vec<_> = p.present_fingers().collect();
    for i in 0..fingers.len() {
        for j in i + 1..fingers.len() {
            let m = fingers[i]
                .1
                .compare(fingers[j].1, FINGER_CODE_MAX_SHIFT)
                .ok_or(RecordError::Incomparable)?;
            if is_same_finger_code(&m) {
                return Err(RecordError::SameFingerTwice(fingers[i].0, fingers[j].0));
            }
        }
    }
    Ok(profile)
}

/// How a new record compares with one stored person.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PersonMatch {
    /// Stored irises matched, each by a different new iris (0–2).
    pub iris_matches: usize,
    /// Stored fingers matched, each by a different new finger (0–10).
    pub finger_matches: usize,
    /// The lowest normalized iris distance over all pairings (1.0 if none).
    pub best_iris: f32,
}

impl PersonMatch {
    pub fn is_duplicate(&self) -> bool {
        self.best_iris < STRONG_IRIS
            || (self.iris_matches >= 1 && self.iris_matches + self.finger_matches >= MIN_MATCHES)
            || self.finger_matches >= FINGER_ONLY_MATCHES
    }
}

/// Compare a new record with a stored one, over the parts both have.
pub fn compare_people(new: &PersonCodes, stored: &PersonCodes) -> PersonMatch {
    let mut best_iris = 1.0f32;
    let mut iris_pairs = Vec::new();
    for (i, (_, a)) in new.present_irises().enumerate() {
        for (j, (_, b)) in stored.present_irises().enumerate() {
            if let Some(m) = a.compare(b, DEFAULT_MAX_SHIFT) {
                best_iris = best_iris.min(m.hd_norm);
                if is_same_iris(&m) {
                    iris_pairs.push((m.hd_norm, i, j));
                }
            }
        }
    }
    let mut finger_pairs = Vec::new();
    for (i, (_, a)) in new.present_fingers().enumerate() {
        for (j, (_, b)) in stored.present_fingers().enumerate() {
            if let Some(m) = a.compare(b, FINGER_CODE_MAX_SHIFT) {
                if is_same_finger_code(&m) {
                    finger_pairs.push((m.hd_norm, i, j));
                }
            }
        }
    }
    PersonMatch {
        iris_matches: one_to_one(iris_pairs),
        finger_matches: one_to_one(finger_pairs),
        best_iris,
    }
}

/// Greedy one-to-one count of matching pairs `(distance, new, stored)`,
/// strongest (lowest distance) first: one stored capture can't be matched by
/// two new ones.
fn one_to_one(mut pairs: Vec<(f32, usize, usize)>) -> usize {
    pairs.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(core::cmp::Ordering::Equal));
    let (mut used_i, mut used_j) = (0u32, 0u32);
    let mut n = 0;
    for (_, i, j) in pairs {
        if used_i & (1 << i) == 0 && used_j & (1 << j) == 0 {
            used_i |= 1 << i;
            used_j |= 1 << j;
            n += 1;
        }
    }
    n
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::fingerprint::synth::{impression, master, Press, IMP_H, IMP_W};
    use crate::fingerprint::{fingerprint_code, FingerCodeParams, FingerImage};
    use crate::iris::synth::{render, Scene, Texture};
    use crate::iris::{iris_code, Circle, GrayImage, IrisCodeParams};

    /// A synthetic person: two iris textures and ten finger masters.
    pub(crate) struct Body {
        eyes: [Texture; 2],
        fingers: [crate::fingerprint::synth::Master; 10],
    }

    pub(crate) fn body(id: u64) -> Body {
        Body {
            eyes: [Texture::new(1000 + 2 * id), Texture::new(1001 + 2 * id)],
            fingers: core::array::from_fn(|k| master(2000 + 10 * id + k as u64)),
        }
    }

    fn iris(t: &Texture, sc: &Scene) -> IrisCode {
        let px = render(t, sc);
        iris_code(
            &GrayImage::new(sc.width, sc.height, &px).unwrap(),
            &IrisCodeParams::default(),
        )
        .unwrap()
        .0
    }

    fn finger(m: &crate::fingerprint::synth::Master, p: &Press) -> FingerCode {
        let px = impression(m, p);
        fingerprint_code(
            &FingerImage::new(IMP_W, IMP_H, &px).unwrap(),
            &FingerCodeParams::default(),
        )
        .unwrap()
    }

    fn scene(visit: u64) -> Scene {
        if visit == 0 {
            Scene::standard()
        } else {
            Scene {
                pupil: Circle {
                    x: 300.0,
                    y: 252.0,
                    r: 50.0,
                },
                iris: Circle {
                    x: 303.0,
                    y: 249.0,
                    r: 112.0,
                },
                rotation: 0.04,
                noise: 6.0,
                upper_lid: Some(249.0 - 0.65 * 112.0),
                noise_seed: 7 + visit,
                ..Scene::standard()
            }
        }
    }

    fn press(k: u64, visit: u64) -> Press {
        if visit == 0 {
            Press {
                seed: 50 + k,
                ..Press::clean()
            }
        } else {
            Press {
                rotation: 0.15,
                dx: 10.0,
                dy: -8.0,
                distortion: 2.0,
                noise: 9.0,
                dry: 0.2,
                seed: 60 + k + visit,
            }
        }
    }

    pub(crate) fn capture_iris(b: &Body, e: Eye, visit: u64) -> IrisCode {
        iris(&b.eyes[e as usize], &scene(visit))
    }

    pub(crate) fn capture_finger(b: &Body, f: Finger, visit: u64) -> FingerCode {
        finger(&b.fingers[f as usize], &press(f as u64, visit))
    }

    /// A standard capture of a body; `visit` varies pose, pressure and noise.
    pub(crate) fn capture(b: &Body, visit: u64) -> PersonCodes {
        PersonCodes::standard(
            capture_iris(b, Eye::Left, visit),
            capture_iris(b, Eye::Right, visit),
            Finger::STANDARD.map(|f| capture_finger(b, f, visit)),
        )
    }

    /// An exception capture: `missing` parts declared missing, every other
    /// part captured.
    pub(crate) fn capture_exception(
        b: &Body,
        visit: u64,
        missing_eyes: &[Eye],
        missing_fingers: &[Finger],
    ) -> PersonCodes {
        PersonCodes {
            irises: Eye::ALL.map(|e| {
                if missing_eyes.contains(&e) {
                    Slot::Missing
                } else {
                    Slot::Code(capture_iris(b, e, visit))
                }
            }),
            fingers: Finger::ALL.map(|f| {
                if missing_fingers.contains(&f) {
                    Slot::Missing
                } else {
                    Slot::Code(capture_finger(b, f, visit))
                }
            }),
        }
    }

    #[test]
    fn a_returning_person_is_a_duplicate_even_with_fingers_swapped() {
        let b = body(1);
        let stored = capture(&b, 0);
        assert_eq!(
            check_record(&stored, Assurance::SelfScan),
            Ok(Profile::Standard)
        );
        let again = capture(&b, 1);
        let m = compare_people(&again, &stored);
        assert!(m.is_duplicate(), "{m:?}");
        assert_eq!(m.iris_matches, 2, "{m:?}");

        // Thumbs presented as each other, index fingers swapped, eyes swapped.
        let mut swapped = again.clone();
        swapped.fingers.swap(0, 1);
        swapped.fingers.swap(2, 3);
        swapped.irises.swap(0, 1);
        let s = compare_people(&swapped, &stored);
        assert_eq!(
            (s.iris_matches, s.finger_matches),
            (m.iris_matches, m.finger_matches),
            "{s:?}"
        );
        assert!(s.is_duplicate());
    }

    #[test]
    fn different_people_are_not_duplicates() {
        let people: Vec<PersonCodes> = (10..15).map(|id| capture(&body(id), 0)).collect();
        for p in &people {
            check_record(p, Assurance::SelfScan).unwrap();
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
        one_eye.irises[1] = one_eye.irises[0].clone();
        assert_eq!(
            check_record(&one_eye, Assurance::SelfScan),
            Err(RecordError::SameEyeTwice)
        );
        let mut one_finger = good.clone();
        one_finger.fingers[3] = Slot::Code(finger(
            &b.fingers[0],
            &Press {
                seed: 99,
                ..Press::clean()
            },
        ));
        assert_eq!(
            check_record(&one_finger, Assurance::SelfScan),
            Err(RecordError::SameFingerTwice(
                Finger::LeftThumb,
                Finger::RightIndex
            ))
        );
    }

    #[test]
    fn exception_records_need_an_agent_and_every_present_part() {
        let b = body(4);
        // Missing a right thumb: every other finger and both eyes captured.
        let rec = capture_exception(&b, 0, &[], &[Finger::RightThumb]);
        assert_eq!(
            check_record(&rec, Assurance::SelfScan),
            Err(RecordError::NeedsAgent)
        );
        assert_eq!(
            check_record(&rec, Assurance::AgentSupervised),
            Ok(Profile::Exception)
        );

        // A part neither captured nor declared missing.
        let mut lazy = rec.clone();
        lazy.fingers[Finger::LeftLittle as usize] = Slot::Skipped;
        assert_eq!(lazy.profile(), Err(RecordError::Incomplete));

        // No eyes and only three fingers: too little to tell people apart.
        let mut few_fingers: Vec<Finger> = Finger::ALL.to_vec();
        few_fingers
            .retain(|f| ![Finger::LeftIndex, Finger::RightIndex, Finger::LeftMiddle].contains(f));
        let sparse = capture_exception(&b, 0, &Eye::ALL, &few_fingers);
        assert_eq!(sparse.profile(), Err(RecordError::TooFewParts));
        // Both eyes alone are enough.
        let eyes_only = capture_exception(&b, 0, &[], &Finger::ALL);
        assert_eq!(
            check_record(&eyes_only, Assurance::AgentSupervised),
            Ok(Profile::Exception)
        );
    }

    #[test]
    fn an_exception_record_still_catches_the_same_person() {
        // Returning with both irises declared unreadable (the claim an agent
        // can't easily check): every finger must be given, and the standard
        // ones are compared with the stored record. On the hard synthetic
        // second visit (rotation, displacement, distortion, dry skin), the
        // fixed-length finger code matches 3 or 4 of 4 fingers for most
        // people and 2 for some, so fingers alone catch most such returnees,
        // not all. (Falsely declaring a visible finger missing too is what
        // the agent is there to stop.)
        let mut caught = 0;
        for id in [6u64, 20, 21, 22] {
            let b = body(id);
            let back = capture_exception(&b, 1, &Eye::ALL, &[]);
            check_record(&back, Assurance::AgentSupervised).unwrap();
            let m = compare_people(&back, &capture(&b, 0));
            assert_eq!(m.iris_matches, 0);
            caught += m.is_duplicate() as usize;
        }
        assert!(caught >= 3, "{caught} of 4");
        // An exception record stored, a standard one new: irises decide.
        let b = body(6);
        assert!(compare_people(
            &capture(&b, 1),
            &capture_exception(&b, 0, &[Eye::Right], &[])
        )
        .is_duplicate());
        // Exception records of different people don't collide.
        let a = capture_exception(&body(6), 1, &Eye::ALL, &[]);
        assert!(
            !compare_people(&a, &capture_exception(&body(7), 0, &Eye::ALL, &[])).is_duplicate()
        );
    }

    #[test]
    fn fingers_alone_need_three_matches() {
        let m = |iris_matches, finger_matches, best_iris| PersonMatch {
            iris_matches,
            finger_matches,
            best_iris,
        };
        assert!(!m(0, 2, 0.45).is_duplicate(), "two chance finger matches");
        assert!(m(0, 3, 0.45).is_duplicate(), "irises hidden, fingers agree");
        assert!(m(1, 1, 0.30).is_duplicate());
        assert!(m(0, 0, 0.20).is_duplicate(), "one very strong iris");
        assert!(!m(1, 0, 0.30).is_duplicate(), "one borderline iris alone");
    }

    #[test]
    fn a_returning_person_behind_patterned_lenses_is_caught_by_fingers() {
        let b = body(8);
        let stored = capture(&b, 0);
        // Lenses: the irises seen are another pattern entirely.
        let lens = body(9);
        let mut back = capture(&b, 1);
        back.irises = [
            Slot::Code(capture_iris(&lens, Eye::Left, 1)),
            Slot::Code(capture_iris(&lens, Eye::Right, 1)),
        ];
        let m = compare_people(&back, &stored);
        assert_eq!(m.iris_matches, 0, "{m:?}");
        assert!(m.is_duplicate(), "{m:?}");
    }

    #[test]
    #[ignore = "diagnostic; run with --release"]
    fn vote_statistics() {
        let mut genuine = Vec::new();
        for id in 20..24 {
            let b = body(id);
            let m = compare_people(&capture(&b, 1), &capture(&b, 0));
            genuine.push((m.iris_matches, m.finger_matches));
        }
        let people: Vec<PersonCodes> = (30..42).map(|id| capture(&body(id), 0)).collect();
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
        use crate::record::{
            parse_template, reconstruct, share_template, template_bytes, TEMPLATE_LEN,
        };
        use rand::SeedableRng;
        let stored = capture(&body(5), 0);
        let t = template_bytes(&stored).unwrap();
        assert_eq!(t.len(), TEMPLATE_LEN);
        assert_eq!(template_bytes(&stored).unwrap(), t, "deterministic");
        assert_eq!(parse_template(&t).unwrap(), stored);
        let shared = share_template(&t, 3, &mut rand::rngs::StdRng::seed_from_u64(9)).unwrap();
        let shares: Vec<_> = shared.bundles.iter().map(|b| b.share.clone()).collect();
        let back = parse_template(&reconstruct(&shares).unwrap()).unwrap();
        assert!(compare_people(&capture(&body(5), 1), &back).is_duplicate());
        assert!(parse_template(&t[..t.len() - 1]).is_err());
        let mut v = t.clone();
        v[0] = 9;
        assert!(parse_template(&v).is_err());
        let mut v = t.clone();
        *v.last_mut().unwrap() = 1;
        assert!(parse_template(&v).is_err(), "non-zero padding");

        // An exception record is the same length: operators can't tell from
        // the shares which parts someone lacks.
        let exc = capture_exception(&body(5), 0, &[Eye::Left], &[Finger::RightRing]);
        let te = template_bytes(&exc).unwrap();
        assert_eq!(te.len(), TEMPLATE_LEN);
        assert_eq!(parse_template(&te).unwrap(), exc);
    }
}

//! Signal-presence checks per modality. **This is not liveness**: it only
//! rejects empty or flat input and accepts any printed iris or fake finger.
//! Presentation-attack detection belongs to the scanners and the enrolment
//! agent's attested capture; never treat a pass here as proof that a live
//! person was present.

use crate::capture::RawCapture;
use crate::config::Modality;
use alloc::vec::Vec;

#[derive(Debug, Clone, PartialEq)]
pub enum LivenessChallenge {
    // Iris
    HoldStill,
    VaryLighting,
    // Fingerprint
    Swipe,
    LiftAndRepeat,
    // Generic
    ChallengeResponse([u8; 8]),
}

impl LivenessChallenge {
    pub fn description(&self) -> &'static str {
        match self {
            LivenessChallenge::HoldStill => "hold still for iris capture",
            LivenessChallenge::VaryLighting => "keep looking while the light changes",
            LivenessChallenge::Swipe => "place your finger on the scanner",
            LivenessChallenge::LiftAndRepeat => "lift and place your finger again",
            LivenessChallenge::ChallengeResponse(_) => "respond to the random challenge",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct LivenessResult {
    pub passed: bool,
    pub score: u8,
    pub challenges_passed: usize,
    pub challenges_total: usize,
}

#[derive(Debug, Clone)]
struct ChallengeState {
    challenge: LivenessChallenge,
    completed: bool,
}

#[derive(Debug, Clone)]
pub struct LivenessSession {
    challenges: Vec<ChallengeState>,
    min_pass_score: u8,
    modality: Modality,
}

impl LivenessSession {
    pub fn new(min_pass_score: u8, modality: Modality) -> Self {
        Self {
            challenges: Vec::new(),
            min_pass_score,
            modality,
        }
    }

    pub fn add_challenge(&mut self, challenge: LivenessChallenge) {
        self.challenges.push(ChallengeState {
            challenge,
            completed: false,
        });
    }

    pub fn modality(&self) -> Modality {
        self.modality
    }

    pub fn challenge_count(&self) -> usize {
        self.challenges.len()
    }

    pub fn verify_response(
        &mut self,
        index: usize,
        capture: &RawCapture,
    ) -> Result<(), &'static str> {
        let state = self
            .challenges
            .get_mut(index)
            .ok_or("challenge index out of bounds")?;
        if !verify_challenge(&state.challenge, capture) {
            return Err("liveness challenge failed: spoof or no response detected");
        }
        state.completed = true;
        Ok(())
    }

    pub fn challenges_passed(&self) -> usize {
        self.challenges.iter().filter(|c| c.completed).count()
    }

    pub fn finalize(&self) -> LivenessResult {
        let total = self.challenges.len();
        let passed = self.challenges_passed();
        let score = if total == 0 {
            0
        } else {
            ((passed as f32 / total as f32) * 100.0) as u8
        };
        LivenessResult {
            passed: score >= self.min_pass_score,
            score,
            challenges_passed: passed,
            challenges_total: total,
        }
    }
}

// ---------------------------------------------------------------------------
// Standard session constructors per modality
// ---------------------------------------------------------------------------
pub fn create_session(modality: Modality, seed: &[u8]) -> LivenessSession {
    match modality {
        Modality::Iris => create_iris_session(seed),
        Modality::Fingerprint => create_fingerprint_session(seed),
    }
}

pub fn create_iris_session(_seed: &[u8]) -> LivenessSession {
    let mut s = LivenessSession::new(70, Modality::Iris);
    s.add_challenge(LivenessChallenge::HoldStill);
    s.add_challenge(LivenessChallenge::VaryLighting);
    s
}

pub fn create_fingerprint_session(_seed: &[u8]) -> LivenessSession {
    let mut s = LivenessSession::new(80, Modality::Fingerprint);
    s.add_challenge(LivenessChallenge::Swipe);
    s.add_challenge(LivenessChallenge::LiftAndRepeat);
    s
}

pub fn require_liveness(result: &LivenessResult) -> Result<(), &'static str> {
    if result.passed {
        Ok(())
    } else {
        Err("liveness check failed: possible spoof attempt")
    }
}

// ---------------------------------------------------------------------------
// Per-challenge verification logic (signal presence only)
// ---------------------------------------------------------------------------
fn verify_challenge(challenge: &LivenessChallenge, capture: &RawCapture) -> bool {
    if capture.data.is_empty() {
        return false;
    }
    match challenge {
        // Scanner images: reject flat frames (a script sending constant data).
        LivenessChallenge::HoldStill
        | LivenessChallenge::VaryLighting
        | LivenessChallenge::Swipe
        | LivenessChallenge::LiftAndRepeat => check_pixel_variance(&capture.data),
        LivenessChallenge::ChallengeResponse(_) => true,
    }
}

/// Reject perfectly uniform pixel data (static image / flat colour).
fn check_pixel_variance(data: &[u8]) -> bool {
    let step = 64usize.max(data.len() / 256);
    let mut samples = [0u8; 16];
    let mut idx = 0;
    let mut i = 0;
    while i < data.len() && idx < samples.len() {
        samples[idx] = data[i];
        idx += 1;
        i += step;
    }
    if idx < 2 {
        return false;
    }
    let slice = &samples[..idx];
    let min = *slice.iter().min().unwrap_or(&0);
    let max = *slice.iter().max().unwrap_or(&0);
    (max - min) > 5
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::{Capture, CaptureMeta, MockCapture};

    #[test]
    fn each_modality_has_two_challenges() {
        for m in Modality::all() {
            let s = create_session(*m, &[]);
            assert_eq!(s.challenge_count(), 2);
            assert_eq!(s.modality(), *m);
        }
    }

    #[test]
    fn all_challenges_have_descriptions() {
        for c in &[
            LivenessChallenge::HoldStill,
            LivenessChallenge::VaryLighting,
            LivenessChallenge::Swipe,
            LivenessChallenge::LiftAndRepeat,
        ] {
            assert!(!c.description().is_empty());
        }
    }

    #[test]
    fn textured_scan_passes_and_flat_scan_fails() {
        let good = MockCapture::new(Modality::Fingerprint).capture().unwrap();
        let mut s = create_fingerprint_session(&[]);
        s.verify_response(0, &good).unwrap();
        s.verify_response(1, &good).unwrap();
        assert!(s.finalize().passed);

        let flat = RawCapture {
            meta: CaptureMeta {
                modality: Modality::Fingerprint,
                ..good.meta.clone()
            },
            data: alloc::vec![0x80; good.data.len()],
        };
        let mut s = create_fingerprint_session(&[]);
        assert!(s.verify_response(0, &flat).is_err());
        assert!(!s.finalize().passed);
    }

    #[test]
    fn partial_pass_below_threshold_fails() {
        let cap = MockCapture::new(Modality::Iris).capture().unwrap();
        let mut s = LivenessSession::new(80, Modality::Iris);
        s.add_challenge(LivenessChallenge::HoldStill);
        s.add_challenge(LivenessChallenge::VaryLighting);
        s.verify_response(0, &cap).unwrap();
        let r = s.finalize();
        assert!(!r.passed);
        assert_eq!(r.score, 50);
    }

    #[test]
    fn require_liveness_passed() {
        let r = LivenessResult {
            passed: true,
            score: 100,
            challenges_passed: 2,
            challenges_total: 2,
        };
        assert!(require_liveness(&r).is_ok());
    }
}

//! Voice enrolment: the person reads digits aloud as the app shows them, one
//! at a time, on a schedule derived from the verifier's single-use challenge.
//! The voice embedding (ECAPA, pinned model) is the biometric.
//!
//! Liveness, without speech recognition:
//! - **Timing.** Speech must start inside each digit's window (after the
//!   digit appears, within about a second) and pause before the next one.
//!   Nobody knows the schedule before the challenge, so a recording played
//!   in one go doesn't fit it.
//! - **One speaker.** Every digit's snippet must embed close to the others.
//!
//! What it doesn't check: *which* digits were said. A recording timed by
//! hand to the prompts passes; speech recognition would close that and is a
//! later step. Like typing and gesture, it adds to the face.

use alloc::string::String;
use alloc::vec::Vec;

use crate::config::Modality;
use crate::enroll::{seal, EnrollError, Enrollment};
use crate::prover::ProverKey;

/// Samples per second the app records at (mono, 16-bit).
pub const SAMPLE_RATE: u32 = 16_000;
const FRAME: usize = (SAMPLE_RATE / 50) as usize; // 20 ms
const FRAME_MS: u32 = 20;

#[derive(Debug, Clone, Copy)]
pub struct VoiceConfig {
    pub digits: usize,
    /// Quiet time before the first digit: the background noise level.
    pub lead_ms: u32,
    /// Time between digits, drawn per digit from this range.
    pub step_min_ms: u32,
    pub step_max_ms: u32,
    /// Speech for a digit must start between these offsets after it appears.
    pub onset_min_ms: u32,
    pub onset_max_ms: u32,
    /// Speech counted for a digit within its window (onset to next prompt).
    pub min_speech_ms: u32,
    /// Silence needed just before each later digit appears.
    pub gap_ms: u32,
    /// Speech allowed during the lead-in (share of its frames).
    pub max_lead_speech: f32,
    /// Speech threshold above the noise floor, and the absolute floor (dBFS).
    pub above_noise_db: f32,
    pub min_speech_dbfs: f32,
    /// Lowest cosine similarity between any two digits' embeddings.
    pub min_similarity: f32,
}

impl Default for VoiceConfig {
    fn default() -> Self {
        VoiceConfig {
            digits: 6,
            lead_ms: 1_500,
            step_min_ms: 1_500,
            step_max_ms: 2_300,
            onset_min_ms: 120,
            onset_max_ms: 1_300,
            min_speech_ms: 200,
            gap_ms: 100,
            max_lead_speech: 0.2,
            above_noise_db: 10.0,
            min_speech_dbfs: -48.0,
            min_similarity: 0.3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoiceFailure {
    /// Too little audio, or the recording stopped early.
    TooShort,
    /// Talking (or loud noise) before the first digit.
    NoisyStart,
    /// A digit got no speech in its window.
    Missed,
    /// Speech ran on from one digit into the next without a pause.
    NoPause,
}

impl VoiceFailure {
    pub fn id(self) -> u32 {
        match self {
            VoiceFailure::TooShort => 1,
            VoiceFailure::NoisyStart => 2,
            VoiceFailure::Missed => 3,
            VoiceFailure::NoPause => 4,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoicePhase {
    Recording,
    Done,
    Failed(VoiceFailure),
}

/// The digits and when each appears, in milliseconds after recording starts:
/// `SHA-256("hus.voice.v1" ‖ challenge)` gives the digits and the spacing.
pub fn schedule_for(challenge: &[u8], cfg: &VoiceConfig) -> Vec<(u8, u32)> {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"hus.voice.v1");
    h.update(challenge);
    let d = h.finalize();
    let span = cfg.step_max_ms.saturating_sub(cfg.step_min_ms).max(1);
    let mut at = cfg.lead_ms;
    (0..cfg.digits.clamp(3, 12))
        .map(|i| {
            let digit = d[2 * i] % 10;
            let here = at;
            at += cfg.step_min_ms + (u16::from_le_bytes([d[2 * i + 1], d[(2 * i + 13) % 32]]) as u32 % span);
            (digit, here)
        })
        .collect()
}

/// The voice model, checked against the SHA-256 HUS pins for it.
pub struct VoiceModel {
    inner: ModelImpl,
}

enum ModelImpl {
    #[cfg(feature = "ml")]
    Onnx(crate::onnx::TractOnnxExtractor),
    #[cfg(test)]
    Fake(fn(&[i16]) -> Vec<f32>),
}

impl VoiceModel {
    #[cfg(feature = "ml")]
    pub fn load(bytes: &[u8]) -> Result<Self, EnrollError> {
        let info = crate::model_registry::get_model_info(Modality::Voice).ok_or(EnrollError::WrongModel)?;
        let want = info.sha256_hex.ok_or(EnrollError::WrongModel)?;
        let mut hex = String::with_capacity(64);
        for b in crate::key::sha256(bytes) {
            use core::fmt::Write;
            let _ = write!(hex, "{b:02x}");
        }
        if hex != want {
            return Err(EnrollError::WrongModel);
        }
        crate::onnx::TractOnnxExtractor::new(Modality::Voice, bytes)
            .map(|m| VoiceModel { inner: ModelImpl::Onnx(m) })
            .map_err(|e| EnrollError::Model(alloc::format!("{e:?}")))
    }

    #[cfg(test)]
    pub(crate) fn fake(f: fn(&[i16]) -> Vec<f32>) -> Self {
        VoiceModel { inner: ModelImpl::Fake(f) }
    }

    #[allow(unused_variables)]
    fn embed(&self, pcm: &[i16]) -> Result<Vec<f32>, EnrollError> {
        match &self.inner {
            #[cfg(feature = "ml")]
            ModelImpl::Onnx(m) => {
                use crate::extract::Extractor;
                let mut data = Vec::with_capacity(pcm.len() * 2);
                for s in pcm {
                    data.extend_from_slice(&s.to_le_bytes());
                }
                let capture = crate::capture::RawCapture {
                    meta: crate::capture::CaptureMeta {
                        modality: Modality::Voice,
                        width: 0,
                        height: 0,
                        sample_rate: SAMPLE_RATE,
                        timestamp_ms: 0,
                        duration_ms: (pcm.len() as u64 * 1000 / SAMPLE_RATE as u64) as u32,
                    },
                    data,
                };
                m.extract(&capture).map(|e| e.vector).map_err(|e| EnrollError::Model(alloc::format!("{e:?}")))
            }
            #[cfg(test)]
            ModelImpl::Fake(f) => Ok(f(pcm)),
            #[allow(unreachable_patterns)]
            _ => Err(EnrollError::WrongModel),
        }
    }
}

pub struct VoiceEnrollment {
    cfg: VoiceConfig,
    challenge: Vec<u8>,
    schedule: Vec<(u8, u32)>,
    pcm: Vec<i16>,
    phase: VoicePhase,
    /// Per digit: the sample range of its speech, once judged.
    segments: Vec<(usize, usize)>,
}

impl VoiceEnrollment {
    pub fn new(challenge: &[u8], cfg: VoiceConfig) -> Result<Self, EnrollError> {
        if challenge.len() < 16 {
            return Err(EnrollError::BadChallenge);
        }
        Ok(VoiceEnrollment {
            schedule: schedule_for(challenge, &cfg),
            cfg,
            challenge: challenge.to_vec(),
            pcm: Vec::new(),
            phase: VoicePhase::Recording,
            segments: Vec::new(),
        })
    }

    pub fn schedule(&self) -> &[(u8, u32)] {
        &self.schedule
    }

    /// When the recording may stop, in milliseconds after it started.
    pub fn duration_ms(&self) -> u32 {
        self.schedule.last().map(|(_, at)| at + self.cfg.step_min_ms).unwrap_or(0)
    }

    pub fn phase(&self) -> VoicePhase {
        self.phase
    }

    /// More audio, 16 kHz mono, in order from the start of the recording.
    pub fn push(&mut self, samples: &[i16]) {
        if self.phase == VoicePhase::Recording && self.pcm.len() < 60 * SAMPLE_RATE as usize {
            self.pcm.extend_from_slice(samples);
        }
    }

    /// The recording ended: judge timing and pauses.
    pub fn end(&mut self) -> VoicePhase {
        if self.phase != VoicePhase::Recording {
            return self.phase;
        }
        self.phase = match self.judge() {
            Ok(segments) => {
                self.segments = segments;
                VoicePhase::Done
            }
            Err(f) => VoicePhase::Failed(f),
        };
        self.phase
    }

    fn judge(&self) -> Result<Vec<(usize, usize)>, VoiceFailure> {
        let c = self.cfg;
        let frames: Vec<f32> = self
            .pcm
            .chunks_exact(FRAME)
            .map(|f| {
                let e = f.iter().map(|&s| (s as f32 / 32768.0).powi(2)).sum::<f32>() / FRAME as f32;
                10.0 * libm::log10f(e.max(1e-10))
            })
            .collect();
        let ms_to_frame = |ms: u32| (ms / FRAME_MS) as usize;
        if frames.len() < ms_to_frame(self.duration_ms()) {
            return Err(VoiceFailure::TooShort);
        }
        // The noise floor: a low percentile of the lead-in.
        let lead = ms_to_frame(c.lead_ms).min(frames.len());
        let mut quiet: Vec<f32> = frames[..lead].to_vec();
        quiet.sort_by(|a, b| a.partial_cmp(b).unwrap_or(core::cmp::Ordering::Equal));
        let floor = quiet.get(quiet.len() / 5).copied().unwrap_or(-90.0);
        let threshold = (floor + c.above_noise_db).max(c.min_speech_dbfs);
        let speech: Vec<bool> = frames.iter().map(|&e| e > threshold).collect();

        let lead_speech = speech[..lead].iter().filter(|s| **s).count() as f32 / lead.max(1) as f32;
        if lead_speech > c.max_lead_speech {
            return Err(VoiceFailure::NoisyStart);
        }
        let mut segments = Vec::with_capacity(self.schedule.len());
        for (i, &(_, at)) in self.schedule.iter().enumerate() {
            // Pause just before this digit appears (after the first).
            if i > 0 {
                let from = ms_to_frame(at.saturating_sub(300));
                let to = ms_to_frame(at + c.onset_min_ms).min(speech.len());
                let need = ms_to_frame(c.gap_ms).max(1);
                let mut run = 0;
                let paused = speech[from..to].iter().any(|s| {
                    run = if *s { 0 } else { run + 1 };
                    run >= need
                });
                if !paused {
                    return Err(VoiceFailure::NoPause);
                }
            }
            let onset_from = ms_to_frame(at + c.onset_min_ms);
            let onset_to = ms_to_frame(at + c.onset_max_ms).min(speech.len());
            let Some(onset) = (onset_from..onset_to).find(|&f| speech[f]) else {
                return Err(VoiceFailure::Missed);
            };
            let window_end = self
                .schedule
                .get(i + 1)
                .map(|&(_, next)| ms_to_frame(next))
                .unwrap_or(ms_to_frame(at + c.step_min_ms))
                .min(speech.len());
            let spoken = speech[onset..window_end].iter().filter(|s| **s).count();
            if (spoken as u32) * FRAME_MS < c.min_speech_ms {
                return Err(VoiceFailure::Missed);
            }
            let last = (onset..window_end).rev().find(|&f| speech[f]).unwrap_or(onset);
            segments.push((onset * FRAME, ((last + 1) * FRAME).min(self.pcm.len())));
        }
        Ok(segments)
    }

    /// Embed each digit's speech, check they are one speaker, project, prove
    /// and compute the attestation challenge. Only after a passed recording.
    pub fn finish(
        &self,
        model: &VoiceModel,
        pk: &ProverKey,
        projection_seed: &[u8; 32],
        owner_pubkey: &[u8],
        app_address: &str,
    ) -> Result<Enrollment, EnrollError> {
        if self.phase != VoicePhase::Done {
            return Err(EnrollError::NotLive);
        }
        let mut embeddings = Vec::with_capacity(self.segments.len());
        for &(a, b) in &self.segments {
            embeddings.push(model.embed(&self.pcm[a..b])?);
        }
        let dim = embeddings[0].len();
        if dim == 0 || embeddings.iter().any(|e| e.len() != dim || e.iter().any(|v| !v.is_finite())) {
            return Err(EnrollError::Model("bad embedding".into()));
        }
        let mut min_sim = 1.0f32;
        for i in 0..embeddings.len() {
            for j in i + 1..embeddings.len() {
                min_sim = min_sim.min(cosine(&embeddings[i], &embeddings[j]));
            }
        }
        if !(min_sim >= self.cfg.min_similarity) {
            return Err(EnrollError::NotSameSpeaker { min_similarity: min_sim });
        }
        let mut mean = alloc::vec![0.0f32; dim];
        for e in &embeddings {
            for (m, v) in mean.iter_mut().zip(e) {
                *m += v / embeddings.len() as f32;
            }
        }
        let mut r = seal(&self.challenge, &mean, Modality::Voice, pk, projection_seed, owner_pubkey, app_address)?;
        r.min_similarity = min_sim;
        Ok(r)
    }
}

fn cosine(a: &[f32], b: &[f32]) -> f32 {
    let (mut ab, mut aa, mut bb) = (0.0f32, 0.0f32, 0.0f32);
    for (x, y) in a.iter().zip(b) {
        ab += x * y;
        aa += x * x;
        bb += y * y;
    }
    let d = libm::sqrtf(aa) * libm::sqrtf(bb);
    if d > 0.0 {
        ab / d
    } else {
        0.0
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) const CHALLENGE: [u8; 16] = [3u8; 16];

    /// A recording: quiet background, and a voiced burst (a vowel-like tone)
    /// starting `onset_ms` after each digit appears, lasting `len_ms`.
    pub(crate) fn recording(schedule: &[(u8, u32)], total_ms: u32, onset_ms: u32, len_ms: u32, pitch: f32) -> Vec<i16> {
        let n = (total_ms as usize) * 16;
        let mut pcm: Vec<i16> = (0..n).map(|i| ((i * 7919 % 97) as i16 - 48) * 3).collect(); // faint noise
        for &(d, at) in schedule {
            let start = ((at + onset_ms) as usize) * 16;
            let end = (start + len_ms as usize * 16).min(n);
            for (k, s) in pcm[start..end].iter_mut().enumerate() {
                let t = k as f32 / 16_000.0;
                let env = libm::sinf(core::f32::consts::PI * k as f32 / (end - start) as f32);
                let f = pitch * (1.0 + d as f32 * 0.01);
                *s = (8_000.0 * env * (libm::sinf(2.0 * core::f32::consts::PI * f * t) + 0.5 * libm::sinf(4.0 * core::f32::consts::PI * f * t))) as i16;
            }
        }
        pcm
    }

    // A stand-in speaker model: the snippet's zero-crossing rate and energy
    // shape, so one "voice" (pitch) embeds alike and another doesn't.
    pub(crate) fn speaker(pcm: &[i16]) -> Vec<f32> {
        let zc = pcm.windows(2).filter(|w| (w[0] >= 0) != (w[1] >= 0)).count() as f32 / pcm.len().max(1) as f32;
        alloc::vec![1.0, zc * 50.0, libm::cosf(zc * 300.0), libm::sinf(zc * 300.0)]
    }

    fn run(pcm: &[i16]) -> VoiceEnrollment {
        let mut v = VoiceEnrollment::new(&CHALLENGE, VoiceConfig::default()).unwrap();
        for chunk in pcm.chunks(1600) {
            v.push(chunk);
        }
        v.end();
        v
    }

    fn live() -> Vec<i16> {
        let v = VoiceEnrollment::new(&CHALLENGE, VoiceConfig::default()).unwrap();
        recording(v.schedule(), v.duration_ms() + 200, 350, 600, 180.0)
    }

    #[test]
    fn the_schedule_depends_on_the_challenge() {
        let c = VoiceConfig::default();
        let a = schedule_for(&CHALLENGE, &c);
        assert_eq!(a.len(), 6);
        assert_eq!(a[0].1, c.lead_ms);
        for w in a.windows(2) {
            let gap = w[1].1 - w[0].1;
            assert!((c.step_min_ms..c.step_max_ms).contains(&gap), "{gap}");
        }
        assert_ne!(a, schedule_for(&[4u8; 16], &c));
        assert!(VoiceEnrollment::new(&[0; 4], c).is_err());
    }

    #[test]
    fn speaking_each_digit_on_cue_passes() {
        assert_eq!(run(&live()).phase(), VoicePhase::Done);
    }

    #[test]
    fn a_recording_played_in_one_go_fails() {
        let v = VoiceEnrollment::new(&CHALLENGE, VoiceConfig::default()).unwrap();
        // Six digits read at an even pace, started with the recording:
        // talking during the lead-in, and no fit to the schedule.
        let even: Vec<(u8, u32)> = (0..6).map(|i| (i as u8, 200 + i * 1_100)).collect();
        let pcm = recording(&even, v.duration_ms() + 200, 0, 900, 180.0);
        assert!(matches!(run(&pcm).phase(), VoicePhase::Failed(_)));
    }

    #[test]
    fn silence_late_speech_and_no_pauses_fail() {
        let v = VoiceEnrollment::new(&CHALLENGE, VoiceConfig::default()).unwrap();
        let total = v.duration_ms() + 200;
        let quiet = recording(&[], total, 0, 0, 180.0);
        assert_eq!(run(&quiet).phase(), VoicePhase::Failed(VoiceFailure::Missed));
        let late = recording(v.schedule(), total, 1_450, 400, 180.0);
        assert_eq!(run(&late).phase(), VoicePhase::Failed(VoiceFailure::Missed));
        // Each burst runs into the next digit's appearance.
        let long = recording(v.schedule(), total, 300, 2_200, 180.0);
        assert_eq!(run(&long).phase(), VoicePhase::Failed(VoiceFailure::NoPause));
        let short = &live()[..16_000];
        assert_eq!(run(short).phase(), VoicePhase::Failed(VoiceFailure::TooShort));
    }

    #[test]
    fn talking_before_the_first_digit_fails() {
        let v = VoiceEnrollment::new(&CHALLENGE, VoiceConfig::default()).unwrap();
        let mut pcm = live();
        let early = recording(&[(1, 100)], 1_400, 0, 1_200, 180.0);
        pcm[..early.len()].copy_from_slice(&early);
        assert_eq!(run(&pcm).phase(), VoicePhase::Failed(VoiceFailure::NoisyStart));
        let _ = v;
    }

    #[test]
    fn one_speaker_is_proved_and_two_are_refused() {
        let pk = crate::enroll::tests::pk();
        let v = run(&live());
        let r = v.finish(&VoiceModel::fake(speaker), &pk, &[3; 32], &[9; 32], "0:ab").unwrap();
        assert_eq!(r.modality_id, Modality::Voice.id());
        let vk = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/../keep/vk.bin")).unwrap();
        assert!(crate::verify_projected(&vk, &r.proof, &r.commitment, &r.v_obf, &r.binding).unwrap());

        fn drifting(_: &[i16]) -> Vec<f32> {
            static N: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
            let n = N.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            let mut e = alloc::vec![0.0f32; 6];
            e[n % 6] = 1.0;
            e
        }
        let err = v.finish(&VoiceModel::fake(drifting), &pk, &[3; 32], &[9; 32], "0:ab").unwrap_err();
        assert!(matches!(err, EnrollError::NotSameSpeaker { .. }), "{err:?}");
        assert_eq!(run(&[]).finish(&VoiceModel::fake(speaker), &pk, &[3; 32], &[9; 32], "0:ab").unwrap_err(), EnrollError::NotLive);
    }

    #[cfg(feature = "ml")]
    #[test]
    fn the_real_voice_model_embeds_and_proves_a_recording() {
        let Ok(bytes) = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/../models/voxceleb_ECAPA512_LM.onnx")) else {
            return; // the model isn't checked in
        };
        let model = VoiceModel::load(&bytes).expect("the pinned model");
        let r = run(&live()).finish(&model, &crate::enroll::tests::pk(), &[3; 32], &[9; 32], "0:ab").unwrap();
        assert_eq!(r.modality_id, Modality::Voice.id());
        assert!(r.min_similarity > 0.3, "{}", r.min_similarity);
    }

    #[cfg(feature = "ml")]
    #[test]
    fn only_the_pinned_voice_model_loads() {
        assert!(matches!(VoiceModel::load(b"not a model"), Err(EnrollError::WrongModel)));
    }
}

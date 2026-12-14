//! Pupil light reflex: a liveness check that a print, a patterned contact
//! lens, a glass eye or a replayed video can't pass.
//!
//! A living pupil constricts about a quarter of a second after light reaches
//! the eye and dilates again, more slowly, when it goes. The app turns a
//! visible light on and off on a random schedule drawn from its fresh nonce
//! ([`light_schedule`]) while the scanner records the eye; the pupil's size
//! must follow that schedule ([`pupil_follows`]).
//!
//! - A print or a glass eye doesn't react at all.
//! - A patterned lens covers the iris but not the reflex of the pupil behind
//!   it; the printed pattern doesn't move with it.
//! - A video of a real reaction follows another schedule, and the schedule
//!   is unknown until the session starts.
//!
//! The light needn't come from the iris scanner: light in one eye constricts
//! **both** pupils (the consensual reflex), so the phone's screen or torch
//! lighting the other eye works with any scanner that streams frames. The
//! scanner signs the whole frame sequence for the session
//! ([`capture_statement`](crate::assurance::capture_statement)).
//!
//! Input is the pupil-to-iris radius ratio per frame (from [`segment`]
//! (super::segment)), which doesn't change with the eye's distance; frames
//! without a usable segmentation (blinks) are `None`.

use alloc::vec::Vec;
use sha2::{Digest, Sha256};

pub const REFLEX_DOMAIN: &[u8] = b"HUS-PUPIL-REFLEX-v1";

/// Shortest and longest time the light stays on.
pub const MIN_STEP_MS: u32 = 700;
pub const MAX_STEP_MS: u32 = 1500;
/// Shortest and longest time it stays off: a pupil takes longer to dilate
/// again than to constrict.
pub const MIN_DARK_MS: u32 = 1200;
pub const MAX_DARK_MS: u32 = 2000;
/// Window after a light-on step in which the constriction is measured.
pub const RESPONSE_FROM_MS: u32 = 350;
pub const RESPONSE_TO_MS: u32 = 700;
/// Least relative constriction at every light-on step.
pub const MIN_CONSTRICTION: f32 = 0.08;
/// Least relative dilation at every light-off step.
pub const MIN_DILATION: f32 = 0.05;
/// Least correlation between the pupil's size and the expected response.
pub const MIN_CORRELATION: f32 = 0.85;
/// The pupil's response must come this long after the light changes.
pub const MIN_DELAY_MS: u32 = 150;
pub const MAX_DELAY_MS: u32 = 400;
/// Shortest session: long enough for about five light cycles, so a recorded
/// reaction to another schedule can't line up by chance.
pub const MIN_SESSION_MS: u32 = 12_000;
/// Light-on steps a check needs.
pub const MIN_ONSETS: usize = 4;

/// Whether the stimulus light is on in each frame.
#[derive(Debug, Clone, PartialEq)]
pub struct LightSchedule {
    pub frame_ms: u32,
    pub on: Vec<bool>,
}

impl LightSchedule {
    /// Frames where the light turns on.
    pub fn onsets(&self) -> impl Iterator<Item = usize> + '_ {
        (1..self.on.len()).filter(|&i| self.on[i] && !self.on[i - 1])
    }
}

/// The schedule for a session of `frames` frames of `frame_ms` each: off
/// first, then alternating, each light step lasting a random 0.7–1.5 s and
/// each dark step 1.2–2 s.
pub fn light_schedule(nonce: &[u8; 32], frames: usize, frame_ms: u32) -> LightSchedule {
    let mut on = Vec::with_capacity(frames);
    let mut state = false;
    let mut block = 0u32;
    let mut rand = Vec::new();
    while on.len() < frames {
        if rand.is_empty() {
            let mut h = Sha256::new();
            h.update(REFLEX_DOMAIN);
            h.update(nonce);
            h.update(block.to_le_bytes());
            rand = h.finalize().to_vec();
            block += 1;
        }
        let r = u16::from_le_bytes([rand.pop().unwrap(), rand.pop().unwrap()]) as u32;
        let (lo, hi) = if state {
            (MIN_STEP_MS, MAX_STEP_MS)
        } else {
            (MIN_DARK_MS, MAX_DARK_MS)
        };
        let ms = lo + r % (hi - lo + 1);
        let n = ((ms + frame_ms / 2) / frame_ms).max(1) as usize;
        for _ in 0..n.min(frames - on.len()) {
            on.push(state);
        }
        state = !state;
    }
    LightSchedule { frame_ms, on }
}

/// Why a reflex check failed.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ReflexError {
    /// Frame count differs from the schedule, or too few light-on steps.
    BadSequence,
    /// Too many frames without a pupil.
    TooFewFrames,
    /// The pupil didn't constrict after this light-on frame.
    NoConstriction { onset: usize, constriction: f32 },
    /// The pupil didn't dilate after this light-off frame.
    NoDilation { offset: usize, dilation: f32 },
    /// The pupil moved, but not with the light.
    WrongTiming { correlation: f32, delay_ms: u32 },
}

/// Whether the pupil follows the light: it constricts after every light-on
/// step and dilates after every light-off step, and its size over the whole
/// session correlates with the response the schedule predicts. Steps too
/// close to the end to show a response are skipped.
pub fn pupil_follows(schedule: &LightSchedule, ratios: &[Option<f32>]) -> Result<(), ReflexError> {
    let n = schedule.on.len();
    if ratios.len() != n || n * (schedule.frame_ms as usize) < MIN_SESSION_MS as usize {
        return Err(ReflexError::BadSequence);
    }
    if ratios.iter().filter(|r| r.is_some()).count() < n * 3 / 4 {
        return Err(ReflexError::TooFewFrames);
    }
    let ms = schedule.frame_ms as usize;
    let mean = |from: usize, to: usize| -> Option<f32> {
        let v: Vec<f32> = ratios[from.min(n)..to.min(n)]
            .iter()
            .flatten()
            .copied()
            .collect();
        (!v.is_empty()).then(|| v.iter().sum::<f32>() / v.len() as f32)
    };
    let (from, to) = (
        RESPONSE_FROM_MS as usize / ms,
        RESPONSE_TO_MS as usize / ms + 1,
    );
    let mut onsets = 0;
    for t in 1..n {
        if schedule.on[t] == schedule.on[t - 1] || t + to > n {
            continue;
        }
        let base = mean(t.saturating_sub(250 / ms + 1), t);
        // Dilation is slower: look a little later after the light goes off.
        let (f, e) = if schedule.on[t] {
            (from, to)
        } else {
            (2 * from, (2 * to).min(n - t))
        };
        let resp = mean(t + f, t + e);
        let change = match (base, resp) {
            (Some(b), Some(r)) if b > 0.0 => (b - r) / b,
            _ => 0.0,
        };
        if schedule.on[t] {
            if change < MIN_CONSTRICTION {
                return Err(ReflexError::NoConstriction {
                    onset: t,
                    constriction: change,
                });
            }
            onsets += 1;
        } else if -change < MIN_DILATION {
            return Err(ReflexError::NoDilation {
                offset: t,
                dilation: -change,
            });
        }
    }
    if onsets < MIN_ONSETS {
        return Err(ReflexError::BadSequence);
    }
    let correlation = correlation(schedule, ratios);
    let delay = best_delay_ms(schedule, ratios);
    if correlation < MIN_CORRELATION || !(MIN_DELAY_MS..=MAX_DELAY_MS).contains(&delay) {
        return Err(ReflexError::WrongTiming {
            correlation,
            delay_ms: delay,
        });
    }
    Ok(())
}

/// Correlation of the pupil's constriction with the response the schedule
/// predicts: the light, delayed 250 ms, through a lag of 250 ms when
/// constricting and 600 ms when dilating.
pub fn correlation(schedule: &LightSchedule, ratios: &[Option<f32>]) -> f32 {
    correlation_at(schedule, ratios, 250 / schedule.frame_ms as usize)
}

/// The delay (ms) at which the pupil's size correlates best with the
/// schedule, searched over 0–1.5 s. A living pupil responds after about a
/// quarter of a second.
pub fn best_delay_ms(schedule: &LightSchedule, ratios: &[Option<f32>]) -> u32 {
    let ms = schedule.frame_ms as usize;
    let (mut best, mut at) = (f32::MIN, 0);
    for d in 0..=1500 / ms {
        let c = correlation_at(schedule, ratios, d);
        if c > best {
            best = c;
            at = d;
        }
    }
    (at * ms) as u32
}

fn correlation_at(schedule: &LightSchedule, ratios: &[Option<f32>], delay: usize) -> f32 {
    let ms = schedule.frame_ms as usize;
    let mut level = 0.0f32;
    let expected = (0..schedule.on.len()).map(|i| {
        let target = if i >= delay && schedule.on[i - delay] {
            1.0
        } else {
            0.0
        };
        let tau = if target > level { 250.0 } else { 600.0 };
        level += (target - level) * (1.0 - libm::expf(-(ms as f32) / tau));
        level
    });
    let pairs: Vec<(f32, f32)> = expected
        .zip(ratios)
        .filter_map(|(e, r)| r.map(|r| (e, -r)))
        .collect();
    pearson(&pairs)
}

fn pearson(p: &[(f32, f32)]) -> f32 {
    let n = p.len() as f32;
    let (mx, my) = (
        p.iter().map(|a| a.0).sum::<f32>() / n,
        p.iter().map(|a| a.1).sum::<f32>() / n,
    );
    let (mut sxy, mut sxx, mut syy) = (0.0, 0.0, 0.0);
    for (x, y) in p {
        sxy += (x - mx) * (y - my);
        sxx += (x - mx) * (x - mx);
        syy += (y - my) * (y - my);
    }
    if sxx <= 0.0 || syy <= 0.0 {
        return 0.0;
    }
    sxy / libm::sqrtf(sxx * syy)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FRAME_MS: u32 = 33;
    const FRAMES: usize = 370; // about 12.2 s

    struct Noise(u64);
    impl Noise {
        fn next(&mut self) -> f32 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 % 10_000) as f32 / 10_000.0 - 0.5
        }
    }

    /// A living pupil driven by `light`: ratio 0.45 in the dark, 0.30 lit,
    /// 220–280 ms latency, slow natural fluctuation (hippus) and noise.
    fn live_pupil(light: &[bool], seed: u64) -> Vec<Option<f32>> {
        let mut rng = Noise(seed | 1);
        let delay = 8usize; // 264 ms
        let mut r = 0.45f32;
        (0..light.len())
            .map(|i| {
                let lit = i >= delay && light[i - delay];
                let target = if lit { 0.30 } else { 0.45 };
                let tau = if lit { 230.0 } else { 650.0 };
                r += (target - r) * (1.0 - libm::expf(-(FRAME_MS as f32) / tau));
                let hippus = 0.01 * libm::sinf(i as f32 * 0.05 + seed as f32);
                if i % 61 == 30 {
                    None // a blink
                } else {
                    Some(r + hippus + 0.004 * rng.next())
                }
            })
            .collect()
    }

    #[test]
    fn a_living_eye_follows_its_schedule() {
        for seed in 0..40u8 {
            let s = light_schedule(&[seed; 32], FRAMES, FRAME_MS);
            assert!(s.onsets().count() >= MIN_ONSETS);
            assert_eq!(
                pupil_follows(&s, &live_pupil(&s.on, seed as u64 + 1)),
                Ok(()),
                "seed {seed}"
            );
        }
    }

    #[test]
    fn a_print_or_a_glass_eye_does_not_react() {
        let s = light_schedule(&[1; 32], FRAMES, FRAME_MS);
        let mut rng = Noise(5);
        let still: Vec<Option<f32>> = (0..FRAMES)
            .map(|_| Some(0.40 + 0.004 * rng.next()))
            .collect();
        assert!(matches!(
            pupil_follows(&s, &still),
            Err(ReflexError::NoConstriction { .. })
        ));
    }

    #[test]
    fn a_replayed_reaction_to_another_schedule_fails() {
        // Synthetic measurement: about 1 in 13 recorded reactions lines up
        // with a fresh schedule well enough to pass. Retries need fresh
        // sessions, which the scanner usage quota limits, and a scanner
        // imaging in near-infrared doesn't see a screen's picture at all.
        let mut caught = 0;
        for seed in 0..40u8 {
            let now = light_schedule(&[seed; 32], FRAMES, FRAME_MS);
            let recorded = light_schedule(&[seed + 100; 32], FRAMES, FRAME_MS);
            if pupil_follows(&now, &live_pupil(&recorded.on, seed as u64)).is_err() {
                caught += 1;
            }
        }
        assert!(caught >= 36, "only {caught} of 40 replays caught");
    }

    #[test]
    fn a_regularly_pulsing_video_fails() {
        let s = light_schedule(&[4; 32], FRAMES, FRAME_MS);
        let pulse: Vec<bool> = (0..FRAMES).map(|i| (i / 33) % 2 == 1).collect();
        assert!(pupil_follows(&s, &live_pupil(&pulse, 9)).is_err());
    }

    #[test]
    #[ignore = "diagnostic"]
    fn correlations() {
        for seed in 0..40u8 {
            let s = light_schedule(&[seed; 32], FRAMES, FRAME_MS);
            let live = pupil_follows(&s, &live_pupil(&s.on, seed as u64 + 1));
            let other = light_schedule(&[seed + 100; 32], FRAMES, FRAME_MS);
            let replay = pupil_follows(&s, &live_pupil(&other.on, seed as u64));
            let pulse: Vec<bool> = (0..FRAMES)
                .map(|i| (i / (30 + seed as usize)) % 2 == 1)
                .collect();
            let p = pupil_follows(&s, &live_pupil(&pulse, 9));
            let c = (
                correlation(&s, &live_pupil(&s.on, seed as u64 + 1)),
                correlation(&s, &live_pupil(&other.on, seed as u64)),
                best_delay_ms(&s, &live_pupil(&s.on, seed as u64 + 1)),
                best_delay_ms(&s, &live_pupil(&other.on, seed as u64)),
            );
            std::println!(
                "{seed}: {c:.2?} live {} replay {} pulse {}",
                live.is_ok(),
                replay.is_ok(),
                p.is_ok()
            );
        }
    }

    #[test]
    fn schedules_differ_and_have_bounded_steps() {
        let a = light_schedule(&[5; 32], FRAMES, FRAME_MS);
        let b = light_schedule(&[6; 32], FRAMES, FRAME_MS);
        assert_ne!(a.on, b.on);
        assert_eq!(a.on.len(), FRAMES);
        let mut run = 1;
        for i in 1..FRAMES {
            if a.on[i] == a.on[i - 1] {
                run += 1;
            } else {
                let (lo, hi) = if a.on[i - 1] {
                    (MIN_STEP_MS, MAX_STEP_MS)
                } else {
                    (MIN_DARK_MS, MAX_DARK_MS)
                };
                assert!(
                    run * FRAME_MS >= lo - FRAME_MS && run * FRAME_MS <= hi + FRAME_MS,
                    "{run}"
                );
                run = 1;
            }
        }
        // Wrong length, too few frames.
        assert_eq!(
            pupil_follows(&a, &[Some(0.4); 10]),
            Err(ReflexError::BadSequence)
        );
        let short = light_schedule(&[5; 32], 200, FRAME_MS);
        assert_eq!(
            pupil_follows(&short, &live_pupil(&short.on, 1)),
            Err(ReflexError::BadSequence)
        );
        assert_eq!(
            pupil_follows(&a, &alloc::vec![None; FRAMES]),
            Err(ReflexError::TooFewFrames)
        );
    }
}

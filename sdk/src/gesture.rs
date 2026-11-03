//! Touch-gesture enrolment: the person traces a pattern derived from the
//! verifier's single-use challenge on a 3×3 dot grid the app draws, twice,
//! and the stroke dynamics (speed, curvature, pressure) are the biometric.
//!
//! The app reports every touch point of each stroke in grid coordinates
//! (0–1 across the grid, so phones of any size agree) with pressure and a
//! millisecond timestamp. HUS decides which dots were hit and whether it
//! looks like a finger: a script that draws straight lines at constant speed,
//! or replays a stroke from another session (wrong pattern), is refused.
//! Like typing, it tells people apart only weakly; it adds to the face.

use alloc::vec::Vec;

use crate::config::Modality;
use crate::enroll::{seal, EnrollError, Enrollment};
use crate::extract::{Extractor, TouchExtractor};
use crate::prover::ProverKey;

/// Grid units per grid width in the stored features (touch features are
/// scaled for screen-like units).
const UNITS: f32 = 300.0;

#[derive(Debug, Clone, Copy)]
pub struct GestureConfig {
    /// Dots in the pattern (distinct, out of 9).
    pub dots: usize,
    /// How many times the pattern is traced.
    pub repeats: usize,
    /// A dot is hit when the finger comes within this distance of its centre
    /// (grid units, 0–1).
    pub hit_radius: f32,
    pub min_points: usize,
    pub min_stroke_ms: u64,
    pub max_stroke_ms: u64,
    pub max_total_ms: u64,
    /// Lowest coefficient of variation of the speed along a stroke.
    pub min_speed_cv: f32,
    /// Lowest average distance of the path from the straight lines between
    /// the dots it hit (grid units): a finger never draws ruler lines.
    pub min_wobble: f32,
    /// Strokes that miss the pattern before the session fails.
    pub max_restarts: u32,
}

impl Default for GestureConfig {
    fn default() -> Self {
        GestureConfig {
            dots: 5,
            repeats: 2,
            hit_radius: 0.12,
            min_points: 20,
            min_stroke_ms: 500,
            max_stroke_ms: 15_000,
            max_total_ms: 120_000,
            min_speed_cv: 0.15,
            min_wobble: 0.004,
            max_restarts: 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GestureFailure {
    TooManyMistakes,
    TooSlow,
    Robotic,
}

impl GestureFailure {
    pub fn id(self) -> u32 {
        match self {
            GestureFailure::TooManyMistakes => 1,
            GestureFailure::TooSlow => 2,
            GestureFailure::Robotic => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GesturePhase {
    Drawing,
    Done,
    Failed(GestureFailure),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GestureStatus {
    pub phase: GesturePhase,
    /// Strokes accepted so far.
    pub strokes: usize,
    pub total: usize,
    /// The last stroke missed the pattern (or looked machine-drawn) and must
    /// be drawn again.
    pub retry: bool,
}

/// Centre of dot `i` (0–8, row by row) in grid units.
pub fn dot_centre(i: u8) -> (f32, f32) {
    let (r, c) = (i / 3, i % 3);
    ((c as f32 + 0.5) / 3.0, (r as f32 + 0.5) / 3.0)
}

/// The pattern for one challenge: a walk over the grid driven by
/// `SHA-256("hus.gesture.v1" ‖ challenge)`. Each step goes to an unvisited
/// dot whose straight line from the last one passes over no other dot, so
/// a finger tracing it hits exactly the pattern's dots.
pub fn pattern_for(challenge: &[u8], n: usize) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    let n = n.clamp(3, 6);
    let mut h = Sha256::new();
    h.update(b"hus.gesture.v1");
    h.update(challenge);
    let d = h.finalize();
    let clear = |a: u8, b: u8| {
        (0..9u8).filter(|&o| o != a && o != b).all(|o| seg_dist(dot_centre(o), dot_centre(a), dot_centre(b)) > 0.15)
    };
    // Every start leads to a walk of up to 6 dots; try starts in hash order.
    for k in 0..9usize {
        let mut path = alloc::vec![((d[0] as usize + k) % 9) as u8];
        let mut i = 1;
        while path.len() < n {
            let last = *path.last().expect("not empty");
            let options: Vec<u8> = (0..9u8).filter(|o| !path.contains(o) && clear(last, *o)).collect();
            if options.is_empty() {
                break;
            }
            path.push(options[d[i % 32] as usize % options.len()]);
            i += 1;
        }
        if path.len() == n {
            return path;
        }
    }
    unreachable!("a 3×3 grid always has such a walk")
}

#[derive(Debug, Clone, Copy)]
struct Point {
    x: f32,
    y: f32,
    p: f32,
    t: u64,
}

pub struct GestureEnrollment {
    cfg: GestureConfig,
    challenge: Vec<u8>,
    pattern: Vec<u8>,
    current: Vec<Point>,
    strokes: Vec<Vec<Point>>,
    first_t: Option<u64>,
    restarts: u32,
    retry: bool,
    phase: GesturePhase,
}

impl GestureEnrollment {
    pub fn new(challenge: &[u8], cfg: GestureConfig) -> Result<Self, EnrollError> {
        if challenge.len() < 16 {
            return Err(EnrollError::BadChallenge);
        }
        Ok(GestureEnrollment {
            pattern: pattern_for(challenge, cfg.dots),
            cfg,
            challenge: challenge.to_vec(),
            current: Vec::new(),
            strokes: Vec::new(),
            first_t: None,
            restarts: 0,
            retry: false,
            phase: GesturePhase::Drawing,
        })
    }

    /// The dots to trace, in order (0–8, row by row).
    pub fn pattern(&self) -> &[u8] {
        &self.pattern
    }

    pub fn status(&self) -> GestureStatus {
        GestureStatus { phase: self.phase, strokes: self.strokes.len(), total: self.cfg.repeats, retry: self.retry }
    }

    /// One touch point of the stroke being drawn: grid coordinates 0–1,
    /// pressure (0 when the screen doesn't report it), milliseconds.
    pub fn point(&mut self, x: f32, y: f32, pressure: f32, t_ms: u64) {
        if self.phase != GesturePhase::Drawing || !x.is_finite() || !y.is_finite() {
            return;
        }
        if let Some(last) = self.current.last() {
            if t_ms <= last.t {
                return;
            }
        }
        let p = if pressure.is_finite() { pressure.clamp(0.0, 1.0) } else { 0.0 };
        self.current.push(Point { x, y, p, t: t_ms });
    }

    /// The finger lifted: judge the stroke.
    pub fn end_stroke(&mut self) -> GestureStatus {
        if self.phase != GesturePhase::Drawing {
            return self.status();
        }
        let stroke = core::mem::take(&mut self.current);
        self.retry = false;
        let Some(first) = stroke.first() else { return self.status() };
        let start = *self.first_t.get_or_insert(first.t);
        if stroke.last().map(|p| p.t - start).unwrap_or(0) > self.cfg.max_total_ms {
            return self.fail(GestureFailure::TooSlow);
        }
        match self.judge(&stroke) {
            Ok(()) => {
                self.strokes.push(stroke);
                if self.strokes.len() == self.cfg.repeats {
                    if !self.alike() {
                        return self.miss(true);
                    }
                    self.phase = GesturePhase::Done;
                }
                self.status()
            }
            Err(robotic) => self.miss(robotic),
        }
    }

    fn fail(&mut self, f: GestureFailure) -> GestureStatus {
        self.phase = GesturePhase::Failed(f);
        self.strokes.clear();
        self.status()
    }

    fn miss(&mut self, robotic: bool) -> GestureStatus {
        self.restarts += 1;
        if self.restarts > self.cfg.max_restarts {
            return self.fail(if robotic { GestureFailure::Robotic } else { GestureFailure::TooManyMistakes });
        }
        if robotic {
            self.strokes.clear();
        }
        self.retry = true;
        self.status()
    }

    /// Ok, or Err(true) for a machine-looking stroke, Err(false) for a
    /// stroke that missed the pattern.
    fn judge(&self, s: &[Point]) -> Result<(), bool> {
        let c = self.cfg;
        // The dots entered, in order, each counted once when first entered.
        let mut hit: Vec<u8> = Vec::new();
        let mut inside: Option<u8> = None;
        for p in s {
            let now = (0..9u8).find(|&i| {
                let (cx, cy) = dot_centre(i);
                (p.x - cx) * (p.x - cx) + (p.y - cy) * (p.y - cy) <= c.hit_radius * c.hit_radius
            });
            if now != inside {
                if let Some(d) = now {
                    if hit.last() != Some(&d) {
                        hit.push(d);
                    }
                }
                inside = now;
            }
        }
        if hit != self.pattern {
            return Err(false);
        }
        let dur = s[s.len() - 1].t - s[0].t;
        if s.len() < c.min_points || dur < c.min_stroke_ms || dur > c.max_stroke_ms {
            return Err(true);
        }
        // Speed varies along a real stroke (slow at turns, fast between).
        let speeds: Vec<f32> = s
            .windows(2)
            .map(|w| libm::sqrtf((w[1].x - w[0].x).powi(2) + (w[1].y - w[0].y).powi(2)) / (w[1].t - w[0].t) as f32)
            .collect();
        let (m, sd) = mean_std(&speeds);
        if !(m > 0.0 && sd / m >= c.min_speed_cv) {
            return Err(true);
        }
        // A finger wobbles off the straight lines between the dots.
        let wobble = s
            .iter()
            .map(|p| {
                self.pattern
                    .windows(2)
                    .map(|w| seg_dist((p.x, p.y), dot_centre(w[0]), dot_centre(w[1])))
                    .fold(f32::INFINITY, f32::min)
            })
            .sum::<f32>()
            / s.len() as f32;
        if wobble < c.min_wobble {
            return Err(true);
        }
        Ok(())
    }

    /// The traces of one person drawing one pattern take roughly the same
    /// time: a replayed or machine-made second stroke rarely does.
    fn alike(&self) -> bool {
        let durs: Vec<f32> = self.strokes.iter().map(|s| (s[s.len() - 1].t - s[0].t) as f32).collect();
        let (lo, hi) = durs.iter().fold((f32::INFINITY, 0.0f32), |(lo, hi), d| (lo.min(*d), hi.max(*d)));
        lo > 0.0 && hi / lo <= 3.0
    }

    /// The stroke features (averaged over the traces), projected, proved,
    /// with the attestation challenge. Only once the pattern was traced.
    pub fn finish(
        &self,
        pk: &ProverKey,
        projection_seed: &[u8; 32],
        owner_pubkey: &[u8],
        app_address: &str,
    ) -> Result<Enrollment, EnrollError> {
        if self.phase != GesturePhase::Done {
            return Err(EnrollError::NotLive);
        }
        let mut mean: Vec<f32> = Vec::new();
        for s in &self.strokes {
            let mut data = Vec::with_capacity(s.len() * 20);
            for p in s {
                data.extend_from_slice(&(p.x * UNITS).to_le_bytes());
                data.extend_from_slice(&(p.y * UNITS).to_le_bytes());
                data.extend_from_slice(&p.p.to_le_bytes());
                data.extend_from_slice(&(p.t - s[0].t).to_le_bytes());
            }
            let capture = crate::capture::RawCapture {
                meta: crate::capture::CaptureMeta {
                    modality: Modality::TouchGesture,
                    width: 0,
                    height: 0,
                    sample_rate: 0,
                    timestamp_ms: s[0].t,
                    duration_ms: (s[s.len() - 1].t - s[0].t) as u32,
                },
                data,
            };
            let e = TouchExtractor.extract(&capture).map_err(|e| EnrollError::Model(alloc::format!("{e:?}")))?;
            if mean.is_empty() {
                mean = alloc::vec![0.0; e.vector.len()];
            }
            for (m, v) in mean.iter_mut().zip(&e.vector) {
                *m += v / self.strokes.len() as f32;
            }
        }
        seal(&self.challenge, &mean, Modality::TouchGesture, pk, projection_seed, owner_pubkey, app_address)
    }
}

fn mean_std(v: &[f32]) -> (f32, f32) {
    if v.is_empty() {
        return (0.0, 0.0);
    }
    let m = v.iter().sum::<f32>() / v.len() as f32;
    let var = v.iter().map(|x| (x - m) * (x - m)).sum::<f32>() / v.len() as f32;
    (m, libm::sqrtf(var))
}

/// Distance from `p` to the segment `a`–`b`.
fn seg_dist(p: (f32, f32), a: (f32, f32), b: (f32, f32)) -> f32 {
    let (dx, dy) = (b.0 - a.0, b.1 - a.1);
    let len2 = dx * dx + dy * dy;
    let t = if len2 > 0.0 { (((p.0 - a.0) * dx + (p.1 - a.1) * dy) / len2).clamp(0.0, 1.0) } else { 0.0 };
    let (qx, qy) = (a.0 + t * dx, a.1 + t * dy);
    libm::sqrtf((p.0 - qx).powi(2) + (p.1 - qy).powi(2))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    const CHALLENGE: [u8; 16] = [9u8; 16];

    /// A finger tracing `pattern`: wobbling off the lines, slowing at dots.
    pub(crate) fn trace(pattern: &[u8], t0: u64, wobble: f32, uniform: bool) -> Vec<(f32, f32, f32, u64)> {
        let mut out = Vec::new();
        let mut t = t0;
        for w in pattern.windows(2) {
            let (a, b) = (dot_centre(w[0]), dot_centre(w[1]));
            for k in 0..12 {
                let f = k as f32 / 12.0;
                let off = wobble * libm::sinf(f * 3.1 + w[0] as f32);
                // Perpendicular offset.
                let (dx, dy) = (b.0 - a.0, b.1 - a.1);
                let len = libm::sqrtf(dx * dx + dy * dy);
                let (nx, ny) = (-dy / len, dx / len);
                out.push((a.0 + dx * f + nx * off, a.1 + dy * f + ny * off, 0.4 + 0.1 * f, t));
                t += if uniform { 20 } else { 12 + (libm::sinf(f * 3.14) * 25.0) as u64 };
            }
        }
        let last = dot_centre(*pattern.last().unwrap());
        out.push((last.0, last.1, 0.3, t));
        out
    }

    fn draw(g: &mut GestureEnrollment, pts: &[(f32, f32, f32, u64)]) -> GestureStatus {
        for &(x, y, p, t) in pts {
            g.point(x, y, p, t);
        }
        g.end_stroke()
    }

    #[test]
    fn the_pattern_depends_on_the_challenge() {
        let a = pattern_for(&CHALLENGE, 5);
        assert_eq!(a.len(), 5);
        let mut d = a.clone();
        d.sort();
        d.dedup();
        assert_eq!(d.len(), 5);
        assert_ne!(a, pattern_for(&[1u8; 16], 5));
        assert!(GestureEnrollment::new(&[1; 4], GestureConfig::default()).is_err());
    }

    #[test]
    fn every_pattern_is_traceable_without_passing_over_another_dot() {
        for i in 0..500u32 {
            let mut c = [0u8; 16];
            c[..4].copy_from_slice(&i.to_le_bytes());
            let p = pattern_for(&c, 5);
            assert_eq!(p.len(), 5);
            for w in p.windows(2) {
                for o in (0..9u8).filter(|o| *o != w[0] && *o != w[1]) {
                    assert!(seg_dist(dot_centre(o), dot_centre(w[0]), dot_centre(w[1])) > 0.15, "{p:?}");
                }
            }
        }
    }

    #[test]
    fn a_finger_tracing_the_pattern_twice_passes() {
        let mut g = GestureEnrollment::new(&CHALLENGE, GestureConfig::default()).unwrap();
        let p = g.pattern().to_vec();
        assert_eq!(draw(&mut g, &trace(&p, 1_000, 0.02, false)).strokes, 1);
        let s = draw(&mut g, &trace(&p, 5_000, 0.025, false));
        assert_eq!(s.phase, GesturePhase::Done, "{s:?}");
    }

    #[test]
    fn the_wrong_pattern_is_drawn_again_and_too_many_misses_fail() {
        let mut g = GestureEnrollment::new(&CHALLENGE, GestureConfig::default()).unwrap();
        let mut wrong = g.pattern().to_vec();
        wrong.reverse();
        let s = draw(&mut g, &trace(&wrong, 1_000, 0.02, false));
        assert!(s.retry && s.strokes == 0 && s.phase == GesturePhase::Drawing);
        for i in 0..3 {
            draw(&mut g, &trace(&wrong, 3_000 + i * 2_000, 0.02, false));
        }
        assert_eq!(g.status().phase, GesturePhase::Failed(GestureFailure::TooManyMistakes));
    }

    #[test]
    fn ruler_lines_at_constant_speed_are_refused() {
        let mut g = GestureEnrollment::new(&CHALLENGE, GestureConfig::default()).unwrap();
        let p = g.pattern().to_vec();
        let s = draw(&mut g, &trace(&p, 1_000, 0.0, true));
        assert!(s.retry, "{s:?}");
        assert_eq!(s.strokes, 0);
        // Straight but with varying speed: still refused (no wobble).
        let s = draw(&mut g, &trace(&p, 4_000, 0.0, false));
        assert!(s.retry);
    }

    #[test]
    fn finish_needs_both_traces_and_gives_a_request_the_verifier_accepts() {
        let mut g = GestureEnrollment::new(&CHALLENGE, GestureConfig::default()).unwrap();
        let pk = crate::enroll::tests::pk();
        assert_eq!(g.finish(&pk, &[1; 32], &[2; 32], "0:ab").unwrap_err(), EnrollError::NotLive);
        let p = g.pattern().to_vec();
        draw(&mut g, &trace(&p, 1_000, 0.02, false));
        draw(&mut g, &trace(&p, 5_000, 0.03, false));
        let r = g.finish(&pk, &[3; 32], &[9; 32], "0:ab").unwrap();
        assert_eq!(r.modality_id, Modality::TouchGesture.id());
        let vk = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/../keep/vk.bin")).unwrap();
        assert!(crate::verify_projected(&vk, &r.proof, &r.commitment, &r.v_obf, &r.binding).unwrap());
    }
}

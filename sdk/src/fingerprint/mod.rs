//! Fingerprint recognition for 500 ppi images from the enrolment agent's
//! USB scanner.
//!
//! ```text
//! FingerImage ─enhance─▶ foreground, orientation, ridge period,
//!                        Gabor-enhanced binary ridges
//!             ─minutiae─▶ thinned ridges → endings and bifurcations
//! FingerTemplate::compare ─▶ minutiae paired under the best alignment
//! ```
//!
//! Pure Rust, no model, `no_std`, so it runs the same on the agent's
//! Android device as in tests. [`FINGER_MATCH_MIN`] and [`FINGER_MIN_SCORE`]
//! still have to be calibrated on images from our scanner. Matching works on
//! minutiae sets; the fixed-length code the on-chain registry needs comes
//! next.

mod enhance;
mod image;
mod matcher;
mod minutiae;
#[cfg(test)]
pub(crate) mod synth;

use alloc::vec::Vec;
use core::f32::consts::PI;

pub use image::{FingerImage, MAX_SIZE, MIN_SIZE};
pub use matcher::{FingerMatch, FINGER_MATCH_MIN, FINGER_MIN_SCORE};
pub use minutiae::{Minutia, MinutiaKind, MAX_MINUTIAE};

/// Fewer minutiae than this can't support a 12-point match.
pub const MIN_MINUTIAE: usize = 12;

#[derive(Debug, Clone, PartialEq)]
pub enum FingerError {
    ImageSize,
    /// Pixel buffer doesn't match the stated size.
    BadImage,
    /// No finger on the scanner, or too little of one.
    NoFinger,
    TooFewMinutiae { found: usize },
    /// Serialized template is malformed.
    BadTemplate,
}

impl core::fmt::Display for FingerError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            FingerError::ImageSize => write!(f, "image must be {MIN_SIZE}–{MAX_SIZE} px each way"),
            FingerError::BadImage => write!(f, "pixel buffer doesn't match the image size"),
            FingerError::NoFinger => write!(f, "no finger on the scanner"),
            FingerError::TooFewMinutiae { found } => {
                write!(f, "only {found} minutiae found (need {MIN_MINUTIAE})")
            }
            FingerError::BadTemplate => write!(f, "malformed fingerprint template"),
        }
    }
}

/// A finger's minutiae, quantized as they are stored: whole pixels and
/// angles in 256 steps.
#[derive(Debug, Clone, PartialEq)]
pub struct FingerTemplate {
    width: u16,
    height: u16,
    minutiae: Vec<Minutia>,
}

const MAGIC: [u8; 2] = *b"FP";
const VERSION: u8 = 1;
const ANGLE_STEP: f32 = 2.0 * PI / 256.0;

fn quantize(m: &Minutia) -> (u16, u16, u8, u8) {
    let a = (libm::roundf(m.angle / ANGLE_STEP) as i32).rem_euclid(256) as u8;
    let kind = match m.kind {
        MinutiaKind::Ending => 0,
        MinutiaKind::Bifurcation => 1,
    };
    (libm::roundf(m.x) as u16, libm::roundf(m.y) as u16, a, kind)
}

fn dequantize(x: u16, y: u16, a: u8, kind: MinutiaKind) -> Minutia {
    Minutia { x: x as f32, y: y as f32, angle: a as f32 * ANGLE_STEP, kind }
}

impl FingerTemplate {
    fn new(width: usize, height: usize, minutiae: &[Minutia]) -> Self {
        let minutiae = minutiae
            .iter()
            .map(|m| {
                let (x, y, a, _) = quantize(m);
                dequantize(x, y, a, m.kind)
            })
            .collect();
        FingerTemplate { width: width as u16, height: height as u16, minutiae }
    }

    pub fn minutiae(&self) -> &[Minutia] {
        &self.minutiae
    }

    pub fn compare(&self, other: &FingerTemplate) -> FingerMatch {
        matcher::compare(&self.minutiae, &other.minutiae)
    }

    /// `"FP"`, version, width and height (u16 LE), count (u8), then per
    /// minutia x, y (u16 LE), angle (u8, 256 steps), kind (u8: 0 ending,
    /// 1 bifurcation).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + 6 * self.minutiae.len());
        out.extend_from_slice(&MAGIC);
        out.push(VERSION);
        out.extend_from_slice(&self.width.to_le_bytes());
        out.extend_from_slice(&self.height.to_le_bytes());
        out.push(self.minutiae.len() as u8);
        for m in &self.minutiae {
            let (x, y, a, k) = quantize(m);
            out.extend_from_slice(&x.to_le_bytes());
            out.extend_from_slice(&y.to_le_bytes());
            out.push(a);
            out.push(k);
        }
        out
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, FingerError> {
        if b.len() < 8 || b[..2] != MAGIC || b[2] != VERSION {
            return Err(FingerError::BadTemplate);
        }
        let width = u16::from_le_bytes([b[3], b[4]]);
        let height = u16::from_le_bytes([b[5], b[6]]);
        let n = b[7] as usize;
        if n > MAX_MINUTIAE || b.len() != 8 + 6 * n {
            return Err(FingerError::BadTemplate);
        }
        let mut minutiae = Vec::with_capacity(n);
        for r in b[8..].chunks_exact(6) {
            let (x, y) = (u16::from_le_bytes([r[0], r[1]]), u16::from_le_bytes([r[2], r[3]]));
            let kind = match r[5] {
                0 => MinutiaKind::Ending,
                1 => MinutiaKind::Bifurcation,
                _ => return Err(FingerError::BadTemplate),
            };
            if x >= width || y >= height {
                return Err(FingerError::BadTemplate);
            }
            minutiae.push(dequantize(x, y, r[4], kind));
        }
        Ok(FingerTemplate { width, height, minutiae })
    }
}

/// The whole pipeline: enhance, extract minutiae, quantize.
pub fn fingerprint_template(img: &FingerImage) -> Result<FingerTemplate, FingerError> {
    let prepared = enhance::prepare(img)?;
    let minutiae = minutiae::extract(&prepared);
    if minutiae.len() < MIN_MINUTIAE {
        return Err(FingerError::TooFewMinutiae { found: minutiae.len() });
    }
    Ok(FingerTemplate::new(img.width(), img.height(), &minutiae))
}

#[cfg(test)]
mod tests {
    use super::synth::{impression, master, Master, Press, IMP_H, IMP_W};
    use super::*;

    fn template_of(m: &Master, p: &Press) -> FingerTemplate {
        let px = impression(m, p);
        fingerprint_template(&FingerImage::new(IMP_W, IMP_H, &px).unwrap()).unwrap()
    }

    fn other_press() -> Press {
        Press { rotation: 0.2, dx: 12.0, dy: -10.0, distortion: 2.0, noise: 10.0, dry: 0.3, seed: 2 }
    }

    #[test]
    fn minutiae_counts_are_plausible() {
        for seed in 0..3u64 {
            let t = template_of(&master(seed), &Press::clean());
            let n = t.minutiae().len();
            assert!((20..=MAX_MINUTIAE).contains(&n), "finger {seed} (class {}): {n} minutiae", seed % 3);
        }
    }

    #[test]
    fn the_same_finger_matches_across_presses() {
        for seed in 0..5u64 {
            let m = master(seed);
            let (a, b) = (template_of(&m, &Press::clean()), template_of(&m, &other_press()));
            let r = a.compare(&b);
            assert!(r.is_same_finger(), "finger {seed}: {r:?} ({} vs {} minutiae)", a.minutiae().len(), b.minutiae().len());
            assert!(libm::fabsf(r.rotation - 0.2) < 0.15, "finger {seed}: rotation {r:?}");
        }
    }

    #[test]
    fn a_strongly_rotated_press_still_matches() {
        let m = master(4);
        let a = template_of(&m, &Press::clean());
        let b = template_of(&m, &Press { rotation: -0.5, dx: -8.0, dy: 6.0, seed: 3, ..other_press() });
        let r = a.compare(&b);
        assert!(r.is_same_finger(), "{r:?}");
    }

    #[test]
    fn different_fingers_do_not_match() {
        let ts: Vec<FingerTemplate> =
            (10..22u64).map(|s| template_of(&master(s), &Press { seed: s, ..Press::clean() })).collect();
        for i in 0..ts.len() {
            for j in i + 1..ts.len() {
                let r = ts[i].compare(&ts[j]);
                assert!(!r.is_same_finger(), "fingers {i} and {j}: {r:?}");
            }
        }
    }

    #[test]
    fn template_bytes_round_trip_and_reject_garbage() {
        let t = template_of(&master(1), &Press::clean());
        let bytes = t.to_bytes();
        assert_eq!(bytes.len(), 8 + 6 * t.minutiae().len());
        assert_eq!(FingerTemplate::from_bytes(&bytes).unwrap(), t);
        assert_eq!(FingerTemplate::from_bytes(&bytes[..bytes.len() - 1]), Err(FingerError::BadTemplate));
        let mut bad = bytes.clone();
        bad[8 + 5] = 7; // unknown minutia kind
        assert_eq!(FingerTemplate::from_bytes(&bad), Err(FingerError::BadTemplate));
        let mut bad = bytes;
        bad[8..10].copy_from_slice(&999u16.to_le_bytes()); // x beyond the width
        assert_eq!(FingerTemplate::from_bytes(&bad), Err(FingerError::BadTemplate));
    }

    #[test]
    fn unusable_images_are_refused() {
        assert_eq!(FingerImage::new(64, 64, &[0; 4096]).err(), Some(FingerError::ImageSize));
        assert_eq!(FingerImage::new(256, 288, &[0; 10]).err(), Some(FingerError::BadImage));
        let blank = alloc::vec![210u8; IMP_W * IMP_H];
        let img = FingerImage::new(IMP_W, IMP_H, &blank).unwrap();
        assert_eq!(fingerprint_template(&img).err(), Some(FingerError::NoFinger));
    }

    #[test]
    #[ignore = "diagnostic; run with --release"]
    fn statistics() {
        let t0 = std::time::Instant::now();
        let m = master(0);
        let gen_ms = t0.elapsed().as_secs_f64() * 1e3;
        let px = impression(&m, &Press::clean());
        let t1 = std::time::Instant::now();
        let a = fingerprint_template(&FingerImage::new(IMP_W, IMP_H, &px).unwrap()).unwrap();
        let ext_ms = t1.elapsed().as_secs_f64() * 1e3;
        let b = template_of(&m, &other_press());
        let t2 = std::time::Instant::now();
        let r = a.compare(&b);
        let cmp_us = t2.elapsed().as_secs_f64() * 1e6;
        std::println!("master {gen_ms:.0} ms, template {ext_ms:.1} ms, compare {cmp_us:.0} µs: {r:?}");
        let mut genuine = Vec::new();
        for s in 0..10u64 {
            let m = master(s);
            let r = template_of(&m, &Press::clean()).compare(&template_of(&m, &other_press()));
            genuine.push((r.matched, (r.score * 100.0) as u32));
        }
        let ts: Vec<FingerTemplate> =
            (10..30u64).map(|s| template_of(&master(s), &Press { seed: s, ..Press::clean() })).collect();
        let mut impostor = Vec::new();
        for i in 0..ts.len() {
            for j in i + 1..ts.len() {
                let r = ts[i].compare(&ts[j]);
                impostor.push(((r.score * 1000.0) as u32, r.matched));
            }
        }
        impostor.sort_unstable();
        std::println!("genuine (matched, score%) {genuine:?}");
        std::println!(
            "impostor (score‰, matched): max {:?} p99 {:?} median {:?} over {} pairs",
            impostor[impostor.len() - 1],
            impostor[impostor.len() * 99 / 100],
            impostor[impostor.len() / 2],
            impostor.len()
        );
    }

    #[test]
    #[ignore = "diagnostic: writes images to $HUS_DUMP"]
    fn dump() {
        let dir = std::env::var("HUS_DUMP").unwrap();
        for s in 0..12u64 {
            let mm = master(s);
            let px = impression(&mm, &Press::clean());
            let img = FingerImage::new(IMP_W, IMP_H, &px).unwrap();
            let p = enhance::prepare(&img).unwrap();
            std::println!("finger {s}: true period {:.1}", mm.period);
            let mut sk = p.ridges.clone();
            minutiae::thin(&mut sk, IMP_W, IMP_H);
            let ms = minutiae::extract(&p);
            std::println!("finger {s}: period {:.1}, {} minutiae", p.period, ms.len());
            // impression | ridges | skeleton + minutiae, side by side
            let mut out = alloc::vec![0u8; IMP_W * 3 * IMP_H];
            for y in 0..IMP_H {
                for x in 0..IMP_W {
                    let i = y * IMP_W + x;
                    out[y * IMP_W * 3 + x] = px[i];
                    out[y * IMP_W * 3 + IMP_W + x] = if p.ridges[i] { 0 } else if p.mask[i] { 255 } else { 128 };
                    out[y * IMP_W * 3 + 2 * IMP_W + x] = if sk[i] { 0 } else if p.mask[i] { 255 } else { 128 };
                }
            }
            for m in &ms {
                for d in -3i32..=3 {
                    for (dx, dy) in [(d, -3), (d, 3), (-3, d), (3, d)] {
                        let (x, y) = (m.x as i32 + dx, m.y as i32 + dy);
                        if x >= 0 && y >= 0 && (x as usize) < IMP_W && (y as usize) < IMP_H {
                            out[y as usize * IMP_W * 3 + 2 * IMP_W + x as usize] = 160;
                        }
                    }
                }
            }
            std::fs::write(std::format!("{dir}/f{s}.gray"), &out).unwrap();
        }
    }
}

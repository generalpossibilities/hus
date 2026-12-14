//! A fixed-length binary fingerprint code from the minutiae, for the
//! registry: spectral minutiae (Xu and Veldhuis), binarized like an iris
//! code.
//!
//! The minutiae are treated as points weighted by their direction, e^{jθ},
//! and the magnitude of their 2-D Fourier spectrum is sampled on a polar
//! grid (rows = spatial frequency, columns = direction of the frequency):
//!
//! - moving the finger only changes the spectrum's phase, so the magnitude
//!   ignores where the finger lies on the scanner;
//! - turning the finger by α turns the spectrum by α (and multiplies the
//!   weights by e^{jα}, which the magnitude also ignores), so a rotation is
//!   a circular shift of every row, matched by trying shifts.
//!
//! Each row is normalized and its sign gives one bit per column; values
//! near zero are masked as fragile.
//!
//! Fixed-length fingerprint codes are much weaker than minutiae matching:
//! every press finds a slightly different minutiae set and the spectrum
//! mixes them all. Use the code to find candidates, not to decide alone.

use alloc::vec::Vec;
use core::f32::consts::PI;

use super::minutiae::Minutia;
use super::{FingerError, MIN_MINUTIAE};
use crate::bitcode::{BitCode, BitMatch};

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FingerCodeParams {
    /// Spatial frequencies sampled, from `lambda_min` to `lambda_max`
    /// radians per pixel. On synthetic prints 0.04–0.40 separates different
    /// fingers best (≈660 degrees of freedom) without hurting repeat presses.
    pub rows: usize,
    pub lambda_min: f32,
    pub lambda_max: f32,
    /// Directions sampled over the full turn (the direction weights make
    /// the spectrum asymmetric). A multiple of 64.
    pub cols: usize,
    /// Weight minutiae by their direction (e^{jθ}) or count positions only.
    pub orientation: bool,
    /// Normalized values closer to zero than this are masked.
    pub fragile: f32,
}

impl Default for FingerCodeParams {
    fn default() -> Self {
        FingerCodeParams {
            rows: 24,
            lambda_min: 0.04,
            lambda_max: 0.40,
            cols: 128,
            orientation: true,
            fragile: 0.25,
        }
    }
}

impl FingerCodeParams {
    pub fn check(&self) -> Result<(), FingerError> {
        let ok = self.rows > 0
            && self.rows <= 255
            && self.cols >= 64
            && self.cols.is_multiple_of(64)
            && self.cols <= u16::MAX as usize
            && self.lambda_min > 0.0
            && self.lambda_max > self.lambda_min
            && self.fragile >= 0.0;
        if ok {
            Ok(())
        } else {
            Err(FingerError::BadParams)
        }
    }
}

/// Column shifts tried each way (8 of 128 ≈ ±22.5° of finger rotation).
pub const FINGER_CODE_MAX_SHIFT: usize = 8;
/// Comparisons over fewer jointly valid bits than this are refused.
pub const FINGER_CODE_MIN_BITS: u32 = 300;
/// Normalized distance below which two codes are the same finger. On
/// synthetic prints repeat presses score 0.24–0.38 and different fingers
/// at least 0.407, so the margin is thin: this code is a fast candidate
/// filter for a registry, and the minutiae matcher (or the iris) must
/// confirm a duplicate. **Not yet calibrated** on our scanner's images.
pub const FINGER_CODE_THRESHOLD: f32 = 0.39;
/// Share of the code two presses typically have jointly valid.
const REFERENCE_FRACTION: f32 = 0.6;

const MAGIC: [u8; 2] = *b"FC";
const VERSION: u8 = 1;

/// `rows` frequencies × `cols` directions, one bit each, with a mask.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FingerCode {
    code: BitCode,
}

/// The best alignment of two fingerprint codes.
pub type FingerCodeMatch = BitMatch;

pub fn is_same_finger_code(m: &FingerCodeMatch) -> bool {
    m.hd_norm < FINGER_CODE_THRESHOLD
}

/// The code of a set of minutiae.
pub fn finger_code(minutiae: &[Minutia], p: &FingerCodeParams) -> Result<FingerCode, FingerError> {
    p.check()?;
    if minutiae.len() < MIN_MINUTIAE {
        return Err(FingerError::TooFewMinutiae {
            found: minutiae.len(),
        });
    }
    // Centre the points: the magnitude doesn't depend on it, but the
    // arithmetic stays small.
    let n = minutiae.len() as f32;
    let cx = minutiae.iter().map(|m| m.x).sum::<f32>() / n;
    let cy = minutiae.iter().map(|m| m.y).sum::<f32>() / n;
    let pts: Vec<(f32, f32, f32, f32)> = minutiae
        .iter()
        .map(|m| {
            let (wr, wi) = if p.orientation {
                (libm::cosf(m.angle), libm::sinf(m.angle))
            } else {
                (1.0, 0.0)
            };
            (m.x - cx, m.y - cy, wr, wi)
        })
        .collect();
    let dirs: Vec<(f32, f32)> = (0..p.cols)
        .map(|c| {
            let b = 2.0 * PI * c as f32 / p.cols as f32;
            (libm::cosf(b), libm::sinf(b))
        })
        .collect();

    let mut code = BitCode::new(p.rows, p.cols);
    let mut row = alloc::vec![0f32; p.cols];
    for r in 0..p.rows {
        let lambda = if p.rows == 1 {
            p.lambda_min
        } else {
            p.lambda_min + (p.lambda_max - p.lambda_min) * r as f32 / (p.rows - 1) as f32
        };
        for (c, &(dc, ds)) in dirs.iter().enumerate() {
            let (wx, wy) = (lambda * dc, lambda * ds);
            // Σ w·e^{−j ω·x}
            let (mut re, mut im) = (0f32, 0f32);
            for &(x, y, wr, wi) in &pts {
                let ph = -(wx * x + wy * y);
                let (c, s) = (libm::cosf(ph), libm::sinf(ph));
                re += wr * c - wi * s;
                im += wr * s + wi * c;
            }
            row[c] = libm::sqrtf(re * re + im * im);
        }
        let mean = row.iter().sum::<f32>() / p.cols as f32;
        let sd =
            libm::sqrtf(row.iter().map(|v| (v - mean) * (v - mean)).sum::<f32>() / p.cols as f32);
        if sd <= 1e-6 {
            continue; // a flat row carries nothing
        }
        for (c, v) in row.iter().enumerate() {
            let z = (v - mean) / sd;
            if libm::fabsf(z) >= p.fragile {
                code.set(r, c, z > 0.0);
            }
        }
    }
    Ok(FingerCode { code })
}

impl FingerCode {
    pub fn rows(&self) -> usize {
        self.code.rows()
    }

    pub fn cols(&self) -> usize {
        self.code.row_bits()
    }

    pub fn total_bits(&self) -> u32 {
        self.code.total_bits()
    }

    pub fn valid_bits(&self) -> u32 {
        self.code.valid_bits()
    }

    /// The underlying bits and mask.
    pub fn bits(&self) -> &BitCode {
        &self.code
    }

    /// Normalized Hamming distance at the best of the rotations
    /// `-max_shift..=max_shift` columns.
    pub fn compare(&self, other: &FingerCode, max_shift: usize) -> Option<FingerCodeMatch> {
        let reference = REFERENCE_FRACTION * self.total_bits() as f32;
        self.code
            .compare(&other.code, max_shift, 1, FINGER_CODE_MIN_BITS, reference)
    }

    /// `"FC"`, version, rows (u8), cols (u16 LE), then the bit words and the
    /// mask words, each u64 LE.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(6 + 16 * (self.total_bits() as usize / 64));
        out.extend_from_slice(&MAGIC);
        out.push(VERSION);
        out.push(self.rows() as u8);
        out.extend_from_slice(&(self.cols() as u16).to_le_bytes());
        self.code.write_words(&mut out);
        out
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, FingerError> {
        if b.len() < 6 || b[..2] != MAGIC || b[2] != VERSION {
            return Err(FingerError::BadTemplate);
        }
        let rows = b[3] as usize;
        let cols = u16::from_le_bytes([b[4], b[5]]) as usize;
        if rows == 0 || cols == 0 || !cols.is_multiple_of(64) {
            return Err(FingerError::BadTemplate);
        }
        BitCode::read_words(rows, cols, &b[6..])
            .map(|code| FingerCode { code })
            .ok_or(FingerError::BadTemplate)
    }
}

#[cfg(test)]
mod screening {
    //! How well the code screens: genuine and impostor distances on
    //! synthetic prints, for choosing a loose stage-1 threshold.
    use super::*;
    use crate::fingerprint::synth::{impression, master, Press, IMP_H, IMP_W};
    use crate::fingerprint::{fingerprint_template, FingerImage};

    fn code(seed: u64, press: &Press) -> Option<FingerCode> {
        let px = impression(&master(seed), press);
        let t = fingerprint_template(&FingerImage::new(IMP_W, IMP_H, &px).ok()?).ok()?;
        finger_code(t.minutiae(), &FingerCodeParams::default()).ok()
    }

    /// The bag of cylinders: how many of a finger's MCC cylinders have
    /// each of the 384 bits set.
    fn bag(seed: u64, press: &Press) -> Option<Vec<f32>> {
        use crate::fingerprint::mcc::{mcc_template, MccParams};
        let px = impression(&master(seed), press);
        let t = fingerprint_template(&FingerImage::new(IMP_W, IMP_H, &px).ok()?).ok()?;
        let p = MccParams::default();
        let m = mcc_template(t.minutiae(), &p);
        let mut v = alloc::vec![0f32; p.bits()];
        for c in &m.cylinders {
            for (b, x) in v.iter_mut().enumerate() {
                *x += (c[b / 64] >> (b % 64) & 1) as f32;
            }
        }
        Some(v)
    }

    #[test]
    #[ignore = "measurement; run with --nocapture"]
    fn bags_of_cylinders() {
        let n = 120u64;
        let hard = |s: u64| Press {
            rotation: 0.15,
            dx: 10.0,
            dy: -8.0,
            distortion: 2.0,
            noise: 9.0,
            dry: 0.2,
            seed: 60 + s,
        };
        let clean: Vec<Vec<f32>> = (0..n)
            .map(|s| {
                bag(
                    9700 + s,
                    &Press {
                        seed: s,
                        ..Press::clean()
                    },
                )
                .unwrap()
            })
            .collect();
        let again: Vec<Vec<f32>> = (0..n).map(|s| bag(9700 + s, &hard(s)).unwrap()).collect();
        let cos = |a: &[f32], b: &[f32]| {
            let d: f32 = a.iter().zip(b).map(|(x, y)| x * y).sum();
            d / (a.iter().map(|x| x * x).sum::<f32>().sqrt()
                * b.iter().map(|x| x * x).sum::<f32>().sqrt())
        };
        let mut gen: Vec<f32> = (0..n as usize).map(|i| cos(&again[i], &clean[i])).collect();
        let mut imp: Vec<f32> = Vec::new();
        for i in 0..n as usize {
            for j in 0..n as usize {
                if i != j {
                    imp.push(cos(&again[i], &clean[j]));
                }
            }
        }
        gen.sort_by(f32::total_cmp);
        imp.sort_by(f32::total_cmp);
        let q = |v: &[f32], f: f32| v[((v.len() - 1) as f32 * f) as usize];
        std::println!(
            "bags, genuine {}: min {:.4} 1% {:.4} median {:.4}",
            gen.len(),
            gen[0],
            q(&gen, 0.01),
            q(&gen, 0.5)
        );
        std::println!(
            "bags, impostor {}: median {:.4} 99% {:.4} 99.9% {:.4} max {:.4}",
            imp.len(),
            q(&imp, 0.5),
            q(&imp, 0.99),
            q(&imp, 0.999),
            imp[imp.len() - 1]
        );
        // People of four fingers: the 4×4 pairs, scored by the sum over new
        // fingers of the best cosine against the stored ones.
        let people = n as usize / 4;
        let score = |p: usize, q2: usize| -> f32 {
            (0..4)
                .map(|i| {
                    (0..4)
                        .map(|j| cos(&again[4 * p + i], &clean[4 * q2 + j]))
                        .fold(f32::MIN, f32::max)
                })
                .sum()
        };
        let mut pg: Vec<f32> = (0..people).map(|p| score(p, p)).collect();
        let mut pi: Vec<f32> = Vec::new();
        for a in 0..people {
            for b in 0..people {
                if a != b {
                    pi.push(score(a, b));
                }
            }
        }
        pg.sort_by(f32::total_cmp);
        pi.sort_by(f32::total_cmp);
        std::println!(
            "people, genuine {}: min {:.4} median {:.4}",
            pg.len(),
            pg[0],
            q(&pg, 0.5)
        );
        std::println!(
            "people, impostor {}: median {:.4} max {:.4}",
            pi.len(),
            q(&pi, 0.5),
            pi[pi.len() - 1]
        );
    }

    #[test]
    #[ignore = "measurement; run with --nocapture"]
    fn genuine_and_impostor_distances() {
        let n = 120u64;
        let hard = |s: u64| Press {
            rotation: 0.15,
            dx: 10.0,
            dy: -8.0,
            distortion: 2.0,
            noise: 9.0,
            dry: 0.2,
            seed: 60 + s,
        };
        let clean: Vec<Option<FingerCode>> = (0..n)
            .map(|s| {
                code(
                    9700 + s,
                    &Press {
                        seed: s,
                        ..Press::clean()
                    },
                )
            })
            .collect();
        let again: Vec<Option<FingerCode>> = (0..n).map(|s| code(9700 + s, &hard(s))).collect();
        let d = |a: &Option<FingerCode>, b: &Option<FingerCode>| -> Option<f32> {
            a.as_ref()?
                .compare(b.as_ref()?, FINGER_CODE_MAX_SHIFT)
                .map(|m| m.hd_norm)
        };
        let mut gen: Vec<f32> = (0..n as usize)
            .filter_map(|i| d(&again[i], &clean[i]))
            .collect();
        let mut imp: Vec<f32> = Vec::new();
        for i in 0..n as usize {
            for j in 0..n as usize {
                if i != j {
                    if let Some(x) = d(&again[i], &clean[j]) {
                        imp.push(x);
                    }
                }
            }
        }
        gen.sort_by(f32::total_cmp);
        imp.sort_by(f32::total_cmp);
        let q = |v: &[f32], f: f32| v[((v.len() - 1) as f32 * f) as usize];
        std::println!(
            "genuine {} pairs: min {:.3} median {:.3} max {:.3}",
            gen.len(),
            gen[0],
            q(&gen, 0.5),
            gen[gen.len() - 1]
        );
        std::println!(
            "impostor {} pairs: min {:.3} 0.1% {:.3} 1% {:.3} median {:.3}",
            imp.len(),
            imp[0],
            q(&imp, 0.001),
            q(&imp, 0.01),
            q(&imp, 0.5)
        );
        for t in [0.38f32, 0.40, 0.42, 0.44, 0.46] {
            let g = gen.iter().filter(|&&x| x < t).count() as f32 / gen.len() as f32;
            let i = imp.iter().filter(|&&x| x < t).count() as f32 / imp.len() as f32;
            std::println!(
                "threshold {t:.2}: genuine pass {:.1}%, impostor pass {:.4}%",
                100.0 * g,
                100.0 * i
            );
        }
    }
}

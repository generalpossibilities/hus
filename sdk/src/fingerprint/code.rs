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
            && self.cols % 64 == 0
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
        return Err(FingerError::TooFewMinutiae { found: minutiae.len() });
    }
    // Centre the points: the magnitude doesn't depend on it, but the
    // arithmetic stays small.
    let n = minutiae.len() as f32;
    let cx = minutiae.iter().map(|m| m.x).sum::<f32>() / n;
    let cy = minutiae.iter().map(|m| m.y).sum::<f32>() / n;
    let pts: Vec<(f32, f32, f32, f32)> = minutiae
        .iter()
        .map(|m| {
            let (wr, wi) = if p.orientation { (libm::cosf(m.angle), libm::sinf(m.angle)) } else { (1.0, 0.0) };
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
        let sd = libm::sqrtf(row.iter().map(|v| (v - mean) * (v - mean)).sum::<f32>() / p.cols as f32);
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
        self.code.compare(&other.code, max_shift, 1, FINGER_CODE_MIN_BITS, reference)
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
        if rows == 0 || cols == 0 || cols % 64 != 0 {
            return Err(FingerError::BadTemplate);
        }
        BitCode::read_words(rows, cols, &b[6..]).map(|code| FingerCode { code }).ok_or(FingerError::BadTemplate)
    }
}

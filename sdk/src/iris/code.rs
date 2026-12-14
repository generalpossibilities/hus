//! The iris code and its comparison by fractional Hamming distance.

use alloc::vec::Vec;

use super::IrisError;
use crate::bitcode::{BitCode, BitMatch};

/// Column shifts tried each way when comparing (8 of 128 ≈ ±22.5° of head
/// tilt).
pub const DEFAULT_MAX_SHIFT: usize = 8;

/// Normalized Hamming distance below which two codes are the same iris.
/// Daugman's operating point. **Not yet calibrated** on images from our
/// scanner, and it must come down as a registry grows: each registration
/// is compared with everyone already in it.
pub const IRIS_MATCH_THRESHOLD: f32 = 0.32;

/// Comparisons over fewer jointly valid bits than this are refused.
pub const MIN_COMPARED_BITS: u32 = 300;

/// Share of the code two open-eye captures typically have jointly valid.
/// Daugman normalizes distances to his typical count (911 of 2,048 bits);
/// ours keep about 85%, so comparisons over that many bits are left as they
/// are and comparisons over fewer (occluded eyes) are pulled towards 0.5,
/// because fewer bits are weaker evidence.
const REFERENCE_FRACTION: f32 = 0.85;

const MAGIC: [u8; 2] = *b"IC";
const VERSION: u8 = 1;

/// Iris code: `rows` bands × `cols` angular positions × 2 phase bits, with a
/// mask of the bits that are valid. Bit `2c` of a row is the real-part sign
/// at position `c`, bit `2c + 1` the imaginary-part sign, so turning the eye
/// by one position rotates each row by two bits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IrisCode {
    code: BitCode,
}

/// The best alignment of two iris codes.
pub type IrisMatch = BitMatch;

/// Whether a comparison means the same iris.
pub fn is_same_iris(m: &IrisMatch) -> bool {
    m.hd_norm < IRIS_MATCH_THRESHOLD
}

impl IrisCode {
    /// `cols` must be a multiple of 32 so each row fills whole 64-bit words.
    pub(crate) fn empty(rows: usize, cols: usize) -> Self {
        IrisCode {
            code: BitCode::new(rows, cols * 2),
        }
    }

    pub fn rows(&self) -> usize {
        self.code.rows()
    }

    pub fn cols(&self) -> usize {
        self.code.row_bits() / 2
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

    pub(crate) fn set(&mut self, row: usize, bit: usize, value: bool) {
        self.code.set(row, bit, value);
    }

    pub(crate) fn unset(&mut self, row: usize, bit: usize) {
        self.code.unset(row, bit);
    }

    /// The bit's value, or `None` if it is masked.
    pub fn bit(&self, row: usize, bit: usize) -> Option<bool> {
        self.code.bit(row, bit)
    }

    /// Fractional Hamming distance at the best of the column shifts
    /// `-max_shift..=max_shift` of `other`. `None` if the codes differ in
    /// shape or no shift leaves [`MIN_COMPARED_BITS`] jointly valid bits.
    pub fn compare(&self, other: &IrisCode, max_shift: usize) -> Option<IrisMatch> {
        let reference = REFERENCE_FRACTION * self.total_bits() as f32;
        self.code
            .compare(&other.code, max_shift, 2, MIN_COMPARED_BITS, reference)
    }

    /// `"IC"`, version, rows (u8), cols (u16 LE), then the bit words and the
    /// mask words, each u64 LE.
    /// Differing and jointly valid bits at every shift `-max_shift..=max_shift`.
    pub fn shift_counts(&self, other: &IrisCode, max_shift: usize) -> Option<Vec<(u32, u32)>> {
        self.code.shift_counts(&other.code, max_shift, 2)
    }

    /// The compared-bit count at which normalization leaves a distance unchanged.
    pub fn reference_bits(&self) -> f32 {
        REFERENCE_FRACTION * self.total_bits() as f32
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(6 + 16 * (self.total_bits() as usize / 64));
        out.extend_from_slice(&MAGIC);
        out.push(VERSION);
        out.push(self.rows() as u8);
        out.extend_from_slice(&(self.cols() as u16).to_le_bytes());
        self.code.write_words(&mut out);
        out
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, IrisError> {
        if b.len() < 6 || b[..2] != MAGIC || b[2] != VERSION {
            return Err(IrisError::BadCode);
        }
        let rows = b[3] as usize;
        let cols = u16::from_le_bytes([b[4], b[5]]) as usize;
        if rows == 0 || cols == 0 || !cols.is_multiple_of(32) {
            return Err(IrisError::BadCode);
        }
        BitCode::read_words(rows, cols * 2, &b[6..])
            .map(|code| IrisCode { code })
            .ok_or(IrisError::BadCode)
    }
}

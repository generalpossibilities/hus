//! The iris code and its comparison by fractional Hamming distance.

use alloc::vec;
use alloc::vec::Vec;

use super::IrisError;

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
    rows: usize,
    cols: usize,
    bits: Vec<u64>,
    mask: Vec<u64>,
}

/// The best alignment of two codes.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct IrisMatch {
    /// Share of jointly valid bits that differ.
    pub hd: f32,
    /// `hd` normalized for the number of bits compared (Daugman); compare
    /// this against [`IRIS_MATCH_THRESHOLD`].
    pub hd_norm: f32,
    /// Columns the second code was rotated by.
    pub shift: i32,
    /// Jointly valid bits compared.
    pub bits: u32,
}

impl IrisMatch {
    pub fn is_same_iris(&self) -> bool {
        self.hd_norm < IRIS_MATCH_THRESHOLD
    }
}

impl IrisCode {
    /// `cols` must be a multiple of 32 so each row fills whole 64-bit words.
    pub(crate) fn empty(rows: usize, cols: usize) -> Self {
        debug_assert!(cols % 32 == 0);
        let n = rows * cols * 2 / 64;
        IrisCode { rows, cols, bits: vec![0; n], mask: vec![0; n] }
    }

    pub fn rows(&self) -> usize {
        self.rows
    }

    pub fn cols(&self) -> usize {
        self.cols
    }

    fn words_per_row(&self) -> usize {
        self.cols * 2 / 64
    }

    pub fn total_bits(&self) -> u32 {
        (self.rows * self.cols * 2) as u32
    }

    pub fn valid_bits(&self) -> u32 {
        self.mask.iter().map(|w| w.count_ones()).sum()
    }

    fn locate(&self, row: usize, bit: usize) -> (usize, u64) {
        (row * self.words_per_row() + bit / 64, 1u64 << (bit % 64))
    }

    /// Set a bit and mark it valid.
    pub(crate) fn set(&mut self, row: usize, bit: usize, value: bool) {
        let (w, m) = self.locate(row, bit);
        if value {
            self.bits[w] |= m;
        }
        self.mask[w] |= m;
    }

    /// Mark a bit invalid (its value is cleared so the encoding is canonical).
    pub(crate) fn unset(&mut self, row: usize, bit: usize) {
        let (w, m) = self.locate(row, bit);
        self.bits[w] &= !m;
        self.mask[w] &= !m;
    }

    /// The bit's value, or `None` if it is masked.
    pub fn bit(&self, row: usize, bit: usize) -> Option<bool> {
        if row >= self.rows || bit >= self.cols * 2 {
            return None;
        }
        let (w, m) = self.locate(row, bit);
        (self.mask[w] & m != 0).then_some(self.bits[w] & m != 0)
    }

    /// Fractional Hamming distance at the best of the column shifts
    /// `-max_shift..=max_shift` of `other`. `None` if the codes differ in
    /// shape or no shift leaves [`MIN_COMPARED_BITS`] jointly valid bits.
    pub fn compare(&self, other: &IrisCode, max_shift: usize) -> Option<IrisMatch> {
        if self.rows != other.rows || self.cols != other.cols {
            return None;
        }
        let wpr = self.words_per_row();
        let n_bits = self.cols * 2;
        let max_shift = max_shift.min(self.cols / 2) as i32;
        let reference = REFERENCE_FRACTION * self.total_bits() as f32;
        let (mut ob, mut om) = (vec![0u64; wpr], vec![0u64; wpr]);
        let mut best: Option<IrisMatch> = None;
        for s in -max_shift..=max_shift {
            let rot = (2 * s).rem_euclid(n_bits as i32) as usize;
            let (mut diff, mut count) = (0u32, 0u32);
            for r in 0..self.rows {
                let row = r * wpr..(r + 1) * wpr;
                rotate(&other.bits[row.clone()], rot, &mut ob);
                rotate(&other.mask[row.clone()], rot, &mut om);
                for (w, k) in row.enumerate() {
                    let m = self.mask[k] & om[w];
                    count += m.count_ones();
                    diff += ((self.bits[k] ^ ob[w]) & m).count_ones();
                }
            }
            if count < MIN_COMPARED_BITS {
                continue;
            }
            let hd = diff as f32 / count as f32;
            let hd_norm = 0.5 - (0.5 - hd) * libm::sqrtf(count as f32 / reference);
            if best.map_or(true, |b| hd_norm < b.hd_norm) {
                best = Some(IrisMatch { hd, hd_norm, shift: s, bits: count });
            }
        }
        best
    }

    /// `"IC"`, version, rows (u8), cols (u16 LE), then the bit words and the
    /// mask words, each u64 LE.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(6 + 16 * self.bits.len());
        out.extend_from_slice(&MAGIC);
        out.push(VERSION);
        out.push(self.rows as u8);
        out.extend_from_slice(&(self.cols as u16).to_le_bytes());
        for w in self.bits.iter().chain(&self.mask) {
            out.extend_from_slice(&w.to_le_bytes());
        }
        out
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, IrisError> {
        if b.len() < 6 || b[..2] != MAGIC || b[2] != VERSION {
            return Err(IrisError::BadCode);
        }
        let rows = b[3] as usize;
        let cols = u16::from_le_bytes([b[4], b[5]]) as usize;
        if rows == 0 || cols == 0 || cols % 32 != 0 {
            return Err(IrisError::BadCode);
        }
        let n = rows * cols * 2 / 64;
        if b.len() != 6 + 16 * n {
            return Err(IrisError::BadCode);
        }
        let word = |i: usize| u64::from_le_bytes(b[6 + 8 * i..14 + 8 * i].try_into().expect("8 bytes"));
        let bits: Vec<u64> = (0..n).map(word).collect();
        let mask: Vec<u64> = (n..2 * n).map(word).collect();
        if bits.iter().zip(&mask).any(|(v, m)| v & !m != 0) {
            return Err(IrisError::BadCode); // a masked bit set: not canonical
        }
        Ok(IrisCode { rows, cols, bits, mask })
    }
}

/// Rotate a bit string (LSB-first across `src`'s words) left by `s` bits:
/// bit k of `src` becomes bit (k + s) mod n of `out`.
pub(crate) fn rotate(src: &[u64], s: usize, out: &mut [u64]) {
    let m = src.len();
    let s = s % (64 * m);
    let (q, r) = (s / 64, s % 64);
    for (i, o) in out.iter_mut().enumerate().take(m) {
        let a = src[(i + m - q) % m];
        *o = if r == 0 { a } else { (a << r) | (src[(i + 2 * m - q - 1) % m] >> (64 - r)) };
    }
}

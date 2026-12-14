//! Binary biometric codes with a validity mask, compared by fractional
//! Hamming distance over circular shifts. Both modalities end up here: the
//! iris code (2 phase bits per angular position) and the fingerprint
//! spectral code (1 bit per angular position), where a rotation of the eye
//! or finger is a circular shift of every row.

use alloc::vec;
use alloc::vec::Vec;

/// `rows` rows of `row_bits` bits (a multiple of 64), LSB-first in u64
/// words, with a mask of the valid bits. Masked bits are kept 0 so that
/// the encoding is canonical.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitCode {
    rows: usize,
    row_bits: usize,
    bits: Vec<u64>,
    mask: Vec<u64>,
}

/// The best alignment of two codes.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BitMatch {
    /// Share of jointly valid bits that differ.
    pub hd: f32,
    /// `hd` normalized for the number of bits compared: comparisons over
    /// the reference count are unchanged, fewer bits are pulled towards 0.5
    /// (weaker evidence), more are pushed away from it.
    pub hd_norm: f32,
    /// Shift of the second code, in steps.
    pub shift: i32,
    /// Jointly valid bits compared.
    pub bits: u32,
}

impl BitCode {
    pub fn new(rows: usize, row_bits: usize) -> Self {
        assert!(
            row_bits > 0 && row_bits.is_multiple_of(64),
            "row_bits must be a positive multiple of 64"
        );
        let n = rows * row_bits / 64;
        BitCode {
            rows,
            row_bits,
            bits: vec![0; n],
            mask: vec![0; n],
        }
    }

    pub fn rows(&self) -> usize {
        self.rows
    }

    pub fn row_bits(&self) -> usize {
        self.row_bits
    }

    fn words_per_row(&self) -> usize {
        self.row_bits / 64
    }

    pub fn total_bits(&self) -> u32 {
        (self.rows * self.row_bits) as u32
    }

    pub fn valid_bits(&self) -> u32 {
        self.mask.iter().map(|w| w.count_ones()).sum()
    }

    fn locate(&self, row: usize, bit: usize) -> (usize, u64) {
        (row * self.words_per_row() + bit / 64, 1u64 << (bit % 64))
    }

    /// Set a bit and mark it valid.
    pub fn set(&mut self, row: usize, bit: usize, value: bool) {
        let (w, m) = self.locate(row, bit);
        if value {
            self.bits[w] |= m;
        } else {
            self.bits[w] &= !m;
        }
        self.mask[w] |= m;
    }

    /// Mark a bit invalid.
    pub fn unset(&mut self, row: usize, bit: usize) {
        let (w, m) = self.locate(row, bit);
        self.bits[w] &= !m;
        self.mask[w] &= !m;
    }

    /// The bit's value, or `None` if it is masked or out of range.
    pub fn bit(&self, row: usize, bit: usize) -> Option<bool> {
        if row >= self.rows || bit >= self.row_bits {
            return None;
        }
        let (w, m) = self.locate(row, bit);
        (self.mask[w] & m != 0).then_some(self.bits[w] & m != 0)
    }

    /// Hamming distance at the best of the shifts `-max_shift..=max_shift`
    /// of `other`, each shift moving every row by `step` bits. Shifts with
    /// fewer than `min_bits` jointly valid bits are skipped; `reference` is
    /// the bit count at which `hd_norm == hd`. `None` if the shapes differ
    /// or no shift qualifies.
    pub fn compare(
        &self,
        other: &BitCode,
        max_shift: usize,
        step: usize,
        min_bits: u32,
        reference: f32,
    ) -> Option<BitMatch> {
        if self.rows != other.rows || self.row_bits != other.row_bits || step == 0 {
            return None;
        }
        let wpr = self.words_per_row();
        let max_shift = max_shift.min(self.row_bits / step / 2) as i32;
        let (mut ob, mut om) = (vec![0u64; wpr], vec![0u64; wpr]);
        let mut best: Option<BitMatch> = None;
        for s in -max_shift..=max_shift {
            let rot = (s * step as i32).rem_euclid(self.row_bits as i32) as usize;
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
            if count < min_bits {
                continue;
            }
            let hd = diff as f32 / count as f32;
            let hd_norm = 0.5 - (0.5 - hd) * libm::sqrtf(count as f32 / reference);
            if best.is_none_or(|b| hd_norm < b.hd_norm) {
                best = Some(BitMatch {
                    hd,
                    hd_norm,
                    shift: s,
                    bits: count,
                });
            }
        }
        best
    }

    /// For each shift `-max_shift..=max_shift` (as in [`compare`](Self::compare)):
    /// differing bits and jointly valid bits. What fusion and the MPC
    /// work from.
    pub fn shift_counts(
        &self,
        other: &BitCode,
        max_shift: usize,
        step: usize,
    ) -> Option<Vec<(u32, u32)>> {
        if self.rows != other.rows || self.row_bits != other.row_bits || step == 0 {
            return None;
        }
        let wpr = self.words_per_row();
        let max_shift = max_shift.min(self.row_bits / step / 2) as i32;
        let (mut ob, mut om) = (vec![0u64; wpr], vec![0u64; wpr]);
        let mut out = Vec::new();
        for s in -max_shift..=max_shift {
            let rot = (s * step as i32).rem_euclid(self.row_bits as i32) as usize;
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
            out.push((diff, count));
        }
        Some(out)
    }

    /// The bit words then the mask words, each u64 LE.
    pub fn write_words(&self, out: &mut Vec<u8>) {
        for w in self.bits.iter().chain(&self.mask) {
            out.extend_from_slice(&w.to_le_bytes());
        }
    }

    /// Inverse of [`write_words`](Self::write_words); `None` unless `b` is
    /// exactly the right length and canonical (no masked bit set).
    pub fn read_words(rows: usize, row_bits: usize, b: &[u8]) -> Option<Self> {
        if row_bits == 0 || !row_bits.is_multiple_of(64) {
            return None;
        }
        let n = rows * row_bits / 64;
        if b.len() != 16 * n {
            return None;
        }
        let word = |i: usize| u64::from_le_bytes(b[8 * i..8 * i + 8].try_into().expect("8 bytes"));
        let bits: Vec<u64> = (0..n).map(word).collect();
        let mask: Vec<u64> = (n..2 * n).map(word).collect();
        if bits.iter().zip(&mask).any(|(v, m)| v & !m != 0) {
            return None;
        }
        Some(BitCode {
            rows,
            row_bits,
            bits,
            mask,
        })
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
        *o = if r == 0 {
            a
        } else {
            (a << r) | (src[(i + 2 * m - q - 1) % m] >> (64 - r))
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotate_matches_bit_by_bit() {
        let mut x = 0x9E37_79B9_7F4A_7C15u64;
        let src: Vec<u64> = (0..4)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x
            })
            .collect();
        let get = |w: &[u64], k: usize| (w[k / 64] >> (k % 64)) & 1;
        let mut out = [0u64; 4];
        for s in [0usize, 1, 2, 63, 64, 65, 130, 255, 256, 300] {
            rotate(&src, s, &mut out);
            for k in 0..256 {
                assert_eq!(get(&out, (k + s) % 256), get(&src, k), "shift {s}, bit {k}");
            }
        }
    }

    #[test]
    fn a_shifted_copy_matches_at_its_shift() {
        let mut a = BitCode::new(2, 128);
        for r in 0..2 {
            for b in 0..128 {
                a.set(r, b, (b * 7 + r * 3) % 5 < 2);
            }
        }
        // b = a rotated right by 3 steps of 1 bit.
        let mut b = BitCode::new(2, 128);
        for r in 0..2 {
            for k in 0..128 {
                b.set(r, k, a.bit(r, (k + 3) % 128).unwrap());
            }
        }
        let m = a.compare(&b, 8, 1, 10, 256.0).unwrap();
        assert_eq!((m.shift, m.hd), (3, 0.0));
        assert!(a.compare(&BitCode::new(3, 128), 8, 1, 10, 256.0).is_none());
        assert!(
            a.compare(&BitCode::new(2, 128), 8, 1, 10, 256.0).is_none(),
            "nothing valid in common"
        );
    }

    #[test]
    fn words_round_trip_and_reject_non_canonical() {
        let mut a = BitCode::new(1, 64);
        a.set(0, 5, true);
        a.set(0, 6, false);
        let mut out = Vec::new();
        a.write_words(&mut out);
        assert_eq!(BitCode::read_words(1, 64, &out), Some(a));
        out[0] |= 1; // bit 0 set but masked
        assert_eq!(BitCode::read_words(1, 64, &out), None);
        assert_eq!(BitCode::read_words(1, 64, &out[..8]), None);
    }
}

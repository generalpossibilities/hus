//! Fingerprint images and the float fields used while processing them.

use alloc::vec;
use alloc::vec::Vec;

use super::FingerError;

/// Smallest image accepted: about 6.5 mm at 500 ppi.
pub const MIN_SIZE: usize = 128;
pub const MAX_SIZE: usize = 2048;

/// An 8-bit grayscale fingerprint image at about 500 ppi, ridges dark on a
/// light background (as optical scanners deliver them), row-major.
#[derive(Debug, Clone, Copy)]
pub struct FingerImage<'a> {
    width: usize,
    height: usize,
    pixels: &'a [u8],
}

impl<'a> FingerImage<'a> {
    pub fn new(width: usize, height: usize, pixels: &'a [u8]) -> Result<Self, FingerError> {
        if width < MIN_SIZE || height < MIN_SIZE || width > MAX_SIZE || height > MAX_SIZE {
            return Err(FingerError::ImageSize);
        }
        if width * height != pixels.len() {
            return Err(FingerError::BadImage);
        }
        Ok(FingerImage {
            width,
            height,
            pixels,
        })
    }

    pub fn width(&self) -> usize {
        self.width
    }

    pub fn height(&self) -> usize {
        self.height
    }

    pub(crate) fn field(&self) -> Field {
        Field {
            w: self.width,
            h: self.height,
            v: self.pixels.iter().map(|&p| p as f32).collect(),
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Field {
    pub w: usize,
    pub h: usize,
    pub v: Vec<f32>,
}

impl Field {
    pub fn new(w: usize, h: usize) -> Self {
        Field {
            w,
            h,
            v: vec![0.0; w * h],
        }
    }

    pub fn at(&self, x: usize, y: usize) -> f32 {
        self.v[y * self.w + x]
    }

    /// Bilinear sample, clamped to the edges.
    pub fn sample(&self, x: f32, y: f32) -> f32 {
        let x = x.clamp(0.0, (self.w - 1) as f32);
        let y = y.clamp(0.0, (self.h - 1) as f32);
        let (x0, y0) = (libm::floorf(x) as usize, libm::floorf(y) as usize);
        let (x1, y1) = ((x0 + 1).min(self.w - 1), (y0 + 1).min(self.h - 1));
        let (fx, fy) = (x - x0 as f32, y - y0 as f32);
        (self.at(x0, y0) * (1.0 - fx) + self.at(x1, y0) * fx) * (1.0 - fy)
            + (self.at(x0, y1) * (1.0 - fx) + self.at(x1, y1) * fx) * fy
    }

    /// Mean over the (2r+1)² box around each pixel, clipped at the edges.
    pub fn box_mean(&self, r: usize) -> Field {
        let (w, h) = (self.w, self.h);
        let mut sum = vec![0f64; (w + 1) * (h + 1)];
        for y in 0..h {
            let mut row = 0f64;
            for x in 0..w {
                row += self.at(x, y) as f64;
                sum[(y + 1) * (w + 1) + x + 1] = sum[y * (w + 1) + x + 1] + row;
            }
        }
        let mut v = Vec::with_capacity(w * h);
        for y in 0..h {
            let (y0, y1) = (y.saturating_sub(r), (y + r + 1).min(h));
            for x in 0..w {
                let (x0, x1) = (x.saturating_sub(r), (x + r + 1).min(w));
                let s = sum[y1 * (w + 1) + x1] - sum[y0 * (w + 1) + x1] - sum[y1 * (w + 1) + x0]
                    + sum[y0 * (w + 1) + x0];
                v.push((s / ((x1 - x0) * (y1 - y0)) as f64) as f32);
            }
        }
        Field { w, h, v }
    }

    pub fn map(&self, f: impl Fn(f32) -> f32) -> Field {
        Field {
            w: self.w,
            h: self.h,
            v: self.v.iter().map(|&x| f(x)).collect(),
        }
    }
}

/// Median of a slice (reorders it). The slice must not be empty.
pub(crate) fn median(v: &mut [f32]) -> f32 {
    v.sort_unstable_by(|a, b| a.partial_cmp(b).unwrap_or(core::cmp::Ordering::Equal));
    v[v.len() / 2]
}

/// `a − b` wrapped to (−π, π].
pub(crate) fn wrap_pi(a: f32) -> f32 {
    use core::f32::consts::PI;
    let mut d = a % (2.0 * PI);
    if d > PI {
        d -= 2.0 * PI;
    } else if d <= -PI {
        d += 2.0 * PI;
    }
    d
}

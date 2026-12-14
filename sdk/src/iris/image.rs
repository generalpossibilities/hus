//! Grayscale images from the near-infrared iris scanner.

use alloc::vec::Vec;

use super::IrisError;

/// Smallest image accepted (the scanners deliver 640 × 480).
pub const MIN_WIDTH: usize = 160;
pub const MIN_HEIGHT: usize = 120;

/// Brighter than this is a specular reflection of the scanner's
/// illuminators, never iris texture.
pub(crate) const SPECULAR: f32 = 235.0;

/// An 8-bit grayscale image, row-major, one byte per pixel.
#[derive(Debug, Clone, Copy)]
pub struct GrayImage<'a> {
    width: usize,
    height: usize,
    pixels: &'a [u8],
}

impl<'a> GrayImage<'a> {
    pub fn new(width: usize, height: usize, pixels: &'a [u8]) -> Result<Self, IrisError> {
        if width < MIN_WIDTH || height < MIN_HEIGHT {
            return Err(IrisError::ImageTooSmall);
        }
        if width.checked_mul(height) != Some(pixels.len()) {
            return Err(IrisError::BadImage);
        }
        Ok(GrayImage {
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

    pub(crate) fn plane(&self) -> Plane {
        Plane {
            w: self.width,
            h: self.height,
            v: self.pixels.iter().map(|&p| p as f32).collect(),
        }
    }
}

/// A float image used during segmentation and normalization.
pub(crate) struct Plane {
    pub w: usize,
    pub h: usize,
    pub v: Vec<f32>,
}

impl Plane {
    pub fn at(&self, x: usize, y: usize) -> f32 {
        self.v[y * self.w + x]
    }

    /// Bilinear sample at pixel coordinates; `None` outside the image.
    pub fn sample(&self, x: f32, y: f32) -> Option<f32> {
        if !(x >= 0.0 && y >= 0.0) {
            return None;
        }
        let (x0, y0) = (libm::floorf(x) as usize, libm::floorf(y) as usize);
        if x0 + 1 >= self.w || y0 + 1 >= self.h {
            return None;
        }
        let (fx, fy) = (x - x0 as f32, y - y0 as f32);
        let a = self.at(x0, y0);
        let b = self.at(x0 + 1, y0);
        let c = self.at(x0, y0 + 1);
        let d = self.at(x0 + 1, y0 + 1);
        Some(a * (1.0 - fx) * (1.0 - fy) + b * fx * (1.0 - fy) + c * (1.0 - fx) * fy + d * fx * fy)
    }

    /// Mean over the (2r+1)² box around each pixel, clipped at the edges.
    pub fn box_blur(&self, r: usize) -> Plane {
        let (w, h) = (self.w, self.h);
        let mut sum = alloc::vec![0f64; (w + 1) * (h + 1)];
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
        Plane { w, h, v }
    }
}

/// Median of a slice (reorders it). The slice must not be empty.
pub(crate) fn median(v: &mut [f32]) -> f32 {
    v.sort_unstable_by(|a, b| a.partial_cmp(b).unwrap_or(core::cmp::Ordering::Equal));
    v[v.len() / 2]
}

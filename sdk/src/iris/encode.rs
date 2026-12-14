//! Phase encoding: each band of the unwrapped iris is filtered along the
//! angle with a complex Gabor wavelet, and the signs of the real and
//! imaginary responses become two bits (Daugman's phase quadrant code).
//! A bit is masked when its filter window is mostly invalid samples, or when
//! its response is too weak to be stable from one capture to the next
//! ("fragile bits").

use alloc::vec;
use alloc::vec::Vec;
use core::f32::consts::PI;

use super::code::IrisCode;
use super::image::median;
use super::normalize::Polar;
use super::IrisError;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct IrisCodeParams {
    /// Unwrapped iris size (radius × angle samples).
    pub polar_rows: usize,
    pub polar_cols: usize,
    /// Code size: bands × angular positions, 2 bits each.
    pub code_rows: usize,
    pub code_cols: usize,
    /// Gabor wavelength and envelope width, in angular samples.
    pub wavelength: f32,
    pub sigma: f32,
    /// A bit is masked when more than this share of its (Gaussian-weighted)
    /// filter window is invalid samples.
    pub max_invalid_weight: f32,
    /// A bit is masked when its response is below this fraction of the
    /// median response.
    pub fragile: f32,
    /// Fewer valid bits than this share of the code: too occluded to use.
    pub min_valid_fraction: f32,
}

impl Default for IrisCodeParams {
    /// 8 bands × 128 positions × 2 bits = 2,048 bits, Daugman's IrisCode size.
    fn default() -> Self {
        IrisCodeParams {
            polar_rows: 32,
            polar_cols: 256,
            code_rows: 8,
            code_cols: 128,
            wavelength: 12.0,
            sigma: 5.0,
            max_invalid_weight: 0.2,
            fragile: 0.15,
            min_valid_fraction: 0.35,
        }
    }
}

impl IrisCodeParams {
    pub fn check(&self) -> Result<(), IrisError> {
        let ok = self.code_rows > 0
            && self.code_rows <= 255
            && self.code_cols >= 32
            && self.code_cols.is_multiple_of(32)
            && self.code_cols <= u16::MAX as usize
            && self.polar_rows.is_multiple_of(self.code_rows)
            && self.polar_cols.is_multiple_of(self.code_cols)
            && self.wavelength > 2.0
            && self.sigma >= 1.0
            && (2.5 * self.sigma) < self.polar_cols as f32 / 2.0;
        if ok {
            Ok(())
        } else {
            Err(IrisError::BadParams)
        }
    }
}

pub fn encode(polar: &Polar, p: &IrisCodeParams) -> Result<IrisCode, IrisError> {
    p.check()?;
    if polar.rows != p.polar_rows || polar.cols != p.polar_cols {
        return Err(IrisError::BadParams);
    }
    let (cols, band, stride) = (
        polar.cols,
        polar.rows / p.code_rows,
        polar.cols / p.code_cols,
    );

    // Complex Gabor taps; the real part is made zero-mean so the overall
    // brightness of the band doesn't leak into the bits (the imaginary part
    // is odd, hence already zero-mean).
    let k = libm::ceilf(2.5 * p.sigma) as isize;
    let mut taps: Vec<(isize, f32, f32, f32)> = (-k..=k)
        .map(|t| {
            let w = libm::expf(-((t * t) as f32) / (2.0 * p.sigma * p.sigma));
            let ph = 2.0 * PI * t as f32 / p.wavelength;
            (t, w, w * libm::cosf(ph), w * libm::sinf(ph))
        })
        .collect();
    let wsum: f32 = taps.iter().map(|t| t.1).sum();
    let resum: f32 = taps.iter().map(|t| t.2).sum();
    for t in taps.iter_mut() {
        t.2 -= t.1 * resum / wsum;
    }

    let mut code = IrisCode::empty(p.code_rows, p.code_cols);
    let mut responses: Vec<(f32, usize, usize)> = Vec::with_capacity(p.code_rows * p.code_cols * 2);
    let mut s = vec![0f32; cols];
    let mut f = vec![0f32; cols];
    for b in 0..p.code_rows {
        // Average the band's rows into one angular signal.
        let (mut total, mut n_cols) = (0f32, 0usize);
        for j in 0..cols {
            let (mut sum, mut n) = (0f32, 0usize);
            for i in b * band..(b + 1) * band {
                if polar.valid[i * cols + j] {
                    sum += polar.values[i * cols + j];
                    n += 1;
                }
            }
            f[j] = n as f32 / band as f32;
            s[j] = if n > 0 { sum / n as f32 } else { 0.0 };
            if n > 0 {
                total += s[j];
                n_cols += 1;
            }
        }
        if n_cols == 0 {
            continue; // the whole band is occluded
        }
        let mean = total / n_cols as f32;
        for j in 0..cols {
            if f[j] == 0.0 {
                s[j] = mean;
            }
        }

        for c in 0..p.code_cols {
            let j = (c * stride) as isize;
            let (mut re, mut im, mut bad) = (0f32, 0f32, 0f32);
            for &(t, w, kr, ki) in &taps {
                let idx = (j + t).rem_euclid(cols as isize) as usize;
                re += kr * s[idx];
                im += ki * s[idx];
                bad += w * (1.0 - f[idx]);
            }
            if bad / wsum > p.max_invalid_weight {
                continue;
            }
            code.set(b, 2 * c, re > 0.0);
            code.set(b, 2 * c + 1, im > 0.0);
            responses.push((libm::fabsf(re), b, 2 * c));
            responses.push((libm::fabsf(im), b, 2 * c + 1));
        }
    }

    if !responses.is_empty() {
        let mut mags: Vec<f32> = responses.iter().map(|r| r.0).collect();
        let eps = p.fragile * median(&mut mags);
        for &(m, b, bit) in &responses {
            if m < eps {
                code.unset(b, bit);
            }
        }
    }
    Ok(code)
}

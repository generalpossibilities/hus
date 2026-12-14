//! From the raw image to a clean binary ridge map: local normalization, the
//! finger's foreground, ridge orientation and spacing, and Gabor filters
//! tuned to the local orientation (Hong, Wan and Jain's enhancement).

use alloc::vec::Vec;
use core::f32::consts::PI;

use super::image::{median, Field, FingerImage};
use super::FingerError;

/// Window radius for local statistics and orientation (≈ 2 ridge periods).
const WIN: usize = 8;
/// Foreground share below which there is no usable finger.
const MIN_FOREGROUND: f32 = 0.15;
/// Ridge period limits at 500 ppi, in pixels.
const MIN_PERIOD: f32 = 5.0;
const MAX_PERIOD: f32 = 16.0;
const DEFAULT_PERIOD: f32 = 9.0;
pub(crate) const ORIENTATION_BINS: usize = 16;

pub(crate) struct Prepared {
    pub w: usize,
    pub h: usize,
    /// Pixels on the finger.
    pub mask: Vec<bool>,
    /// How consistent the orientation is around each pixel, 0–1.
    pub coherence: Vec<f32>,
    #[cfg_attr(not(test), allow(dead_code))]
    pub period: f32,
    /// Ridge pixels after enhancement.
    pub ridges: Vec<bool>,
}

pub(crate) fn prepare(img: &FingerImage) -> Result<Prepared, FingerError> {
    let raw = img.field();
    let (w, h) = (raw.w, raw.h);

    // Local normalization removes uneven pressure and lighting.
    let mean = raw.box_mean(WIN);
    let sq = raw.map(|v| v * v).box_mean(WIN);
    let std: Vec<f32> = (0..w * h)
        .map(|i| libm::sqrtf((sq.v[i] - mean.v[i] * mean.v[i]).max(0.0)))
        .collect();
    let norm = Field {
        w,
        h,
        v: (0..w * h)
            .map(|i| (raw.v[i] - mean.v[i]) / std[i].max(4.0))
            .collect(),
    };

    // Foreground: where the ridges make the image vary.
    let mut sorted = std.clone();
    sorted.sort_unstable_by(|a, b| a.partial_cmp(b).unwrap_or(core::cmp::Ordering::Equal));
    let p90 = sorted[sorted.len() * 9 / 10];
    if p90 < 10.0 {
        return Err(FingerError::NoFinger);
    }
    let raw_mask = Field {
        w,
        h,
        v: std
            .iter()
            .map(|&s| if s > 0.35 * p90 { 1.0 } else { 0.0 })
            .collect(),
    };
    let mask: Vec<bool> = raw_mask.box_mean(WIN).v.iter().map(|&m| m > 0.5).collect();
    let fg = mask.iter().filter(|m| **m).count() as f32 / (w * h) as f32;
    if fg < MIN_FOREGROUND {
        return Err(FingerError::NoFinger);
    }

    let (orient, coherence) = orientation(&norm);
    let period = ridge_period(&norm, &mask, &orient, &coherence);
    let bank = GaborBank::new(period, (0.4 * period).clamp(2.5, 5.0), ORIENTATION_BINS);
    let enhanced = bank.apply(&norm, &orient, Some(&mask));
    // Ridges are dark, so the even Gabor response is negative on them.
    let ridges = (0..w * h).map(|i| mask[i] && enhanced.v[i] < 0.0).collect();
    Ok(Prepared {
        w,
        h,
        mask,
        coherence,
        period,
        ridges,
    })
}

/// Ridge orientation from smoothed squared gradients (doubled angles, so
/// opposite gradients reinforce instead of cancelling).
pub(crate) fn orientation(f: &Field) -> (Vec<f32>, Vec<f32>) {
    let (w, h) = (f.w, f.h);
    let (mut gxx, mut gyy, mut gxy) = (Field::new(w, h), Field::new(w, h), Field::new(w, h));
    for y in 1..h - 1 {
        for x in 1..w - 1 {
            let p =
                |dx: isize, dy: isize| f.at((x as isize + dx) as usize, (y as isize + dy) as usize);
            let gx = (p(1, -1) + 2.0 * p(1, 0) + p(1, 1)) - (p(-1, -1) + 2.0 * p(-1, 0) + p(-1, 1));
            let gy = (p(-1, 1) + 2.0 * p(0, 1) + p(1, 1)) - (p(-1, -1) + 2.0 * p(0, -1) + p(1, -1));
            let i = y * w + x;
            gxx.v[i] = gx * gx;
            gyy.v[i] = gy * gy;
            gxy.v[i] = gx * gy;
        }
    }
    let (a, b, c) = (gxx.box_mean(WIN), gyy.box_mean(WIN), gxy.box_mean(WIN));
    let vx = Field {
        w,
        h,
        v: (0..w * h).map(|i| a.v[i] - b.v[i]).collect(),
    }
    .box_mean(6)
    .box_mean(6);
    let vy = Field {
        w,
        h,
        v: (0..w * h).map(|i| 2.0 * c.v[i]).collect(),
    }
    .box_mean(6)
    .box_mean(6);
    let energy = Field {
        w,
        h,
        v: (0..w * h).map(|i| a.v[i] + b.v[i]).collect(),
    }
    .box_mean(6)
    .box_mean(6);
    let mut orient = Vec::with_capacity(w * h);
    let mut coherence = Vec::with_capacity(w * h);
    for i in 0..w * h {
        // Gradient direction is 0.5·atan2(vy, vx); ridges run across it.
        let mut th = 0.5 * libm::atan2f(vy.v[i], vx.v[i]) + PI / 2.0;
        if th >= PI {
            th -= PI;
        }
        orient.push(th);
        coherence.push(libm::sqrtf(vx.v[i] * vx.v[i] + vy.v[i] * vy.v[i]) / energy.v[i].max(1e-6));
    }
    (orient, coherence)
}

/// Median ridge period over coherent blocks: the first autocorrelation
/// peak of the intensity profile across the ridges (robust to the small
/// noise bumps that make peak counting read too short a period).
fn ridge_period(f: &Field, mask: &[bool], orient: &[f32], coherence: &[f32]) -> f32 {
    const B: usize = 48;
    let mut periods = Vec::new();
    let mut by = B / 2;
    while by + B / 2 < f.h {
        let mut bx = B / 2;
        while bx + B / 2 < f.w {
            let i = by * f.w + bx;
            if mask[i] && coherence[i] > 0.5 {
                let th = orient[i];
                let (rx, ry) = (libm::cosf(th), libm::sinf(th)); // along ridges
                let (nx, ny) = (-ry, rx); // across ridges
                let mut sig: Vec<f32> = (0..B)
                    .map(|k| {
                        let t = k as f32 - (B / 2) as f32;
                        (-6..=6)
                            .map(|s| {
                                let s = s as f32;
                                f.sample(bx as f32 + t * nx + s * rx, by as f32 + t * ny + s * ry)
                            })
                            .sum::<f32>()
                    })
                    .collect();
                let mean = sig.iter().sum::<f32>() / B as f32;
                sig.iter_mut().for_each(|v| *v -= mean);
                let ac = |l: usize| {
                    (0..B - l).map(|k| sig[k] * sig[k + l]).sum::<f32>() / (B - l) as f32
                };
                let (lo, hi) = (MIN_PERIOD as usize, MAX_PERIOD as usize);
                let acs: Vec<f32> = (lo - 1..=hi + 1).map(ac).collect();
                let peak = (1..acs.len() - 1)
                    .filter(|&k| acs[k] > 0.0 && acs[k] >= acs[k - 1] && acs[k] >= acs[k + 1])
                    .max_by(|&a, &b| {
                        acs[a]
                            .partial_cmp(&acs[b])
                            .unwrap_or(core::cmp::Ordering::Equal)
                    });
                if let Some(k) = peak {
                    // Parabolic refinement around the peak lag.
                    let (a, b, c) = (acs[k - 1], acs[k], acs[k + 1]);
                    let den = a - 2.0 * b + c;
                    let off = if den < 0.0 {
                        (0.5 * (a - c) / den).clamp(-0.5, 0.5)
                    } else {
                        0.0
                    };
                    periods.push((lo - 1 + k) as f32 + off);
                }
            }
            bx += B / 2;
        }
        by += B / 2;
    }
    if periods.len() < 3 {
        DEFAULT_PERIOD
    } else {
        median(&mut periods)
    }
}

/// Even-symmetric Gabor filters for `bins` ridge orientations at one ridge
/// period, made zero-mean.
pub(crate) struct GaborBank {
    half: isize,
    bins: usize,
    kernels: Vec<Vec<f32>>,
}

impl GaborBank {
    pub fn new(period: f32, sigma: f32, bins: usize) -> Self {
        let half = libm::ceilf(3.0 * sigma) as isize;
        let kernels = (0..bins)
            .map(|b| {
                let normal = PI * b as f32 / bins as f32 + PI / 2.0;
                let (cn, sn) = (libm::cosf(normal), libm::sinf(normal));
                let mut k = Vec::new();
                let mut wts = Vec::new();
                for dy in -half..=half {
                    for dx in -half..=half {
                        let (fx, fy) = (dx as f32, dy as f32);
                        let wgt = libm::expf(-(fx * fx + fy * fy) / (2.0 * sigma * sigma));
                        k.push(wgt * libm::cosf(2.0 * PI * (fx * cn + fy * sn) / period));
                        wts.push(wgt);
                    }
                }
                let (ks, ws): (f32, f32) = (k.iter().sum(), wts.iter().sum());
                for (kv, wv) in k.iter_mut().zip(&wts) {
                    *kv -= wv * ks / ws;
                }
                k
            })
            .collect();
        GaborBank {
            half,
            bins,
            kernels,
        }
    }

    /// Filter each pixel with the kernel of its orientation. Pixels outside
    /// `mask` are left 0; samples beyond the image count as 0.
    pub fn apply(&self, f: &Field, orient: &[f32], mask: Option<&[bool]>) -> Field {
        let (w, h) = (f.w as isize, f.h as isize);
        let size = (2 * self.half + 1) as usize;
        let mut out = Field::new(f.w, f.h);
        for y in 0..h {
            for x in 0..w {
                let i = (y * w + x) as usize;
                if mask.is_some_and(|m| !m[i]) {
                    continue;
                }
                let bin = (libm::roundf(orient[i] / PI * self.bins as f32) as usize) % self.bins;
                let k = &self.kernels[bin];
                let mut acc = 0f32;
                for dy in -self.half..=self.half {
                    let yy = y + dy;
                    if yy < 0 || yy >= h {
                        continue;
                    }
                    let row = (yy * w) as usize;
                    let krow = ((dy + self.half) as usize) * size;
                    for dx in -self.half..=self.half {
                        let xx = x + dx;
                        if xx < 0 || xx >= w {
                            continue;
                        }
                        acc += k[krow + (dx + self.half) as usize] * f.v[row + xx as usize];
                    }
                }
                out.v[i] = acc;
            }
        }
        out
    }
}

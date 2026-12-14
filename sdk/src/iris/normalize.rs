//! Daugman's rubber-sheet model: the iris ring, unwrapped into a fixed
//! rows × cols rectangle (radius × angle), so pupil size, iris size and
//! position stop mattering.
//!
//! Column `j` is the angle 2πj/cols measured from the pupil centre (0 =
//! towards +x, increasing towards +y, i.e. clockwise on screen); row `i` runs
//! from the pupil boundary outwards to the limbus along that ray. Samples
//! that are under an eyelid, reflections, outside the image, or outliers
//! against the iris's own intensity (eyelashes) are marked invalid.

use alloc::vec;
use alloc::vec::Vec;
use core::f32::consts::PI;

use super::image::{median, GrayImage, SPECULAR};
use super::segment::Segmentation;

/// The first and last fraction of the ring are left out: the boundaries are
/// blurred and segmentation is off by a pixel or two.
const RHO_IN: f32 = 0.06;
const RHO_OUT: f32 = 0.94;
/// Samples further than this many robust standard deviations from the
/// iris median are eyelash, shadow or glare.
const OUTLIER_SIGMAS: f32 = 3.0;
/// Pixels this close to an eyelid edge are masked too (lashes, blur).
const LID_MARGIN: f32 = 3.0;

/// The unwrapped iris. `values[i * cols + j]`.
#[derive(Debug, Clone)]
pub struct Polar {
    pub rows: usize,
    pub cols: usize,
    pub values: Vec<f32>,
    pub valid: Vec<bool>,
}

impl Polar {
    pub fn valid_fraction(&self) -> f32 {
        self.valid.iter().filter(|v| **v).count() as f32 / self.valid.len().max(1) as f32
    }
}

pub fn normalize(img: &GrayImage, seg: &Segmentation, rows: usize, cols: usize) -> Polar {
    let p = img.plane();
    let (cp, ci) = (seg.pupil, seg.iris);
    let (dx, dy) = (ci.x - cp.x, ci.y - cp.y);
    let dd = dx * dx + dy * dy;
    let mut values = vec![0f32; rows * cols];
    let mut valid = vec![false; rows * cols];
    for j in 0..cols {
        let th = 2.0 * PI * j as f32 / cols as f32;
        let (ux, uy) = (libm::cosf(th), libm::sinf(th));
        // Where the ray from the pupil centre leaves the iris circle.
        let b = ux * dx + uy * dy;
        let t = b + libm::sqrtf((b * b - dd + ci.r * ci.r).max(0.0));
        let (px, py) = (cp.x + cp.r * ux, cp.y + cp.r * uy);
        let (qx, qy) = (cp.x + t * ux, cp.y + t * uy);
        for i in 0..rows {
            let rho = RHO_IN + (RHO_OUT - RHO_IN) * (i as f32 + 0.5) / rows as f32;
            let (x, y) = (px + rho * (qx - px), py + rho * (qy - py));
            if seg
                .upper_lid
                .iter()
                .chain(&seg.lower_lid)
                .any(|l| l.covers(x, y, LID_MARGIN))
            {
                continue;
            }
            if let Some(v) = p.sample(x, y) {
                if v <= SPECULAR {
                    values[i * cols + j] = v;
                    valid[i * cols + j] = true;
                }
            }
        }
    }

    let mut usable: Vec<f32> = values
        .iter()
        .zip(&valid)
        .filter(|(_, ok)| **ok)
        .map(|(v, _)| *v)
        .collect();
    if usable.len() >= 16 {
        let med = median(&mut usable);
        let mut dev: Vec<f32> = usable.iter().map(|v| libm::fabsf(v - med)).collect();
        let sigma = median(&mut dev).max(1.0) * 1.4826;
        for k in 0..values.len() {
            if valid[k] && libm::fabsf(values[k] - med) > OUTLIER_SIGMAS * sigma {
                valid[k] = false;
            }
        }
        // Grow the invalid regions by one sample: their edges are mixed.
        let orig = valid.clone();
        for i in 0..rows {
            for j in 0..cols {
                let k = i * cols + j;
                if !orig[k] {
                    continue;
                }
                let left = orig[i * cols + (j + cols - 1) % cols];
                let right = orig[i * cols + (j + 1) % cols];
                let up = i == 0 || orig[k - cols];
                let down = i + 1 == rows || orig[k + cols];
                if !(left && right && up && down) {
                    valid[k] = false;
                }
            }
        }
    }
    Polar {
        rows,
        cols,
        values,
        valid,
    }
}

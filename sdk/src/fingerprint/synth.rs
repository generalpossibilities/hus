//! Synthetic fingerprints for tests, until real scanner images are
//! available (after Cappelli and Maltoni's SFinGe). A master fingerprint is
//! a ridge pattern grown from noise by Gabor filters that follow a loop,
//! whorl or arch orientation field (Sherlock–Monro zero-pole model), so its
//! minutiae arise naturally. An impression presses it onto the scanner with
//! rotation, shift, skin distortion, partial contact, dry patches and noise.

use alloc::vec::Vec;
use core::f32::consts::PI;

use super::enhance::GaborBank;
use super::image::Field;
use crate::iris::synth::Rng;

pub struct Master {
    /// Ridge pattern in [−1, 1]; positive on ridges.
    pub(crate) ridges: Field,
    /// Ridge period it was grown with, px.
    pub period: f32,
}

pub const MASTER_W: usize = 300;
pub const MASTER_H: usize = 330;

/// `seed % 3`: 0 loop, 1 whorl, 2 arch.
#[allow(clippy::type_complexity)]
pub fn master(seed: u64) -> Master {
    let (w, h) = (MASTER_W, MASTER_H);
    let mut rng = Rng::new(seed ^ 0xF1A9);
    let (cx, cy) = (w as f32 / 2.0, h as f32 / 2.0);
    let (cores, deltas): (Vec<(f32, f32)>, Vec<(f32, f32)>) = match seed % 3 {
        0 => {
            let c = (
                cx + rng.range(-25.0, 25.0),
                cy - 30.0 + rng.range(-20.0, 20.0),
            );
            let side = if rng.unit() < 0.5 { -1.0 } else { 1.0 };
            let d = (
                c.0 + side * rng.range(70.0, 110.0),
                c.1 + rng.range(100.0, 140.0),
            );
            (alloc::vec![c], alloc::vec![d])
        }
        1 => {
            let c = (
                cx + rng.range(-20.0, 20.0),
                cy - 20.0 + rng.range(-15.0, 15.0),
            );
            let (a, r) = (rng.range(0.0, PI), rng.range(12.0, 22.0));
            let (ox, oy) = (r * libm::cosf(a), r * libm::sinf(a));
            (
                alloc::vec![(c.0 + ox, c.1 + oy), (c.0 - ox, c.1 - oy)],
                alloc::vec![
                    (c.0 - rng.range(100.0, 130.0), c.1 + rng.range(100.0, 130.0)),
                    (c.0 + rng.range(100.0, 130.0), c.1 + rng.range(100.0, 130.0)),
                ],
            )
        }
        _ => (Vec::new(), Vec::new()),
    };
    let base = rng.range(-0.15, 0.15);
    let bump = rng.range(0.6, 1.2);
    let mut orient = Vec::with_capacity(w * h);
    for y in 0..h {
        for x in 0..w {
            let (fx, fy) = (x as f32, y as f32);
            let th = if cores.is_empty() {
                // Arch: ridges rise over the middle, flatter further down.
                let s = 90.0;
                let t = (fx - cx) / s;
                let fall = libm::expf(-((fy - (cy - 40.0)) / 160.0) * ((fy - (cy - 40.0)) / 160.0));
                base + libm::atanf(-bump * 2.0 * t * libm::expf(-t * t) * fall)
            } else {
                let sum_c: f32 = cores.iter().map(|c| libm::atan2f(fy - c.1, fx - c.0)).sum();
                let sum_d: f32 = deltas
                    .iter()
                    .map(|d| libm::atan2f(fy - d.1, fx - d.0))
                    .sum();
                base + 0.5 * (sum_c - sum_d)
            };
            let mut th = th % PI;
            if th < 0.0 {
                th += PI;
            }
            orient.push(th);
        }
    }
    let period = rng.range(8.5, 10.0);
    let mut f = Field {
        w,
        h,
        v: (0..w * h).map(|_| rng.range(-1.0, 1.0)).collect(),
    };
    let bank = GaborBank::new(period, 0.27 * period, 24);
    for _ in 0..6 {
        f = bank.apply(&f, &orient, None);
        let s = libm::sqrtf(f.v.iter().map(|v| v * v).sum::<f32>() / f.v.len() as f32).max(1e-6);
        for v in f.v.iter_mut() {
            *v = libm::tanhf(1.5 * *v / s);
        }
    }
    Master { ridges: f, period }
}

/// How one press on the scanner looks.
#[derive(Debug, Clone)]
pub struct Press {
    /// Finger rotation, radians, clockwise on screen.
    pub rotation: f32,
    pub dx: f32,
    pub dy: f32,
    /// Amplitude of the smooth skin distortion, px.
    pub distortion: f32,
    pub noise: f32,
    /// How much dry patches fade the ridges, 0–1.
    pub dry: f32,
    pub seed: u64,
}

impl Press {
    pub fn clean() -> Self {
        Press {
            rotation: 0.0,
            dx: 0.0,
            dy: 0.0,
            distortion: 0.0,
            noise: 6.0,
            dry: 0.0,
            seed: 1,
        }
    }
}

pub const IMP_W: usize = 256;
pub const IMP_H: usize = 288;

pub fn impression(m: &Master, p: &Press) -> Vec<u8> {
    let mut rng = Rng::new(p.seed);
    let ph: [f32; 6] = core::array::from_fn(|_| rng.range(0.0, 2.0 * PI));
    let (ox, oy) = (IMP_W as f32 / 2.0, IMP_H as f32 / 2.0);
    let (mcx, mcy) = (m.ridges.w as f32 / 2.0, m.ridges.h as f32 / 2.0);
    let (c, s) = (libm::cosf(p.rotation), libm::sinf(p.rotation));
    let mut out = Vec::with_capacity(IMP_W * IMP_H);
    for y in 0..IMP_H {
        for x in 0..IMP_W {
            let (fx, fy) = (x as f32, y as f32);
            let (mut u, mut v) = (fx - ox, fy - oy);
            u += p.distortion * libm::sinf(fx / 37.0 + ph[0]) * libm::cosf(fy / 41.0 + ph[1]);
            v += p.distortion * libm::cosf(fx / 43.0 + ph[2]) * libm::sinf(fy / 29.0 + ph[3]);
            // Impression = R(rotation)·(master − centre) + shift.
            let (a, b) = (u - p.dx, v - p.dy);
            let r = m.ridges.sample(c * a + s * b + mcx, -s * a + c * b + mcy);
            let e = (u / (0.43 * IMP_W as f32)) * (u / (0.43 * IMP_W as f32))
                + ((v + 6.0) / (0.47 * IMP_H as f32)) * ((v + 6.0) / (0.47 * IMP_H as f32));
            let contact = ((1.0 - e) * 8.0).clamp(0.0, 1.0);
            let dryness =
                p.dry * (0.5 + 0.5 * libm::sinf(fx * 0.09 + ph[4]) * libm::sinf(fy * 0.07 + ph[5]));
            let ink = ((r + 1.0) / 2.0) * (1.0 - dryness);
            let val = 215.0 - 150.0 * ink * contact + p.noise * rng.gauss();
            out.push(libm::roundf(val.clamp(0.0, 255.0)) as u8);
        }
    }
    out
}

//! Minutia Cylinder-Code (Cappelli, Ferrara, Maltoni 2010), binary form, with
//! a score made only of operations that are cheap on secret shares.
//!
//! Each minutia gets a **cylinder**: a grid of `ns × ns` spatial cells around
//! it, rotated to the minutia's direction, times `nd` direction bins. A cell
//! bit says whether neighbouring minutiae lie near that cell with that
//! relative direction. Cylinders don't depend on where the finger lies on the
//! scanner or how it is rotated, so two fingers are compared without aligning
//! them, which is what makes the comparison practical inside MPC.
//!
//! The comparison ([`mcc_compare`]) uses only:
//!
//! - inner products of bit vectors (`dot = |a ∧ b|`) and bit counts,
//! - a linear test per cylinder pair: `2·dot·100 > τ·(|a| + |b|)` (the Dice
//!   similarity above τ/100),
//! - OR along rows and columns, and two counts compared with a constant.
//!
//! Two fingers match when at least `min_pairs` cylinders of each have a
//! strong partner in the other. [`crate::mpc`] computes exactly this on
//! shares; the plain version here is the reference and what calibration
//! runs on.

use alloc::vec::Vec;
use core::f32::consts::PI;

use super::minutiae::Minutia;

/// Cylinder parameters. The defaults follow the MCC paper at 500 ppi with a
/// coarser grid (8 × 8 × 6 = 384 bits) to keep shares and MPC cheap.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MccParams {
    /// Cylinder radius in pixels.
    pub radius: f32,
    /// Spatial cells per side.
    pub ns: usize,
    /// Direction bins.
    pub nd: usize,
    /// Spatial spread of a neighbour's contribution.
    pub sigma_s: f32,
    /// Directional spread.
    pub sigma_d: f32,
    /// Contribution above which a cell bit is set.
    pub mu: f32,
    /// A cell is valid within this distance of some minutia (stands in for
    /// the paper's convex hull enlarged by Ω).
    pub omega: f32,
    /// Fraction of valid cells a cylinder needs.
    pub min_valid: f32,
    /// Neighbours a cylinder needs.
    pub min_neighbours: usize,
    /// Cylinders kept per finger (the most central ones); fewer are padded
    /// with empty ones, so every finger has the same size.
    pub max_cylinders: usize,
}

impl Default for MccParams {
    fn default() -> Self {
        MccParams {
            radius: 70.0,
            ns: 8,
            nd: 6,
            sigma_s: 28.0 / 3.0,
            sigma_d: 2.0 * PI / 9.0,
            mu: 0.01,
            omega: 50.0,
            min_valid: 0.6,
            min_neighbours: 2,
            max_cylinders: 32,
        }
    }
}

impl MccParams {
    pub fn bits(&self) -> usize {
        self.ns * self.ns * self.nd
    }

    pub fn words(&self) -> usize {
        self.bits().div_ceil(64)
    }
}

/// How two fingers' cylinders are compared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MccMatchParams {
    /// Dice similarity × 100 a cylinder pair must exceed.
    pub tau: u32,
    /// Cylinders of each finger that need a strong partner.
    pub min_pairs: u32,
}

/// Calibrated on synthetic fingers (16 fingers, hard second impression:
/// rotation, displacement, distortion, noise, dry skin): at τ = 50 every
/// genuine pair had ≥ 10 strong cylinders (median 20), no impostor pair more
/// than 2. Real scans must recalibrate this.
impl Default for MccMatchParams {
    fn default() -> Self {
        MccMatchParams {
            tau: 50,
            min_pairs: 6,
        }
    }
}

/// One finger's cylinders: `max_cylinders × words` u64 words, empty
/// cylinders all zero.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MccTemplate {
    pub words: usize,
    pub cylinders: Vec<Vec<u64>>,
}

impl MccTemplate {
    /// Cylinders with at least one bit set.
    pub fn valid(&self) -> usize {
        self.cylinders
            .iter()
            .filter(|c| c.iter().any(|&w| w != 0))
            .count()
    }

    /// Words, cylinder after cylinder, u64 LE.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.cylinders
            .iter()
            .flatten()
            .flat_map(|w| w.to_le_bytes())
            .collect()
    }

    pub fn from_bytes(b: &[u8], p: &MccParams) -> Option<Self> {
        let words = p.words();
        if b.len() != p.max_cylinders * words * 8 {
            return None;
        }
        let all: Vec<u64> = b
            .chunks_exact(8)
            .map(|c| u64::from_le_bytes(c.try_into().unwrap()))
            .collect();
        Some(MccTemplate {
            words,
            cylinders: all.chunks(words).map(|c| c.to_vec()).collect(),
        })
    }
}

fn wrap(a: f32) -> f32 {
    let mut a = a % (2.0 * PI);
    if a <= -PI {
        a += 2.0 * PI;
    } else if a > PI {
        a -= 2.0 * PI;
    }
    a
}

fn gauss(x: f32, sigma: f32) -> f32 {
    libm::expf(-x * x / (2.0 * sigma * sigma)) / (sigma * libm::sqrtf(2.0 * PI))
}

/// The cylinders of one finger.
pub fn mcc_template(minutiae: &[Minutia], p: &MccParams) -> MccTemplate {
    let (ns, nd, words) = (p.ns, p.nd, p.words());
    let ds = 2.0 * p.radius / ns as f32;
    let dd = 2.0 * PI / nd as f32;
    let reach = p.radius + 3.0 * p.sigma_s;
    let cx = minutiae.iter().map(|m| m.x).sum::<f32>() / minutiae.len().max(1) as f32;
    let cy = minutiae.iter().map(|m| m.y).sum::<f32>() / minutiae.len().max(1) as f32;

    let mut made: Vec<(f32, Vec<u64>)> = Vec::new();
    for (mi, m) in minutiae.iter().enumerate() {
        let neighbours: Vec<&Minutia> = minutiae
            .iter()
            .enumerate()
            .filter(|&(t, n)| t != mi && libm::hypotf(n.x - m.x, n.y - m.y) <= reach)
            .map(|(_, n)| n)
            .collect();
        if neighbours.len() < p.min_neighbours {
            continue;
        }
        let (s, c) = (libm::sinf(m.angle), libm::cosf(m.angle));
        let mut bits = alloc::vec![0u64; words];
        let (mut inside, mut valid) = (0usize, 0usize);
        for i in 0..ns {
            for j in 0..ns {
                let (u, v) = (
                    (i as f32 + 0.5 - ns as f32 / 2.0) * ds,
                    (j as f32 + 0.5 - ns as f32 / 2.0) * ds,
                );
                if libm::hypotf(u, v) > p.radius {
                    continue;
                }
                inside += 1;
                let (px, py) = (m.x + c * u - s * v, m.y + s * u + c * v);
                if !minutiae
                    .iter()
                    .any(|n| libm::hypotf(n.x - px, n.y - py) <= p.omega)
                {
                    continue;
                }
                valid += 1;
                for k in 0..nd {
                    let phi = -PI + (k as f32 + 0.5) * dd;
                    let mut sum = 0.0;
                    for n in &neighbours {
                        let d = libm::hypotf(n.x - px, n.y - py);
                        if d > 3.0 * p.sigma_s {
                            continue;
                        }
                        let dtheta = wrap(n.angle - m.angle);
                        sum += gauss(d, p.sigma_s) * gauss(wrap(phi - dtheta), p.sigma_d) * dd;
                    }
                    if sum > p.mu {
                        let bit = (i * ns + j) * nd + k;
                        bits[bit / 64] |= 1 << (bit % 64);
                    }
                }
            }
        }
        if inside == 0
            || (valid as f32) < p.min_valid * inside as f32
            || bits.iter().all(|&w| w == 0)
        {
            continue;
        }
        made.push((libm::hypotf(m.x - cx, m.y - cy), bits));
    }
    made.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(core::cmp::Ordering::Equal));
    let mut cylinders: Vec<Vec<u64>> = made
        .into_iter()
        .take(p.max_cylinders)
        .map(|(_, b)| b)
        .collect();
    cylinders.resize(p.max_cylinders, alloc::vec![0u64; words]);
    MccTemplate { words, cylinders }
}

/// The result of [`mcc_compare`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MccMatch {
    /// Cylinders of the first finger with a strong partner.
    pub rows: u32,
    /// Cylinders of the second finger with a strong partner.
    pub cols: u32,
}

impl MccMatch {
    pub fn is_match(&self, p: &MccMatchParams) -> bool {
        self.rows >= p.min_pairs && self.cols >= p.min_pairs
    }
}

fn popcount(v: &[u64]) -> u32 {
    v.iter().map(|w| w.count_ones()).sum()
}

/// Whether a cylinder pair is strong: `2·dot·100 > τ·(|a| + |b|)`.
pub fn strong_pair(a: &[u64], b: &[u64], tau: u32) -> bool {
    let dot: u32 = a.iter().zip(b).map(|(x, y)| (x & y).count_ones()).sum();
    200 * dot > tau * (popcount(a) + popcount(b))
}

/// Compare two fingers' cylinders (see the module docs).
pub fn mcc_compare(a: &MccTemplate, b: &MccTemplate, p: &MccMatchParams) -> MccMatch {
    let mut col_hit = alloc::vec![false; b.cylinders.len()];
    let mut rows = 0;
    for ca in &a.cylinders {
        let mut hit = false;
        for (j, cb) in b.cylinders.iter().enumerate() {
            if strong_pair(ca, cb, p.tau) {
                hit = true;
                col_hit[j] = true;
            }
        }
        rows += hit as u32;
    }
    MccMatch {
        rows,
        cols: col_hit.iter().filter(|&&h| h).count() as u32,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fingerprint::synth::{impression, master, Press, IMP_H, IMP_W};
    use crate::fingerprint::{fingerprint_template, FingerImage};

    fn minutiae_of(seed: u64, press: &Press) -> Vec<Minutia> {
        let px = impression(&master(seed), press);
        fingerprint_template(&FingerImage::new(IMP_W, IMP_H, &px).unwrap())
            .unwrap()
            .minutiae()
            .to_vec()
    }

    fn hard(seed: u64, k: u64) -> Press {
        Press {
            rotation: 0.15,
            dx: 10.0,
            dy: -8.0,
            distortion: 2.0,
            noise: 9.0,
            dry: 0.2,
            seed: 60 + k + seed,
        }
    }

    #[test]
    fn cylinders_are_fixed_size_and_round_trip() {
        let p = MccParams::default();
        let t = mcc_template(
            &minutiae_of(
                3000,
                &Press {
                    seed: 1,
                    ..Press::clean()
                },
            ),
            &p,
        );
        assert_eq!(t.cylinders.len(), p.max_cylinders);
        assert!(t.valid() >= 12, "{} valid cylinders", t.valid());
        let b = t.to_bytes();
        assert_eq!(b.len(), p.max_cylinders * p.words() * 8);
        assert_eq!(MccTemplate::from_bytes(&b, &p).unwrap(), t);
    }

    #[test]
    fn same_finger_matches_and_different_fingers_do_not() {
        let (p, mp) = (MccParams::default(), MccMatchParams::default());
        let fingers: Vec<u64> = (0..6).map(|i| 3100 + i).collect();
        let enrolled: Vec<MccTemplate> = fingers
            .iter()
            .map(|&f| {
                mcc_template(
                    &minutiae_of(
                        f,
                        &Press {
                            seed: f,
                            ..Press::clean()
                        },
                    ),
                    &p,
                )
            })
            .collect();
        for (i, &f) in fingers.iter().enumerate() {
            let again = mcc_template(&minutiae_of(f, &hard(f, i as u64)), &p);
            let m = mcc_compare(&again, &enrolled[i], &mp);
            assert!(m.is_match(&mp), "finger {f}: {m:?}");
            for (j, other) in enrolled.iter().enumerate() {
                if j != i {
                    let m = mcc_compare(&again, other, &mp);
                    assert!(!m.is_match(&mp), "finger {f} vs {}: {m:?}", fingers[j]);
                }
            }
        }
    }

    #[test]
    #[ignore = "diagnostic: genuine and impostor score distributions"]
    fn distributions() {
        let p = MccParams::default();
        let n = 16u64;
        let enrolled: Vec<MccTemplate> = (0..n)
            .map(|i| {
                mcc_template(
                    &minutiae_of(
                        4000 + i,
                        &Press {
                            seed: i,
                            ..Press::clean()
                        },
                    ),
                    &p,
                )
            })
            .collect();
        let again: Vec<MccTemplate> = (0..n)
            .map(|i| mcc_template(&minutiae_of(4000 + i, &hard(4000 + i, i)), &p))
            .collect();
        for tau in [50u32, 55, 60, 65, 70] {
            let mp = MccMatchParams { tau, min_pairs: 0 };
            let mut genuine: Vec<u32> = (0..n as usize)
                .map(|i| {
                    let m = mcc_compare(&again[i], &enrolled[i], &mp);
                    m.rows.min(m.cols)
                })
                .collect();
            let mut impostor = Vec::new();
            for i in 0..n as usize {
                for j in 0..n as usize {
                    if i != j {
                        let m = mcc_compare(&again[i], &enrolled[j], &mp);
                        impostor.push(m.rows.min(m.cols));
                    }
                }
            }
            genuine.sort();
            impostor.sort();
            std::println!(
                "tau {tau}: genuine min {} median {} | impostor max {} p99 {} median {} | valid {}",
                genuine[0],
                genuine[genuine.len() / 2],
                impostor[impostor.len() - 1],
                impostor[impostor.len() * 99 / 100],
                impostor[impostor.len() / 2],
                enrolled[0].valid()
            );
        }
    }
}

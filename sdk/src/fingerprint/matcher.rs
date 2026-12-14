//! Matching two minutiae sets: each minutia is described by its nearest
//! neighbours in its own frame (distance, bearing, relative direction),
//! which doesn't change with rotation or position. The most similar
//! descriptor pairs propose alignments; under each, minutiae that land close
//! with a similar direction are paired one-to-one, and the best alignment's
//! pair count is the result.

use alloc::vec::Vec;

use super::image::wrap_pi;
use super::minutiae::Minutia;

const NEIGHBOURS: usize = 6;
const MAX_NEIGHBOUR_DIST: f32 = 90.0;
/// Descriptor tolerances: distance (px), bearing and relative direction (rad).
const D_TOL: f32 = 10.0;
const PHI_TOL: f32 = 0.35;
const PSI_TOL: f32 = 0.45;
/// Alignments tried (the best descriptor pairs).
const SEEDS: usize = 12;
/// Loose pairing under a seed alignment, used only to refine it.
const COARSE_DIST: f32 = 15.0;
const COARSE_ANGLE: f32 = 0.5;
/// Pairing after the least-squares refinement: about one ridge period. At
/// 15 px nearly every minutia has a chance partner (one per ~740 px² on a
/// typical print), so different fingers would pair by accident.
const PAIR_DIST: f32 = 8.0;
const PAIR_ANGLE: f32 = 0.35;

/// The same finger needs at least this many paired minutiae (the
/// traditional 12-point standard) …
pub const FINGER_MATCH_MIN: u32 = 12;
/// … and at least this score, matched² / (|A|·|B|): a raw count alone
/// favours prints with many minutiae, which offer more chance pairs. On
/// synthetic prints genuine pairs score 0.37–0.65 and different fingers at
/// most 0.065. **Neither is calibrated yet** on our scanner's images.
pub const FINGER_MIN_SCORE: f32 = 0.15;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FingerMatch {
    /// Minutiae paired under the best alignment.
    pub matched: u32,
    /// matched² / (|A| · |B|), 0–1.
    pub score: f32,
    /// Rotation of the second print relative to the first, radians.
    pub rotation: f32,
}

impl FingerMatch {
    pub fn is_same_finger(&self) -> bool {
        self.matched >= FINGER_MATCH_MIN && self.score >= FINGER_MIN_SCORE
    }
}

#[derive(Clone, Copy)]
struct Local {
    d: f32,
    phi: f32,
    psi: f32,
}

fn descriptors(m: &[Minutia]) -> Vec<Vec<Local>> {
    m.iter()
        .enumerate()
        .map(|(i, a)| {
            let mut near: Vec<(f32, usize)> = m
                .iter()
                .enumerate()
                .filter(|(j, _)| *j != i)
                .map(|(j, b)| {
                    (
                        libm::sqrtf((b.x - a.x) * (b.x - a.x) + (b.y - a.y) * (b.y - a.y)),
                        j,
                    )
                })
                .filter(|(d, _)| *d <= MAX_NEIGHBOUR_DIST)
                .collect();
            near.sort_by(|x, y| x.0.partial_cmp(&y.0).unwrap_or(core::cmp::Ordering::Equal));
            near.truncate(NEIGHBOURS);
            near.into_iter()
                .map(|(d, j)| {
                    let b = m[j];
                    Local {
                        d,
                        phi: wrap_pi(libm::atan2f(b.y - a.y, b.x - a.x) - a.angle),
                        psi: wrap_pi(b.angle - a.angle),
                    }
                })
                .collect()
        })
        .collect()
}

fn similarity(a: &[Local], b: &[Local]) -> f32 {
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let mut used = [false; NEIGHBOURS];
    let mut total = 0f32;
    for la in a {
        let mut best: Option<(usize, f32)> = None;
        for (k, lb) in b.iter().enumerate() {
            if used[k] {
                continue;
            }
            let dd = libm::fabsf(la.d - lb.d);
            let dphi = libm::fabsf(wrap_pi(la.phi - lb.phi));
            let dpsi = libm::fabsf(wrap_pi(la.psi - lb.psi));
            if dd < D_TOL && dphi < PHI_TOL && dpsi < PSI_TOL {
                let e = dd / D_TOL + dphi / PHI_TOL + dpsi / PSI_TOL;
                if best.map_or(true, |(_, be)| e < be) {
                    best = Some((k, e));
                }
            }
        }
        if let Some((k, e)) = best {
            used[k] = true;
            total += 1.0 - e / 3.0;
        }
    }
    total / a.len().max(b.len()) as f32
}

pub(crate) fn compare(a: &[Minutia], b: &[Minutia]) -> FingerMatch {
    let mut best = FingerMatch {
        matched: 0,
        score: 0.0,
        rotation: 0.0,
    };
    if a.is_empty() || b.is_empty() {
        return best;
    }
    let (la, lb) = (descriptors(a), descriptors(b));
    let mut seeds: Vec<(f32, usize, usize)> = Vec::new();
    for (i, da) in la.iter().enumerate() {
        for (j, db) in lb.iter().enumerate() {
            let s = similarity(da, db);
            if s > 0.0 {
                seeds.push((s, i, j));
            }
        }
    }
    seeds.sort_by(|x, y| y.0.partial_cmp(&x.0).unwrap_or(core::cmp::Ordering::Equal));
    seeds.truncate(SEEDS);

    for &(_, i, j) in &seeds {
        let rot = wrap_pi(b[j].angle - a[i].angle);
        let (c, sn) = (libm::cosf(rot), libm::sinf(rot));
        let seed = Rigid {
            c,
            s: sn,
            rot,
            tx: b[j].x - (c * a[i].x - sn * a[i].y),
            ty: b[j].y - (sn * a[i].x + c * a[i].y),
        };
        let coarse = pair(a, b, &seed, COARSE_DIST, COARSE_ANGLE);
        if coarse.len() < 3 {
            continue;
        }
        let refined = fit(a, b, &coarse);
        let n = pair(a, b, &refined, PAIR_DIST, PAIR_ANGLE).len() as u32;
        if n > best.matched {
            best = FingerMatch {
                matched: n,
                score: (n * n) as f32 / (a.len() * b.len()) as f32,
                rotation: refined.rot,
            };
        }
    }
    best
}

/// x' = R·x + t.
struct Rigid {
    c: f32,
    s: f32,
    rot: f32,
    tx: f32,
    ty: f32,
}

impl Rigid {
    fn apply(&self, m: &Minutia) -> (f32, f32, f32) {
        (
            self.c * m.x - self.s * m.y + self.tx,
            self.s * m.x + self.c * m.y + self.ty,
            m.angle + self.rot,
        )
    }
}

/// Pair minutiae of `a` (moved by `t`) with those of `b` within the
/// tolerances, nearest first, one-to-one.
fn pair(a: &[Minutia], b: &[Minutia], t: &Rigid, dist: f32, angle: f32) -> Vec<(usize, usize)> {
    let mut cands: Vec<(f32, usize, usize)> = Vec::new();
    for (p, ma) in a.iter().enumerate() {
        let (x, y, ang) = t.apply(ma);
        for (q, mb) in b.iter().enumerate() {
            let d = libm::sqrtf((x - mb.x) * (x - mb.x) + (y - mb.y) * (y - mb.y));
            if d < dist && libm::fabsf(wrap_pi(ang - mb.angle)) < angle {
                cands.push((d, p, q));
            }
        }
    }
    cands.sort_by(|x, y| x.0.partial_cmp(&y.0).unwrap_or(core::cmp::Ordering::Equal));
    let (mut used_a, mut used_b) = (alloc::vec![false; a.len()], alloc::vec![false; b.len()]);
    let mut out = Vec::new();
    for (_, p, q) in cands {
        if !used_a[p] && !used_b[q] {
            used_a[p] = true;
            used_b[q] = true;
            out.push((p, q));
        }
    }
    out
}

/// Least-squares rotation and translation taking the paired points of `a`
/// onto those of `b` (2-D Procrustes).
fn fit(a: &[Minutia], b: &[Minutia], pairs: &[(usize, usize)]) -> Rigid {
    let n = pairs.len() as f32;
    let (mut ax, mut ay, mut bx, mut by) = (0f32, 0f32, 0f32, 0f32);
    for &(p, q) in pairs {
        ax += a[p].x;
        ay += a[p].y;
        bx += b[q].x;
        by += b[q].y;
    }
    let (ax, ay, bx, by) = (ax / n, ay / n, bx / n, by / n);
    let (mut sc, mut ss) = (0f32, 0f32);
    for &(p, q) in pairs {
        let (ux, uy, vx, vy) = (a[p].x - ax, a[p].y - ay, b[q].x - bx, b[q].y - by);
        sc += ux * vx + uy * vy;
        ss += ux * vy - uy * vx;
    }
    let rot = libm::atan2f(ss, sc);
    let (c, s) = (libm::cosf(rot), libm::sinf(rot));
    Rigid {
        c,
        s,
        rot,
        tx: bx - (c * ax - s * ay),
        ty: by - (s * ax + c * ay),
    }
}

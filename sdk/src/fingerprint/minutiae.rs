//! Minutiae: where ridges end or split, found on the thinned ridge map by
//! the crossing number, with spurious ones (image border, ridge breaks,
//! spurs, islands, noisy areas) removed.

use alloc::vec;
use alloc::vec::Vec;
use core::f32::consts::PI;

use super::enhance::Prepared;
use super::image::{wrap_pi, Field};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MinutiaKind {
    Ending,
    Bifurcation,
}

/// One minutia. `angle` in [0, 2π), measured like `atan2(dy, dx)` in image
/// coordinates (y down): for an ending, the direction the ridge would
/// continue past its end; for a bifurcation, from the stem into the fork.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Minutia {
    pub x: f32,
    pub y: f32,
    pub angle: f32,
    pub kind: MinutiaKind,
}

/// Minutiae closer than this to the background are border effects.
const BORDER: usize = 14;
/// Two minutiae closer than this are a break, spur or hole: both go.
const MIN_SEPARATION: f32 = 8.0;
/// Ridge length traced from a minutia to find its direction.
const TRACE: usize = 10;
/// A branch shorter than this is a spur or an island.
const MIN_TRACE: usize = 7;
/// Below this orientation coherence the area is too noisy to trust.
const MIN_COHERENCE: f32 = 0.3;
pub const MAX_MINUTIAE: usize = 100;

/// Neighbours P2…P9: clockwise from north.
const NB: [(isize, isize); 8] = [
    (0, -1),
    (1, -1),
    (1, 0),
    (1, 1),
    (0, 1),
    (-1, 1),
    (-1, 0),
    (-1, -1),
];

pub(crate) fn extract(p: &Prepared) -> Vec<Minutia> {
    let (w, h) = (p.w, p.h);
    let mut sk = p.ridges.clone();
    for x in 0..w {
        sk[x] = false;
        sk[(h - 1) * w + x] = false;
    }
    for y in 0..h {
        sk[y * w] = false;
        sk[y * w + w - 1] = false;
    }
    thin(&mut sk, w, h);
    let inner = erode(&p.mask, w, h, BORDER);

    let mut found: Vec<(Minutia, f32)> = Vec::new();
    for y in 1..h - 1 {
        for x in 1..w - 1 {
            let i = y * w + x;
            if !sk[i] {
                continue;
            }
            let n: [bool; 8] =
                NB.map(|(dx, dy)| sk[(y as isize + dy) as usize * w + (x as isize + dx) as usize]);
            // Crossing number: 0→1 transitions around the pixel.
            let runs: Vec<usize> = (0..8).filter(|&k| n[k] && !n[(k + 7) % 8]).collect();
            if !inner[i] || p.coherence[i] < MIN_COHERENCE {
                continue;
            }
            let first = |k: usize| {
                (
                    (x as isize + NB[k].0) as usize,
                    (y as isize + NB[k].1) as usize,
                )
            };
            let m = match runs.len() {
                1 => {
                    let (end, steps, stopped) = trace(&sk, w, h, (x, y), first(runs[0]), TRACE);
                    if stopped && steps < MIN_TRACE {
                        continue; // short ridge fragment or spur
                    }
                    let a = libm::atan2f(y as f32 - end.1 as f32, x as f32 - end.0 as f32);
                    Minutia {
                        x: x as f32,
                        y: y as f32,
                        angle: a,
                        kind: MinutiaKind::Ending,
                    }
                }
                3 => {
                    let mut angles = [0f32; 3];
                    let mut short = false;
                    for (b, &k) in runs.iter().enumerate() {
                        let (end, steps, stopped) = trace(&sk, w, h, (x, y), first(k), TRACE);
                        short |= stopped && steps < MIN_TRACE;
                        angles[b] = libm::atan2f(end.1 as f32 - y as f32, end.0 as f32 - x as f32);
                    }
                    if short {
                        continue;
                    }
                    // The two branches closest in direction are the fork;
                    // the third is the stem.
                    let gap = |a: usize, b: usize| libm::fabsf(wrap_pi(angles[a] - angles[b]));
                    let stem = [(gap(0, 1), 2), (gap(0, 2), 1), (gap(1, 2), 0)]
                        .into_iter()
                        .min_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(core::cmp::Ordering::Equal))
                        .map(|(_, s)| s)
                        .unwrap_or(0);
                    Minutia {
                        x: x as f32,
                        y: y as f32,
                        angle: angles[stem] + PI,
                        kind: MinutiaKind::Bifurcation,
                    }
                }
                _ => continue,
            };
            let angle = m.angle.rem_euclid_f32(2.0 * PI);
            found.push((Minutia { angle, ..m }, p.coherence[i]));
        }
    }

    // Minutiae crowded together are artefacts of a break or a spur.
    let mut keep = vec![true; found.len()];
    for a in 0..found.len() {
        for b in a + 1..found.len() {
            let (ma, mb) = (found[a].0, found[b].0);
            let (dx, dy) = (ma.x - mb.x, ma.y - mb.y);
            if dx * dx + dy * dy < MIN_SEPARATION * MIN_SEPARATION {
                keep[a] = false;
                keep[b] = false;
            }
        }
    }
    let mut out: Vec<(Minutia, f32)> = found
        .into_iter()
        .zip(keep)
        .filter(|(_, k)| *k)
        .map(|(m, _)| m)
        .collect();
    if out.len() > MAX_MINUTIAE {
        out.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(core::cmp::Ordering::Equal));
        out.truncate(MAX_MINUTIAE);
    }
    out.into_iter().map(|(m, _)| m).collect()
}

trait RemEuclidF32 {
    fn rem_euclid_f32(self, m: f32) -> f32;
}

impl RemEuclidF32 for f32 {
    fn rem_euclid_f32(self, m: f32) -> f32 {
        let r = self % m;
        if r < 0.0 {
            r + m
        } else {
            r
        }
    }
}

/// Follow a one-pixel-wide ridge from `start` through `first` for up to
/// `max` pixels. Returns where it got to, the pixels walked, and whether it
/// stopped early at a ridge end or a branch.
fn trace(
    sk: &[bool],
    w: usize,
    h: usize,
    start: (usize, usize),
    first: (usize, usize),
    max: usize,
) -> ((usize, usize), usize, bool) {
    let adjacent = |a: (usize, usize), b: (usize, usize)| {
        a != b && a.0.abs_diff(b.0) <= 1 && a.1.abs_diff(b.1) <= 1
    };
    let mut visited = [start; 4];
    let (mut prev, mut cur, mut steps) = (start, first, 1usize);
    while steps < max {
        let mut cands: Vec<(usize, usize)> = Vec::with_capacity(3);
        for (dx, dy) in NB {
            let (nx, ny) = (cur.0 as isize + dx, cur.1 as isize + dy);
            if nx < 0 || ny < 0 || nx as usize >= w || ny as usize >= h {
                continue;
            }
            let q = (nx as usize, ny as usize);
            if sk[q.1 * w + q.0] && q != prev && q != start && !visited.contains(&q) {
                cands.push(q);
            }
        }
        if cands.len() > 1 {
            // A staircase corner offers a pixel that also touches `prev`.
            cands.retain(|&q| !adjacent(q, prev));
        }
        if cands.len() > 1
            && cands
                .iter()
                .all(|&a| cands.iter().all(|&b| a == b || adjacent(a, b)))
        {
            // Touching candidates are one ridge with a kink the thinning
            // left, not a branch: follow the straight (4-connected) step.
            let straight = cands.iter().copied().find(|q| q.0 == cur.0 || q.1 == cur.1);
            cands = alloc::vec![straight.unwrap_or(cands[0])];
        }
        if cands.len() != 1 {
            return (cur, steps, true);
        }
        visited[steps % 4] = cur;
        prev = cur;
        cur = cands[0];
        steps += 1;
    }
    (cur, steps, false)
}

/// Zhang–Suen thinning to one-pixel-wide ridges.
pub(crate) fn thin(img: &mut [bool], w: usize, h: usize) {
    let mut del = Vec::new();
    loop {
        let mut changed = false;
        for step in 0..2 {
            del.clear();
            for y in 1..h - 1 {
                for x in 1..w - 1 {
                    let i = y * w + x;
                    if !img[i] {
                        continue;
                    }
                    let p: [bool; 8] = NB.map(|(dx, dy)| {
                        img[(y as isize + dy) as usize * w + (x as isize + dx) as usize]
                    });
                    let b = p.iter().filter(|v| **v).count();
                    if !(2..=6).contains(&b) {
                        continue;
                    }
                    if (0..8).filter(|&k| !p[k] && p[(k + 1) % 8]).count() != 1 {
                        continue;
                    }
                    let (p2, p4, p6, p8) = (p[0], p[2], p[4], p[6]);
                    // Zhang–Suen conditions, written as in the paper.
                    #[allow(clippy::nonminimal_bool)]
                    let ok = if step == 0 {
                        !(p2 && p4 && p6) && !(p4 && p6 && p8)
                    } else {
                        !(p2 && p4 && p8) && !(p2 && p6 && p8)
                    };
                    if ok {
                        del.push(i);
                    }
                }
            }
            if !del.is_empty() {
                changed = true;
                for &i in &del {
                    img[i] = false;
                }
            }
        }
        if !changed {
            break;
        }
    }
}

/// Pixels of `mask` with no background within `r` (a (2r+1)² square).
fn erode(mask: &[bool], w: usize, h: usize, r: usize) -> Vec<bool> {
    let bg = Field {
        w,
        h,
        v: mask.iter().map(|&m| if m { 0.0 } else { 1.0 }).collect(),
    }
    .box_mean(r);
    (0..w * h).map(|i| mask[i] && bg.v[i] == 0.0).collect()
}

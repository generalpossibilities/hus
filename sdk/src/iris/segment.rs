//! Finding the pupil and the iris's outer boundary (the limbus).
//!
//! In near-infrared the pupil is the darkest compact region, so a dark-blob
//! search gives a first guess that Daugman's integro-differential operator
//! then refines: the circle along which the mean intensity jumps most. The
//! limbus is found the same way, but only along the left and right arcs,
//! because eyelids and eyelashes often cover the top and bottom of the iris.

use alloc::vec;
use alloc::vec::Vec;
use core::f32::consts::PI;

use super::image::{GrayImage, Plane, SPECULAR};
use super::IrisError;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Circle {
    pub x: f32,
    pub y: f32,
    pub r: f32,
}

/// An eyelid edge across the iris: the arc y = y0 ± a·(x − cx)², opening
/// away from the eye centre (upper lids curve down at the sides, lower lids
/// up). The lid covers everything beyond it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Lid {
    pub cx: f32,
    pub y0: f32,
    pub a: f32,
    pub upper: bool,
}

impl Lid {
    pub fn y_at(&self, x: f32) -> f32 {
        let k = self.a * (x - self.cx) * (x - self.cx);
        if self.upper {
            self.y0 + k
        } else {
            self.y0 - k
        }
    }

    /// Whether (x, y) is under the lid, with `margin` pixels of its edge.
    pub fn covers(&self, x: f32, y: f32, margin: f32) -> bool {
        if self.upper {
            y < self.y_at(x) + margin
        } else {
            y > self.y_at(x) - margin
        }
    }
}

/// The pupil and iris boundaries found in one image, and the eyelids where
/// they cover the iris.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Segmentation {
    pub pupil: Circle,
    pub iris: Circle,
    pub upper_lid: Option<Lid>,
    pub lower_lid: Option<Lid>,
}

const PUPIL_MIN_R: f32 = 8.0;
/// Least grey-level jump accepted at each boundary.
const PUPIL_MIN_CONTRAST: f32 = 12.0;
const LIMBUS_MIN_CONTRAST: f32 = 3.0;
/// Eyelid skin is brighter than the iris in near-infrared; a weaker edge
/// than this is iris texture, not a lid.
const LID_MIN_CONTRAST: f32 = 12.0;
/// Pupil radius / iris radius outside this range is not a usable eye
/// (human pupils span roughly 0.2–0.7 of the iris).
pub const MIN_RATIO: f32 = 0.12;
pub const MAX_RATIO: f32 = 0.8;

const fn deg(d: f32) -> f32 {
    d * PI / 180.0
}

pub fn segment(img: &GrayImage) -> Result<Segmentation, IrisError> {
    let blur = img.plane().box_blur(2);
    let coarse = coarse_pupil(&blur)?;

    let (pupil, contrast) = best_circle(
        &blur,
        coarse.x,
        coarse.y,
        4,
        1,
        (coarse.r * 0.7).max(PUPIL_MIN_R - 2.0),
        coarse.r * 1.4 + 2.0,
        &[(0.0, 2.0 * PI)],
        96,
        1,
        |_, _, _| true,
    )
    .ok_or(IrisError::NoPupil)?;
    if contrast < PUPIL_MIN_CONTRAST {
        return Err(IrisError::NoPupil);
    }

    let iris = limbus(&blur, &pupil)?;
    let ratio = pupil.r / iris.r;
    if !(MIN_RATIO..=MAX_RATIO).contains(&ratio) {
        return Err(IrisError::BadGeometry);
    }
    let upper_lid = eyelid(&blur, &pupil, &iris, true);
    let lower_lid = eyelid(&blur, &pupil, &iris, false);
    Ok(Segmentation {
        pupil,
        iris,
        upper_lid,
        lower_lid,
    })
}

/// The largest compact dark region that doesn't touch the border.
fn coarse_pupil(p: &Plane) -> Result<Circle, IrisError> {
    let mut hist = [0u32; 256];
    for &v in &p.v {
        hist[(v as usize).min(255)] += 1;
    }
    let n = p.v.len() as f32;
    let percentile = |q: f32| {
        let target = (n * q) as u32;
        let mut acc = 0u32;
        for (i, &c) in hist.iter().enumerate() {
            acc += c;
            if acc > target {
                return i as f32;
            }
        }
        255.0
    };
    let (lo, med) = (percentile(0.001), percentile(0.5));
    if med - lo < 30.0 {
        return Err(IrisError::NoPupil);
    }
    // The right threshold depends on the pupil's share of the image and on
    // how dark the iris texture gets: try several and keep the roundest
    // sizeable blob (too high a threshold merges the pupil with dark iris
    // texture into a ragged shape).
    let candidates: Vec<(usize, f32, Circle)> = [0.08f32, 0.12, 0.16, 0.2, 0.25, 0.3]
        .iter()
        .filter_map(|f| dark_blob(p, lo + f * (med - lo)))
        .collect();
    let largest = candidates
        .iter()
        .map(|c| c.0)
        .max()
        .ok_or(IrisError::NoPupil)?;
    let c = candidates
        .iter()
        .filter(|c| c.0 * 10 >= largest * 3)
        .min_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(core::cmp::Ordering::Equal))
        .ok_or(IrisError::NoPupil)?
        .2;
    if c.r < PUPIL_MIN_R {
        return Err(IrisError::NoPupil);
    }
    Ok(c)
}

/// The largest round dark region below `t` that doesn't touch the border:
/// its area (in half-resolution cells), how far it is from a disc (0 =
/// perfectly round and full), and the disc.
fn dark_blob(p: &Plane, t: f32) -> Option<(usize, f32, Circle)> {
    const S: usize = 2; // search on a half-resolution grid
    let (gw, gh) = (p.w / S, p.h / S);
    let dark: Vec<bool> = (0..gw * gh)
        .map(|i| p.at((i % gw) * S, (i / gw) * S) < t)
        .collect();
    let mut seen = vec![false; gw * gh];
    let mut stack = Vec::new();
    let mut best: Option<(usize, f32, Circle)> = None;
    for start in 0..gw * gh {
        if !dark[start] || seen[start] {
            continue;
        }
        let (mut area, mut sx, mut sy) = (0usize, 0f64, 0f64);
        let (mut x0, mut x1, mut y0, mut y1) = (usize::MAX, 0usize, usize::MAX, 0usize);
        seen[start] = true;
        stack.push(start);
        while let Some(i) = stack.pop() {
            let (x, y) = (i % gw, i / gw);
            area += 1;
            sx += x as f64;
            sy += y as f64;
            x0 = x0.min(x);
            x1 = x1.max(x);
            y0 = y0.min(y);
            y1 = y1.max(y);
            let mut nb = [usize::MAX; 4];
            if x > 0 {
                nb[0] = i - 1;
            }
            if x + 1 < gw {
                nb[1] = i + 1;
            }
            if y > 0 {
                nb[2] = i - gw;
            }
            if y + 1 < gh {
                nb[3] = i + gw;
            }
            for j in nb {
                if j != usize::MAX && dark[j] && !seen[j] {
                    seen[j] = true;
                    stack.push(j);
                }
            }
        }
        if area < 16 || x0 == 0 || y0 == 0 || x1 + 1 == gw || y1 + 1 == gh {
            continue;
        }
        let (bw, bh) = ((x1 - x0 + 1) as f32, (y1 - y0 + 1) as f32);
        let fill = area as f32 / (bw * bh);
        let aspect = bw / bh;
        if !(0.6..=1.67).contains(&aspect) || fill < 0.55 {
            continue; // eyelashes, shadows: not round and full
        }
        let unround = libm::fabsf(fill - PI / 4.0) + libm::fabsf(libm::logf(aspect));
        if best.map_or(true, |(a, _, _)| area > a) {
            let c = Circle {
                x: (sx / area as f64) as f32 * S as f32,
                y: (sy / area as f64) as f32 * S as f32,
                r: libm::sqrtf(area as f32 / PI) * S as f32,
            };
            best = Some((area, unround, c));
        }
    }
    best
}

fn limbus(p: &Plane, pupil: &Circle) -> Result<Circle, IrisError> {
    let arcs = [(deg(-40.0), deg(40.0)), (deg(140.0), deg(220.0))];
    let reach = (pupil.r * 0.2).max(4.0) as i32;
    let r_min = (pupil.r * 1.5).max(pupil.r + 8.0);
    let r_max = (pupil.r * 5.0).min(p.w.max(p.h) as f32 * 0.5);
    let (iris, contrast) = best_circle(
        p,
        pupil.x,
        pupil.y,
        reach,
        2,
        r_min,
        r_max,
        &arcs,
        64,
        3,
        |cx, cy, r| {
            // The iris must enclose the pupil with some margin.
            let (dx, dy) = (cx - pupil.x, cy - pupil.y);
            libm::sqrtf(dx * dx + dy * dy) + pupil.r + 4.0 < r
        },
    )
    .ok_or(IrisError::NoIris)?;
    if contrast < LIMBUS_MIN_CONTRAST {
        return Err(IrisError::NoIris);
    }
    Ok(iris)
}

/// The eyelid edge over the iris, if any: over arcs of several curvatures
/// and heights, the one with the largest step from bright lid to darker
/// iris, measured only where both sides of the edge are inside the iris
/// ring (so the limbus itself never counts).
fn eyelid(p: &Plane, pupil: &Circle, iris: &Circle, upper: bool) -> Option<Lid> {
    const SIDE: f32 = 3.0;
    let inside = |x: f32, y: f32| {
        let (ix, iy, qx, qy) = (x - iris.x, y - iris.y, x - pupil.x, y - pupil.y);
        libm::sqrtf(ix * ix + iy * iy) < iris.r - 6.0
            && libm::sqrtf(qx * qx + qy * qy) > pupil.r + 4.0
    };
    let (from, to) = if upper {
        (iris.y - iris.r + SIDE, pupil.y - pupil.r - 2.0)
    } else {
        (pupil.y + pupil.r + 2.0, iris.y + iris.r - SIDE)
    };
    let mut best: Option<(Lid, f32)> = None;
    for a in [
        0.0,
        0.25 / iris.r,
        1.0 / (3.0 * iris.r),
        0.5 / iris.r,
        1.0 / iris.r,
    ] {
        let mut y0 = from;
        while y0 <= to {
            let lid = Lid {
                cx: iris.x,
                y0,
                a,
                upper,
            };
            let (mut lid_sum, mut iris_sum, mut n) = (0f32, 0f32, 0usize);
            let mut x = iris.x - iris.r;
            while x <= iris.x + iris.r {
                let y = lid.y_at(x);
                let (yl, yi) = if upper {
                    (y - SIDE, y + SIDE)
                } else {
                    (y + SIDE, y - SIDE)
                };
                if inside(x, yl) && inside(x, yi) {
                    if let (Some(l), Some(i)) = (p.sample(x, yl), p.sample(x, yi)) {
                        if l <= SPECULAR && i <= SPECULAR {
                            lid_sum += l;
                            iris_sum += i;
                            n += 1;
                        }
                    }
                }
                x += 2.0;
            }
            if n >= 16 {
                let step = (lid_sum - iris_sum) / n as f32;
                if best.map_or(true, |(_, b)| step > b) {
                    best = Some((lid, step));
                }
            }
            y0 += 1.0;
        }
    }
    best.filter(|(_, step)| *step >= LID_MIN_CONTRAST)
        .map(|(lid, _)| lid)
}

/// Daugman's integro-differential operator: over centres within `reach` of
/// (`cx0`, `cy0`) and radii in [`r_min`, `r_max`], the circle along whose
/// `arcs` the mean intensity rises most from inside to outside. Returns it
/// with that rise in grey levels (smoothed over neighbouring radii).
#[allow(clippy::too_many_arguments)]
fn best_circle(
    p: &Plane,
    cx0: f32,
    cy0: f32,
    reach: i32,
    step: i32,
    r_min: f32,
    r_max: f32,
    arcs: &[(f32, f32)],
    samples: usize,
    gap: usize,
    ok: impl Fn(f32, f32, f32) -> bool,
) -> Option<(Circle, f32)> {
    let per = samples / arcs.len();
    let mut dirs = Vec::with_capacity(per * arcs.len());
    for &(a0, a1) in arcs {
        for k in 0..per {
            let a = a0 + (a1 - a0) * (k as f32 + 0.5) / per as f32;
            dirs.push((libm::cosf(a), libm::sinf(a)));
        }
    }
    let r0 = (libm::floorf(r_min).max(0.0) as usize).max(gap + 2);
    let r1 = libm::ceilf(r_max).max(0.0) as usize;
    if r1 <= r0 + 2 {
        return None;
    }
    let mut means = vec![f32::NAN; r1 + gap + 2];
    let mut best: Option<(Circle, f32)> = None;
    let mut dy = -reach;
    while dy <= reach {
        let mut dx = -reach;
        while dx <= reach {
            let (cx, cy) = (cx0 + dx as f32, cy0 + dy as f32);
            for (r, m) in means.iter_mut().enumerate().skip(r0 - gap - 1) {
                *m = circle_mean(p, cx, cy, r as f32, &dirs);
            }
            let rise = |r: usize| means[r + gap] - means[r - gap];
            for r in r0..=r1 {
                if !ok(cx, cy, r as f32) {
                    continue;
                }
                let v = 0.25 * rise(r - 1) + 0.5 * rise(r) + 0.25 * rise(r + 1);
                if v.is_nan() {
                    continue;
                }
                if best.map_or(true, |(_, b)| v > b) {
                    best = Some((
                        Circle {
                            x: cx,
                            y: cy,
                            r: r as f32,
                        },
                        v,
                    ));
                }
            }
            dx += step;
        }
        dy += step;
    }
    best
}

/// Mean intensity on a circle, skipping reflections and samples outside the
/// image; NaN when fewer than half the samples are usable.
fn circle_mean(p: &Plane, cx: f32, cy: f32, r: f32, dirs: &[(f32, f32)]) -> f32 {
    let (mut sum, mut n) = (0f32, 0usize);
    for &(c, s) in dirs {
        if let Some(v) = p.sample(cx + r * c, cy + r * s) {
            if v <= SPECULAR {
                sum += v;
                n += 1;
            }
        }
    }
    if n * 2 < dirs.len() {
        f32::NAN
    } else {
        sum / n as f32
    }
}

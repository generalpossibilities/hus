//! Synthetic near-infrared eye images for tests, until real scanner images
//! are available. An eye is a random iris texture defined in rubber-sheet
//! coordinates (radius fraction, angle), so the same eye rendered with a
//! different pupil size, position or tilt is the same iris, as the
//! rubber-sheet model assumes of real ones.

use alloc::vec::Vec;
use core::f32::consts::PI;

use super::segment::Circle;

pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// Uniform in [0, 1).
    pub fn unit(&mut self) -> f32 {
        (self.next_u64() >> 40) as f32 / (1u64 << 24) as f32
    }

    pub fn range(&mut self, a: f32, b: f32) -> f32 {
        a + (b - a) * self.unit()
    }

    pub fn gauss(&mut self) -> f32 {
        let u = self.unit().max(1e-7);
        let v = self.unit();
        libm::sqrtf(-2.0 * libm::logf(u)) * libm::cosf(2.0 * PI * v)
    }
}

/// One person's iris pattern: a sum of 400 random waves in rubber-sheet
/// coordinates, tabulated on a polar grid. Real irises carry about 250
/// independent degrees of freedom (Daugman), so the pattern needs many
/// waves across the frequencies the encoder looks at.
pub struct Texture {
    grid: Vec<f32>,
}

const T_ROWS: usize = 48;
const T_COLS: usize = 1024;

impl Texture {
    pub fn new(seed: u64) -> Self {
        let mut rng = Rng::new(seed ^ 0x1215);
        let waves: Vec<(f32, f32, f32, f32)> = (0..400)
            .map(|_| {
                let f = libm::floorf(rng.range(2.0, 65.0)); // whole turns: continuous at 2π
                (
                    f,
                    rng.range(0.5, 8.0),
                    rng.range(0.0, 2.0 * PI),
                    rng.range(0.5, 1.0),
                )
            })
            .collect();
        let norm = libm::sqrtf(waves.iter().map(|w| w.3 * w.3).sum::<f32>());
        // cos(A + B) = cos A cos B − sin A sin B, with A over angle and B over
        // radius tabulated per wave.
        let mut grid = alloc::vec![0f32; T_ROWS * T_COLS];
        let mut ca = alloc::vec![0f32; T_COLS];
        let mut sa = alloc::vec![0f32; T_COLS];
        for &(f, g, ph, amp) in &waves {
            let a = amp / norm;
            for (j, (c, s)) in ca.iter_mut().zip(sa.iter_mut()).enumerate() {
                let th = f * 2.0 * PI * j as f32 / T_COLS as f32 + ph;
                *c = a * libm::cosf(th);
                *s = a * libm::sinf(th);
            }
            for i in 0..T_ROWS {
                let b = 2.0 * PI * g * i as f32 / (T_ROWS - 1) as f32;
                let (cb, sb) = (libm::cosf(b), libm::sinf(b));
                let row = &mut grid[i * T_COLS..(i + 1) * T_COLS];
                for j in 0..T_COLS {
                    row[j] += ca[j] * cb - sa[j] * sb;
                }
            }
        }
        Texture { grid }
    }

    /// Intensity at radius fraction `rho` (0 = pupil edge, 1 = limbus) and
    /// angle `theta`.
    pub fn value(&self, rho: f32, theta: f32) -> f32 {
        let y = rho.clamp(0.0, 1.0) * (T_ROWS - 1) as f32;
        let x = (theta / (2.0 * PI)).rem_euclid(1.0) * T_COLS as f32;
        let (y0, x0) = (libm::floorf(y) as usize, libm::floorf(x) as usize);
        let (fy, fx) = (y - y0 as f32, x - x0 as f32);
        let (y1, x0, x1) = ((y0 + 1).min(T_ROWS - 1), x0 % T_COLS, (x0 + 1) % T_COLS);
        let g = |r: usize, c: usize| self.grid[r * T_COLS + c];
        let s = (g(y0, x0) * (1.0 - fx) + g(y0, x1) * fx) * (1.0 - fy)
            + (g(y1, x0) * (1.0 - fx) + g(y1, x1) * fx) * fy;
        110.0 + 30.0 * s
    }
}

/// How one capture looks.
#[derive(Debug, Clone)]
pub struct Scene {
    pub width: usize,
    pub height: usize,
    pub pupil: Circle,
    pub iris: Circle,
    /// Eye rotation in radians (head tilt), clockwise on screen.
    pub rotation: f32,
    pub noise: f32,
    pub gain: f32,
    pub offset: f32,
    /// Upper eyelid height at the iris centre (y), with eyelashes below it.
    pub upper_lid: Option<f32>,
    /// The illuminator's reflection inside the pupil.
    pub specular: bool,
    pub noise_seed: u64,
}

impl Scene {
    pub fn standard() -> Self {
        Scene {
            width: 640,
            height: 480,
            pupil: Circle {
                x: 320.0,
                y: 240.0,
                r: 40.0,
            },
            iris: Circle {
                x: 322.0,
                y: 238.0,
                r: 110.0,
            },
            rotation: 0.0,
            noise: 4.0,
            gain: 1.0,
            offset: 0.0,
            upper_lid: None,
            specular: true,
            noise_seed: 1,
        }
    }
}

const PUPIL: f32 = 28.0;
const SCLERA: f32 = 200.0;
const SKIN: f32 = 165.0;
const LASH: f32 = 45.0;

pub fn render(tex: &Texture, sc: &Scene) -> Vec<u8> {
    render_with(tex, sc, None)
}

/// An eye behind a patterned contact lens: the lens's printed pattern
/// (`tex`) is fixed to the lens, from radius `inner` pixels out to the
/// limbus, so it doesn't stretch when the pupil changes size; the pupil
/// shows through the clear centre.
pub fn render_lens(tex: &Texture, sc: &Scene, inner: f32) -> Vec<u8> {
    render_with(tex, sc, Some(inner))
}

fn render_with(tex: &Texture, sc: &Scene, lens: Option<f32>) -> Vec<u8> {
    let mut rng = Rng::new(sc.noise_seed);
    let (cp, ci) = (sc.pupil, sc.iris);
    let (dx, dy) = (ci.x - cp.x, ci.y - cp.y);
    let dd = dx * dx + dy * dy;
    let lid_y = |x: f32, top: f32| top + (x - ci.x) * (x - ci.x) / (3.0 * ci.r);
    let lashes: Vec<(f32, f32, f32)> = match sc.upper_lid {
        Some(_) => (0..40)
            .map(|_| {
                (
                    rng.range(ci.x - ci.r, ci.x + ci.r),
                    rng.range(8.0, 18.0),
                    rng.range(-0.3, 0.3),
                )
            })
            .collect(),
        None => Vec::new(),
    };
    let mut out = Vec::with_capacity(sc.width * sc.height);
    for y in 0..sc.height {
        for x in 0..sc.width {
            let (px, py) = (x as f32, y as f32);
            let (ex, ey) = (px - cp.x, py - cp.y);
            let d = libm::sqrtf(ex * ex + ey * ey);
            let (ux, uy) = if d > 1e-6 {
                (ex / d, ey / d)
            } else {
                (1.0, 0.0)
            };
            let b = ux * dx + uy * dy;
            let t = b + libm::sqrtf((b * b - dd + ci.r * ci.r).max(0.0));
            // A living iris stretches between pupil and limbus; a lens's
            // print is fixed to the lens.
            let from = lens.unwrap_or(cp.r);
            let rho = ((d - from) / (t - from)).clamp(0.0, 1.0);
            let iris = tex.value(rho, libm::atan2f(ey, ex) - sc.rotation);
            let a_pupil = ((cp.r - d) / 1.5 + 0.5).clamp(0.0, 1.0);
            let a_sclera = ((d - t) / 3.0 + 0.5).clamp(0.0, 1.0);
            let mut v =
                a_pupil * PUPIL + (1.0 - a_pupil) * ((1.0 - a_sclera) * iris + a_sclera * SCLERA);

            if let Some(top) = sc.upper_lid {
                let ly = lid_y(px, top);
                if py < ly {
                    v = SKIN + 8.0 * libm::sinf(px * 0.05) * libm::cosf(py * 0.07);
                } else if py < ly + 20.0 {
                    for &(lx, len, slope) in &lashes {
                        let l0 = lid_y(lx, top);
                        if py >= l0
                            && py <= l0 + len
                            && libm::fabsf(px - (lx + slope * (py - l0))) < 0.8
                        {
                            v = LASH;
                        }
                    }
                }
            }
            if sc.specular {
                let (sx, sy) = (px - (cp.x + 0.35 * cp.r), py - (cp.y - 0.35 * cp.r));
                if sx * sx + sy * sy < 16.0 {
                    v = 252.0;
                }
            }
            let v = v * sc.gain + sc.offset + sc.noise * rng.gauss();
            out.push(libm::roundf(v.clamp(0.0, 255.0)) as u8);
        }
    }
    out
}

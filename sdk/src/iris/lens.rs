//! A patterned contact lens check: does the iris texture move with the
//! pupil?
//!
//! A living iris is a sheet stretched between the pupil and the limbus.
//! When the pupil constricts or dilates the texture stretches with it, and
//! the rubber-sheet normalization ([`super::normalize`]) undoes that, so
//! codes from a constricted and a dilated frame of the same eye agree. A
//! patterned lens's print is fixed to the lens: as the pupil moves under
//! it, the same print lands at different normalized radii, and the two
//! codes disagree.
//!
//! The pupil light reflex test ([`super::reflex`]) already records the eye
//! at both sizes, so the check needs no extra capture: take the most
//! constricted and the most dilated usable frames.
//!
//! **Calibration.** Real irises don't stretch perfectly evenly, so codes at
//! very different dilations of a real eye differ more than repeat captures
//! do (published studies report distances rising towards 0.3 for large
//! changes). [`LENS_SUSPECT_DISTANCE`] is set on synthetic eyes and must be
//! recalibrated on the approved scanners' images. A suspect result doesn't
//! refuse anyone: it sends the enrolment to the full comparison against
//! everyone (`--full`).

use super::code::DEFAULT_MAX_SHIFT;
use super::{iris_code, GrayImage, IrisCodeParams, IrisError};

/// Codes from the two frames farther apart than this suggest a lens.
/// Synthetic only; recalibrate on real scanner images.
pub const LENS_SUSPECT_DISTANCE: f32 = 0.30;
/// The pupil-to-iris ratio must differ by at least this much between the
/// two frames, or the check says nothing.
pub const MIN_RATIO_CHANGE: f32 = 0.10;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum LensCheck {
    /// The texture moved with the pupil: normalized distance between the
    /// two frames' codes.
    Follows { distance: f32 },
    /// It didn't: the pattern looks fixed, like a print on a lens.
    Suspect { distance: f32 },
    /// The pupil didn't change enough between the frames, or the codes
    /// couldn't be compared: treat as suspect too (send to `--full`).
    Inconclusive,
}

impl LensCheck {
    /// Whether the enrolment should be compared with everyone in full.
    pub fn needs_full(&self) -> bool {
        !matches!(self, LensCheck::Follows { .. })
    }
}

/// Compare the iris codes of a constricted and a dilated frame of one eye.
pub fn texture_follows_pupil(
    constricted: &GrayImage,
    dilated: &GrayImage,
    params: &IrisCodeParams,
) -> Result<LensCheck, IrisError> {
    let (a, sa) = iris_code(constricted, params)?;
    let (b, sb) = iris_code(dilated, params)?;
    let ratio = |s: &super::Segmentation| s.pupil.r / s.iris.r;
    if (ratio(&sb) - ratio(&sa)).abs() < MIN_RATIO_CHANGE {
        return Ok(LensCheck::Inconclusive);
    }
    Ok(match a.compare(&b, DEFAULT_MAX_SHIFT) {
        Some(m) if m.hd_norm > LENS_SUSPECT_DISTANCE => LensCheck::Suspect {
            distance: m.hd_norm,
        },
        Some(m) => LensCheck::Follows {
            distance: m.hd_norm,
        },
        None => LensCheck::Inconclusive,
    })
}

#[cfg(test)]
mod tests {
    use super::super::synth::{render, render_lens, Scene, Texture};
    use super::*;

    fn eye(tex: &Texture, pupil_r: f32, seed: u64, lens: Option<f32>) -> Vec<u8> {
        let mut sc = Scene::standard();
        sc.pupil.r = pupil_r;
        sc.noise_seed = seed;
        match lens {
            None => render(tex, &sc),
            Some(inner) => render_lens(tex, &sc, inner),
        }
    }

    fn check(tex: &Texture, lens: Option<f32>, small: f32, large: f32) -> LensCheck {
        let (a, b) = (eye(tex, small, 1, lens), eye(tex, large, 2, lens));
        let (w, h) = (Scene::standard().width, Scene::standard().height);
        let p = IrisCodeParams::default();
        texture_follows_pupil(
            &GrayImage::new(w, h, &a).unwrap(),
            &GrayImage::new(w, h, &b).unwrap(),
            &p,
        )
        .unwrap_or_else(|e| panic!("lens {lens:?}, pupil {small}–{large}: {e:?}"))
    }

    #[test]
    #[ignore = "diagnosis"]
    fn which_frames_encode() {
        let (w, h) = (Scene::standard().width, Scene::standard().height);
        let p = IrisCodeParams::default();
        for lens in [None, Some(22.0f32)] {
            for r in [30.0f32, 40.0, 52.0] {
                let px = eye(&Texture::new(500), r, 1, lens);
                let res = iris_code(&GrayImage::new(w, h, &px).unwrap(), &p);
                std::println!(
                    "lens {lens:?} pupil {r}: {:?}",
                    res.map(|(c, s)| (c.valid_bits(), s.pupil.r, s.iris.r))
                );
            }
        }
    }

    #[test]
    fn living_irises_follow_the_pupil_and_printed_lenses_dont() {
        let (mut real, mut lens) = (Vec::new(), Vec::new());
        for seed in 0..12u64 {
            let tex = Texture::new(500 + seed);
            let r = check(&tex, None, 30.0, 52.0);
            assert!(!r.needs_full(), "a living iris {seed}: {r:?}");
            real.push(r);
            let l = check(&tex, Some(22.0), 30.0, 52.0);
            assert!(
                matches!(l, LensCheck::Suspect { .. }),
                "a lens {seed}: {l:?}"
            );
            lens.push(l);
        }
        // Too little change in the pupil says nothing.
        assert_eq!(
            check(&Texture::new(500), None, 38.0, 41.0),
            LensCheck::Inconclusive
        );
        let d = |v: &[LensCheck]| -> (f32, f32) {
            let xs: Vec<f32> = v
                .iter()
                .map(|c| match c {
                    LensCheck::Follows { distance } | LensCheck::Suspect { distance } => *distance,
                    _ => 0.5,
                })
                .collect();
            (
                xs.iter().cloned().fold(1.0, f32::min),
                xs.iter().cloned().fold(0.0, f32::max),
            )
        };
        std::println!(
            "living irises: distance {:?}; lenses: {:?}",
            d(&real),
            d(&lens)
        );
    }
}

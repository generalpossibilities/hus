//! Iris recognition for near-infrared scanner images.
//!
//! ```text
//! GrayImage ─segment─▶ pupil + limbus circles
//!           ─normalize─▶ 32 × 256 rubber sheet (+ validity mask)
//!           ─encode─▶ 2,048-bit iris code (+ 2,048-bit mask)
//! IrisCode::compare ─▶ fractional Hamming distance at the best rotation
//! ```
//!
//! This is the classic Daugman pipeline in pure Rust (no model, `no_std`),
//! so it runs the same on the enrolment agent's Android device as in tests.
//! Two codes from the same eye differ in few bits; codes from different eyes
//! differ in about half of them. [`IRIS_MATCH_THRESHOLD`] is Daugman's
//! operating point and still has to be calibrated on our scanner's images.

mod code;
mod encode;
mod image;
pub mod lens;
mod normalize;
pub mod reflex;
mod segment;
/// Synthetic biometrics, for tests and demos only (feature `synth`).
#[cfg(any(test, feature = "synth"))]
pub mod synth;

pub use code::{
    is_same_iris, IrisCode, IrisMatch, DEFAULT_MAX_SHIFT, IRIS_MATCH_THRESHOLD, MIN_COMPARED_BITS,
};
pub use encode::{encode, IrisCodeParams};
pub use image::{GrayImage, MIN_HEIGHT, MIN_WIDTH};
pub use normalize::{normalize, Polar};
pub use segment::{segment, Circle, Lid, Segmentation};

#[derive(Debug, Clone, PartialEq)]
pub enum IrisError {
    ImageTooSmall,
    /// Pixel buffer doesn't match the stated size.
    BadImage,
    NoPupil,
    NoIris,
    /// Pupil and iris found, but their sizes don't form a usable eye.
    BadGeometry,
    /// Too much of the iris is covered (eyelids, lashes, reflections).
    TooOccluded {
        valid_fraction: f32,
    },
    BadParams,
    /// Serialized code is malformed.
    BadCode,
}

impl core::fmt::Display for IrisError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            IrisError::ImageTooSmall => write!(f, "image smaller than {MIN_WIDTH}×{MIN_HEIGHT}"),
            IrisError::BadImage => write!(f, "pixel buffer doesn't match the image size"),
            IrisError::NoPupil => write!(f, "no pupil found"),
            IrisError::NoIris => write!(f, "no iris boundary found"),
            IrisError::BadGeometry => write!(f, "pupil and iris sizes don't form a usable eye"),
            IrisError::TooOccluded { valid_fraction } => {
                write!(
                    f,
                    "iris too occluded ({:.0}% usable)",
                    valid_fraction * 100.0
                )
            }
            IrisError::BadParams => write!(f, "invalid iris code parameters"),
            IrisError::BadCode => write!(f, "malformed iris code"),
        }
    }
}

/// The whole pipeline: segment, normalize, encode. Refuses images where too
/// little of the iris is usable.
pub fn iris_code(
    img: &GrayImage,
    params: &IrisCodeParams,
) -> Result<(IrisCode, Segmentation), IrisError> {
    params.check()?;
    let seg = segment(img)?;
    let polar = normalize(img, &seg, params.polar_rows, params.polar_cols);
    let code = encode(&polar, params)?;
    let valid_fraction = code.valid_bits() as f32 / code.total_bits() as f32;
    if valid_fraction < params.min_valid_fraction {
        return Err(IrisError::TooOccluded { valid_fraction });
    }
    Ok((code, seg))
}

#[cfg(test)]
mod tests {
    use super::synth::{render, Scene, Texture};
    use super::*;
    use alloc::vec::Vec;

    fn code_of(tex: &Texture, sc: &Scene) -> (IrisCode, Segmentation) {
        let px = render(tex, sc);
        let img = GrayImage::new(sc.width, sc.height, &px).unwrap();
        iris_code(&img, &IrisCodeParams::default()).unwrap()
    }

    fn other_capture() -> Scene {
        Scene {
            pupil: Circle {
                x: 300.0,
                y: 252.0,
                r: 52.0,
            }, // dilated, moved
            iris: Circle {
                x: 303.0,
                y: 249.0,
                r: 113.0,
            },
            rotation: 0.05,
            noise: 6.0,
            gain: 0.9,
            offset: 10.0,
            upper_lid: Some(249.0 - 0.6 * 113.0),
            noise_seed: 2,
            ..Scene::standard()
        }
    }

    #[test]
    fn segmentation_finds_pupil_and_iris() {
        let tex = Texture::new(7);
        let geometries = [
            (
                Circle {
                    x: 320.0,
                    y: 240.0,
                    r: 40.0,
                },
                Circle {
                    x: 322.0,
                    y: 238.0,
                    r: 110.0,
                },
            ),
            (
                Circle {
                    x: 280.0,
                    y: 260.0,
                    r: 30.0,
                },
                Circle {
                    x: 284.0,
                    y: 257.0,
                    r: 120.0,
                },
            ),
            (
                Circle {
                    x: 360.0,
                    y: 220.0,
                    r: 60.0,
                },
                Circle {
                    x: 357.0,
                    y: 223.0,
                    r: 115.0,
                },
            ),
            (
                Circle {
                    x: 330.0,
                    y: 245.0,
                    r: 25.0,
                },
                Circle {
                    x: 330.0,
                    y: 245.0,
                    r: 95.0,
                },
            ),
        ];
        for (k, (pupil, iris)) in geometries.into_iter().enumerate() {
            let sc = Scene {
                pupil,
                iris,
                upper_lid: (k % 2 == 1).then_some(iris.y - 0.65 * iris.r),
                ..Scene::standard()
            };
            let px = render(&tex, &sc);
            let seg = segment(&GrayImage::new(sc.width, sc.height, &px).unwrap()).unwrap();
            let near = |a: Circle, b: Circle, tol: f32| {
                libm::fabsf(a.x - b.x) <= tol
                    && libm::fabsf(a.y - b.y) <= tol
                    && libm::fabsf(a.r - b.r) <= tol
            };
            assert!(
                near(seg.pupil, pupil, 2.0),
                "geometry {k}: pupil {:?} vs {:?}",
                seg.pupil,
                pupil
            );
            assert!(
                near(seg.iris, iris, 3.0),
                "geometry {k}: iris {:?} vs {:?}",
                seg.iris,
                iris
            );
            match (sc.upper_lid, seg.upper_lid) {
                (Some(want), Some(got)) => {
                    assert!(
                        libm::fabsf(got.y_at(iris.x) - want) <= 4.0,
                        "geometry {k}: lid {got:?} vs {want}"
                    )
                }
                (None, None) => {}
                (want, got) => panic!("geometry {k}: lid {got:?}, want {want:?}"),
            }
            assert_eq!(seg.lower_lid, None, "geometry {k}");
        }
    }

    #[test]
    fn the_same_eye_matches_across_captures() {
        for seed in [1u64, 2, 3, 4, 5] {
            let tex = Texture::new(seed);
            let (a, _) = code_of(&tex, &Scene::standard());
            let (b, _) = code_of(&tex, &other_capture());
            let m = a.compare(&b, DEFAULT_MAX_SHIFT).unwrap();
            assert!(is_same_iris(&m), "eye {seed}: {m:?}");
            assert!(m.hd_norm < 0.25, "eye {seed}: {m:?}");
        }
    }

    #[test]
    fn different_eyes_do_not_match() {
        let codes: Vec<IrisCode> = (100u64..120)
            .map(|seed| {
                code_of(
                    &Texture::new(seed),
                    &Scene {
                        noise_seed: seed,
                        ..Scene::standard()
                    },
                )
                .0
            })
            .collect();
        let mut sum = 0f32;
        let mut n = 0;
        for i in 0..codes.len() {
            for j in i + 1..codes.len() {
                let m = codes[i].compare(&codes[j], DEFAULT_MAX_SHIFT).unwrap();
                assert!(!is_same_iris(&m), "eyes {i} and {j}: {m:?}");
                assert!(m.hd_norm > 0.36, "eyes {i} and {j}: {m:?}");
                sum += m.hd;
                n += 1;
            }
        }
        let mean = sum / n as f32;
        assert!((0.42..0.55).contains(&mean), "impostor mean hd {mean}");
    }

    #[test]
    fn eye_rotation_is_found_as_a_column_shift() {
        let tex = Texture::new(11);
        let (a, _) = code_of(&tex, &Scene::standard());
        let col = 2.0 * core::f32::consts::PI / 128.0;
        for k in [-5i32, -2, 3, 6] {
            let (b, _) = code_of(
                &tex,
                &Scene {
                    rotation: k as f32 * col,
                    noise_seed: 9,
                    ..Scene::standard()
                },
            );
            let m = a.compare(&b, DEFAULT_MAX_SHIFT).unwrap();
            assert!(is_same_iris(&m), "rotation {k}: {m:?}");
            assert_eq!(m.shift.abs(), k.abs(), "rotation {k}: {m:?}");
            // Without shifting, a turned eye looks like another eye.
            if k.abs() >= 3 {
                assert!(
                    !is_same_iris(&a.compare(&b, 0).unwrap()),
                    "rotation {k} matched unshifted"
                );
            }
        }
    }

    #[test]
    fn eyelid_and_eyelashes_are_masked_not_matched() {
        let tex = Texture::new(21);
        let open = code_of(&tex, &Scene::standard()).0;
        let lid = Scene {
            upper_lid: Some(238.0 - 0.45 * 110.0),
            noise_seed: 5,
            ..Scene::standard()
        };
        let covered = code_of(&tex, &lid).0;
        assert!(
            covered.valid_bits() < open.valid_bits() * 9 / 10,
            "{} vs {}",
            covered.valid_bits(),
            open.valid_bits()
        );
        // The masked bits are under the lid: around the top of the eye
        // (angles near 270°, columns near 96 of 128).
        let masked_at = |c: usize| (0..8).filter(|&r| covered.bit(r, 2 * c).is_none()).count();
        let top: usize = (88..104).map(masked_at).sum();
        let bottom: usize = (24..40).map(masked_at).sum();
        assert!(top > bottom * 2 + 10, "top {top}, bottom {bottom}");
        assert!(is_same_iris(
            &open.compare(&covered, DEFAULT_MAX_SHIFT).unwrap()
        ));
    }

    #[test]
    fn code_bytes_round_trip_and_reject_garbage() {
        let (code, _) = code_of(&Texture::new(3), &Scene::standard());
        let bytes = code.to_bytes();
        assert_eq!(bytes.len(), 6 + 512);
        assert_eq!(IrisCode::from_bytes(&bytes).unwrap(), code);
        assert_eq!(IrisCode::from_bytes(&bytes[..100]), Err(IrisError::BadCode));
        let mut bad = bytes.clone();
        bad[0] = b'X';
        assert_eq!(IrisCode::from_bytes(&bad), Err(IrisError::BadCode));
        // A value bit set where the mask says invalid is not canonical.
        let (row, bit) = (0..8)
            .flat_map(|r| (0..256).map(move |b| (r, b)))
            .find(|&(r, b)| code.bit(r, b).is_none())
            .expect("some masked bit");
        let mut bad = bytes;
        let idx = 6 + 8 * (row * 4 + bit / 64) + (bit % 64) / 8;
        bad[idx] |= 1 << (bit % 8);
        assert_eq!(IrisCode::from_bytes(&bad), Err(IrisError::BadCode));
    }

    #[test]
    fn unusable_images_are_refused() {
        assert_eq!(
            GrayImage::new(100, 100, &[0; 10_000]).err(),
            Some(IrisError::ImageTooSmall)
        );
        assert_eq!(
            GrayImage::new(640, 480, &[0; 100]).err(),
            Some(IrisError::BadImage)
        );
        let flat = alloc::vec![128u8; 640 * 480];
        let img = GrayImage::new(640, 480, &flat).unwrap();
        assert_eq!(
            iris_code(&img, &IrisCodeParams::default()).err(),
            Some(IrisError::NoPupil)
        );
        let bad = IrisCodeParams {
            code_cols: 100,
            ..IrisCodeParams::default()
        };
        assert_eq!(iris_code(&img, &bad).err(), Some(IrisError::BadParams));
    }

    #[test]
    #[ignore = "diagnostic"]
    fn impostor_statistics() {
        for (label, params) in [
            ("default", IrisCodeParams::default()),
            (
                "wide",
                IrisCodeParams {
                    wavelength: 16.0,
                    sigma: 7.0,
                    ..IrisCodeParams::default()
                },
            ),
        ] {
            let codes: Vec<IrisCode> = (100u64..130)
                .map(|seed| {
                    let sc = Scene {
                        noise_seed: seed,
                        ..Scene::standard()
                    };
                    let px = render(&Texture::new(seed), &sc);
                    iris_code(&GrayImage::new(sc.width, sc.height, &px).unwrap(), &params)
                        .unwrap()
                        .0
                })
                .collect();
            let (mut h0, mut hs) = (Vec::new(), Vec::new());
            for i in 0..codes.len() {
                for j in i + 1..codes.len() {
                    h0.push(codes[i].compare(&codes[j], 0).unwrap().hd);
                    hs.push(
                        codes[i]
                            .compare(&codes[j], DEFAULT_MAX_SHIFT)
                            .unwrap()
                            .hd_norm,
                    );
                }
            }
            let mean = h0.iter().sum::<f32>() / h0.len() as f32;
            let var = h0.iter().map(|h| (h - mean) * (h - mean)).sum::<f32>() / h0.len() as f32;
            let min = hs.iter().cloned().fold(1.0, f32::min);
            let mut genuine = Vec::new();
            for seed in 1u64..6 {
                let tex = Texture::new(seed);
                let a = {
                    let sc = Scene::standard();
                    let px = render(&tex, &sc);
                    iris_code(&GrayImage::new(sc.width, sc.height, &px).unwrap(), &params)
                        .unwrap()
                        .0
                };
                let b = {
                    let sc = other_capture();
                    let px = render(&tex, &sc);
                    iris_code(&GrayImage::new(sc.width, sc.height, &px).unwrap(), &params)
                        .unwrap()
                        .0
                };
                genuine.push(a.compare(&b, DEFAULT_MAX_SHIFT).unwrap().hd_norm);
            }
            let gmax = genuine.iter().cloned().fold(0.0, f32::max);
            std::println!("{label}: genuine max hd_norm {gmax:.3} {genuine:.3?}");
            std::println!("{label}: unshifted mean {mean:.3} sd {:.3} dof {:.0}; shifted min hd_norm {min:.3}", libm::sqrtf(var), mean * (1.0 - mean) / var);
        }
    }

    #[test]
    #[ignore = "diagnostic; run with --release"]
    fn timing() {
        let sc = other_capture();
        let px = render(&Texture::new(1), &sc);
        let img = GrayImage::new(sc.width, sc.height, &px).unwrap();
        let t = std::time::Instant::now();
        let (code, _) = iris_code(&img, &IrisCodeParams::default()).unwrap();
        let encode_ms = t.elapsed().as_secs_f64() * 1e3;
        let t = std::time::Instant::now();
        for _ in 0..1000 {
            core::hint::black_box(code.compare(&code, DEFAULT_MAX_SHIFT));
        }
        std::println!(
            "iris_code {encode_ms:.1} ms; compare {:.1} µs",
            t.elapsed().as_secs_f64() * 1e3
        );
    }
}

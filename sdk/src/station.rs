//! The enrolment station's capture pipeline: from the scanners' frames to
//! the sealed record the nodes store.
//!
//! The attested HUS app at the agent's station calls [`seal_enrolment`]
//! with one pupil-reflex session per eye (the near-infrared iris camera's
//! frames while the visible light follows the session's schedule) and the
//! four finger images:
//!
//! 1. **Liveness.** Each eye's pupil-to-iris ratio, frame by frame, must
//!    follow the light schedule drawn from the session nonce
//!    ([`crate::iris::reflex`]). Light in one eye constricts both pupils,
//!    so both eyes must pass. A failure refuses the capture (re-scan).
//! 2. **Iris codes.** For each eye, the sampled frame with the most usable
//!    bits.
//! 3. **Lens check.** The most constricted against the most dilated frame
//!    of each eye ([`crate::iris::lens`]).
//! 4. **Fingers.** MCC templates. A finger declared missing (`None`) is
//!    stored empty and flagged; one that can't be read refuses the capture.
//! 5. **The capture report** ([`crate::screening::assess`]), then the
//!    template is encrypted to the registry's key
//!    ([`crate::mpc::job::Record::seal`]) and stored as
//!    `identity ‖ report ‖ record`, with its commitment
//!    `SHA-256("HUS-RECORD-v2" ‖ registry ‖ that)`, which the app binds in
//!    the enrolment challenge and the committee signs into the registry.
//!
//! Nothing leaves the phone but the sealed record: no frames, no codes, no
//! templates. The report says only *why* the full comparison is needed
//! (one byte of reasons), not the measurements behind it.

use alloc::vec::Vec;

use crate::cipher::RecordCipher;
use crate::fingerprint::mcc::{mcc_template, MccTemplate};
use crate::fingerprint::{fingerprint_template, FingerError, FingerImage};
use crate::iris::lens::{texture_follows_pupil, LensCheck};
use crate::iris::reflex::{correlation, light_schedule, pupil_follows, ReflexError};
use crate::iris::{iris_code, segment, GrayImage, IrisCode, IrisCodeParams, IrisError};
use crate::lattice::capsule::PublicKey;
use crate::mpc::job::{encode_template, Layout, Record};
use crate::screening::{assess, CaptureReport, CaptureSignals};

/// What the scanners delivered for one enrolment.
pub struct StationInput<'a> {
    /// The session's fresh nonce: it fixes the light schedule.
    pub session_nonce: [u8; 32],
    pub frame_ms: u32,
    /// Each eye's reflex session, in frame order.
    pub eyes: [&'a [GrayImage<'a>]; 2],
    /// One image per finger of the layout; `None` for a finger declared
    /// missing (an exception the agent confirms).
    pub fingers: &'a [Option<FingerImage<'a>>],
    /// The supervising agent asks for the full comparison.
    pub agent_flag: bool,
}

/// The record to upload, and what the station decided.
#[derive(Debug, Clone)]
pub struct Sealed {
    /// `identity ‖ capture report ‖ encrypted record`, as the nodes store it.
    pub record: Vec<u8>,
    pub commitment: [u8; 32],
    /// For the device attestation and the agent's signature
    /// ([`station_challenge`]).
    pub challenge: [u8; 32],
    pub report: CaptureReport,
    /// Stays on the phone (for the agent's screen), never uploaded.
    pub signals: CaptureSignals,
}

#[derive(Debug, Clone, PartialEq)]
pub enum StationError {
    /// An eye's pupil didn't follow the light: not a living eye, or a bad
    /// session. Re-scan with a fresh nonce.
    Reflex { eye: usize, error: ReflexError },
    /// No usable iris code in an eye's session.
    Iris { eye: usize, error: IrisError },
    /// A finger image that should be readable isn't.
    Finger { finger: usize, error: FingerError },
    /// The input doesn't match the layout.
    Shape,
}

/// Frames tried for each eye's enrolment code: every this-many-th usable
/// frame (a session has a few hundred).
const CODE_SAMPLE_EVERY: usize = 12;

/// What the station's device attestation, and the supervising agent's
/// signature, must carry for a record: `SHA-256("HUS-STATION-v1" ‖ registry
/// ‖ record commitment)`. The commitment covers the identity, the capture
/// report and the sealed record, so one genuine attestation can't vouch for
/// another record, report or registry. Nodes refuse to match a record
/// without it (`njd-node`, `admission`).
pub fn station_challenge(registry: &[u8; 64], record_commitment: &[u8; 32]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"HUS-STATION-v1");
    h.update(registry);
    h.update(record_commitment);
    h.finalize().into()
}

/// What the station's attestation, or the supervising agent, signs for a
/// person to remove their own slot: `SHA-256("HUS-SELF-REMOVE-v1" ‖
/// registry ‖ slot index ‖ the slot's record commitment ‖ the fresh scan's
/// record commitment ‖ expiry (u64, Unix seconds))`. It names the action,
/// the one slot and the one fresh scan, and it expires, so an enrolment's
/// evidence ([`station_challenge`]), an old scan or a consent for another
/// slot can't stand in for it. Nodes accept a consent valid for at most a day.
pub fn self_removal_challenge(
    registry: &[u8; 64],
    index: u32,
    slot: &[u8; 32],
    scan: &[u8; 32],
    expires: u64,
) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"HUS-SELF-REMOVE-v1");
    h.update(registry);
    h.update(index.to_le_bytes());
    h.update(slot);
    h.update(scan);
    h.update(expires.to_le_bytes());
    h.finalize().into()
}

/// `SHA-256("HUS-RECORD-v2" ‖ registry ‖ record)`.
pub fn record_commitment(registry: &[u8; 64], record: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"HUS-RECORD-v2");
    h.update(registry);
    h.update(record);
    h.finalize().into()
}

struct EyeResult {
    code: IrisCode,
    valid_fraction: f32,
    lens: LensCheck,
    correlation: f32,
}

fn eye(
    frames: &[GrayImage],
    k: usize,
    nonce: &[u8; 32],
    frame_ms: u32,
    params: &IrisCodeParams,
) -> Result<EyeResult, StationError> {
    // 1. The reflex: the pupil-to-iris ratio of every frame.
    let ratios: Vec<Option<f32>> = frames
        .iter()
        .map(|f| segment(f).ok().map(|s| s.pupil.r / s.iris.r))
        .collect();
    let schedule = light_schedule(nonce, frames.len(), frame_ms);
    pupil_follows(&schedule, &ratios).map_err(|error| StationError::Reflex { eye: k, error })?;
    let corr = correlation(&schedule, &ratios);

    // 2. The enrolment code: the sampled frame with the most usable bits.
    let usable: Vec<usize> = (0..frames.len()).filter(|&i| ratios[i].is_some()).collect();
    let mut best: Option<(IrisCode, f32)> = None;
    let mut last_err = IrisError::NoIris;
    for &i in usable.iter().step_by(CODE_SAMPLE_EVERY) {
        match iris_code(&frames[i], params) {
            Ok((c, _)) => {
                let f = c.valid_bits() as f32 / c.total_bits() as f32;
                if best.as_ref().is_none_or(|b| f > b.1) {
                    best = Some((c, f));
                }
            }
            Err(e) => last_err = e,
        }
    }
    let (code, valid_fraction) = best.ok_or(StationError::Iris {
        eye: k,
        error: last_err,
    })?;

    // 3. The lens check: most constricted against most dilated.
    let by_ratio = |pick_max: bool| {
        usable.iter().copied().max_by(|&a, &b| {
            let (x, y) = (ratios[a].unwrap(), ratios[b].unwrap());
            if pick_max {
                x.total_cmp(&y)
            } else {
                y.total_cmp(&x)
            }
        })
    };
    let lens = match (by_ratio(false), by_ratio(true)) {
        (Some(c), Some(d)) => {
            texture_follows_pupil(&frames[c], &frames[d], params).unwrap_or(LensCheck::Inconclusive)
        }
        _ => LensCheck::Inconclusive,
    };
    Ok(EyeResult {
        code,
        valid_fraction,
        lens,
        correlation: corr,
    })
}

/// The whole station pipeline (see the module notes).
pub fn seal_enrolment(
    input: &StationInput,
    layout: &Layout,
    identity: &[u8; 32],
    registry: &[u8; 64],
    pk: &PublicKey,
    cipher: &RecordCipher,
    rng: &mut impl rand::RngCore,
) -> Result<Sealed, StationError> {
    if input.fingers.len() != layout.fingers {
        return Err(StationError::Shape);
    }
    let params = IrisCodeParams::default();
    let e0 = eye(
        input.eyes[0],
        0,
        &input.session_nonce,
        input.frame_ms,
        &params,
    )?;
    let e1 = eye(
        input.eyes[1],
        1,
        &input.session_nonce,
        input.frame_ms,
        &params,
    )?;
    {
        let b = e0.code.bits();
        if (b.rows(), b.row_bits()) != (layout.iris_rows, layout.iris_row_bits) {
            return Err(StationError::Shape);
        }
    }

    let empty = MccTemplate {
        words: layout.mcc.words(),
        cylinders: alloc::vec![alloc::vec![0u64; layout.mcc.words()]; layout.mcc.max_cylinders],
    };
    let mut fingers = Vec::with_capacity(layout.fingers);
    let mut missing_finger = false;
    for (k, f) in input.fingers.iter().enumerate() {
        match f {
            None => {
                missing_finger = true;
                fingers.push(empty.clone());
            }
            Some(img) => {
                let t = fingerprint_template(img)
                    .map_err(|error| StationError::Finger { finger: k, error })?;
                fingers.push(mcc_template(t.minutiae(), &layout.mcc));
            }
        }
    }

    let signals = CaptureSignals {
        lens: [Some(e0.lens), Some(e1.lens)],
        iris_valid_fraction: [Some(e0.valid_fraction), Some(e1.valid_fraction)],
        reflex_correlation: e0.correlation.min(e1.correlation),
        missing_finger,
        agent_flag: input.agent_flag,
    };
    let report = assess(&signals);
    let template = encode_template(layout, &[e0.code, e1.code], &fingers);
    let sealed = Record::seal(pk, cipher, &template, rng);
    let mut record = identity.to_vec();
    record.extend(report.to_bytes());
    record.extend(sealed.to_bytes());
    let commitment = record_commitment(registry, &record);
    let challenge = station_challenge(registry, &commitment);
    Ok(Sealed {
        record,
        commitment,
        challenge,
        report,
        signals,
    })
}

/// Synthetic reflex sessions, for tests and demos (feature `synth`).
#[cfg(any(test, feature = "synth"))]
pub mod synth {
    use super::*;
    use crate::iris::synth::{render, render_lens, Scene, Texture};

    /// A living pupil's ratio per frame, driven by the schedule (ratio 0.45
    /// dark, 0.30 lit, about 250 ms latency), with blinks.
    pub fn live_ratios(light: &[bool], frame_ms: u32) -> Vec<Option<f32>> {
        let delay = (250 / frame_ms.max(1)) as usize;
        let mut r = 0.45f32;
        (0..light.len())
            .map(|i| {
                let lit = i >= delay && light[i - delay];
                let (target, tau) = if lit { (0.30, 230.0) } else { (0.45, 650.0) };
                r += (target - r) * (1.0 - libm::expf(-(frame_ms as f32) / tau));
                if i % 61 == 30 {
                    None
                } else {
                    Some(r)
                }
            })
            .collect()
    }

    /// One eye's frames for a ratio sequence (`None` renders a closed eye):
    /// a living iris, the same behind a patterned lens, or a print (the
    /// pupil doesn't move).
    pub fn frames(
        tex: &Texture,
        ratios: &[Option<f32>],
        lens: bool,
        still: bool,
        noise_seed: u64,
    ) -> Vec<Vec<u8>> {
        ratios
            .iter()
            .enumerate()
            .map(|(i, r)| {
                let mut sc = Scene::standard();
                sc.noise_seed = noise_seed + i as u64;
                match r {
                    None => sc.upper_lid = Some(sc.iris.y + sc.iris.r),
                    Some(r) => {
                        sc.pupil.r = if still {
                            0.40 * sc.iris.r
                        } else {
                            r * sc.iris.r
                        }
                    }
                }
                if lens {
                    render_lens(tex, &sc, 20.0)
                } else {
                    render(tex, &sc)
                }
            })
            .collect()
    }

    /// Both eyes' sessions for the light schedule of `nonce`.
    pub fn session(
        eye_seeds: [u64; 2],
        nonce: &[u8; 32],
        frame_ms: u32,
        n: usize,
        lens: bool,
        noise_seed: u64,
    ) -> [Vec<Vec<u8>>; 2] {
        let ratios = live_ratios(&light_schedule(nonce, n, frame_ms).on, frame_ms);
        eye_seeds.map(|t| frames(&Texture::new(t), &ratios, lens, false, noise_seed))
    }
}

#[cfg(test)]
mod tests {
    use super::synth::{frames, live_ratios};
    use super::*;
    use crate::fingerprint::synth::{impression, master, Press, IMP_H, IMP_W};
    use crate::iris::synth::{Scene, Texture};
    use crate::screening::{reason, REPORT_BYTES};
    use rand::SeedableRng;

    const FRAME_MS: u32 = 50;
    const FRAMES: usize = 250; // 12.5 s

    fn finger(seed: u64) -> Vec<u8> {
        impression(
            &master(seed),
            &Press {
                seed,
                ..Press::clean()
            },
        )
    }

    struct Setup {
        layout: Layout,
        pk: PublicKey,
        cipher: RecordCipher,
        registry: [u8; 64],
        nonce: [u8; 32],
    }

    fn setup() -> Setup {
        let layout = Layout {
            fingers: 2,
            ..Layout::default()
        };
        let mut e = crate::mpc::rss::Engine::new([1; 32]);
        let (pk, _) = crate::mpc::custody::dkg(&mut e, &[2; 32], [3; 32]).unwrap();
        Setup {
            layout,
            pk,
            cipher: RecordCipher::RECORDS,
            registry: [7; 64],
            nonce: [9; 32],
        }
    }

    fn run(
        s: &Setup,
        eye_px: &[Vec<Vec<u8>>; 2],
        fingers: &[Option<Vec<u8>>],
        agent: bool,
    ) -> Result<Sealed, StationError> {
        let sc = Scene::standard();
        let imgs: Vec<Vec<GrayImage>> = eye_px
            .iter()
            .map(|f| {
                f.iter()
                    .map(|p| GrayImage::new(sc.width, sc.height, p).unwrap())
                    .collect()
            })
            .collect();
        let fimgs: Vec<Option<FingerImage>> = fingers
            .iter()
            .map(|f| {
                f.as_ref()
                    .map(|p| FingerImage::new(IMP_W, IMP_H, p).unwrap())
            })
            .collect();
        let input = StationInput {
            session_nonce: s.nonce,
            frame_ms: FRAME_MS,
            eyes: [&imgs[0], &imgs[1]],
            fingers: &fimgs,
            agent_flag: agent,
        };
        let mut rng = rand::rngs::StdRng::seed_from_u64(11);
        seal_enrolment(
            &input,
            &s.layout,
            &[0x42; 32],
            &s.registry,
            &s.pk,
            &s.cipher,
            &mut rng,
        )
    }

    #[test]
    fn the_station_seals_living_eyes_and_flags_lenses_and_missing_parts() {
        let s = setup();
        let light = light_schedule(&s.nonce, FRAMES, FRAME_MS).on;
        let ratios = live_ratios(&light, FRAME_MS);
        let (t0, t1) = (Texture::new(700), Texture::new(701));
        let living = [
            frames(&t0, &ratios, false, false, 100),
            frames(&t1, &ratios, false, false, 100),
        ];
        let fingers = vec![Some(finger(9800)), Some(finger(9801))];

        // A living person: sealed, nothing to flag.
        let out = run(&s, &living, &fingers, false).unwrap();
        assert_eq!(out.report.reasons, 0, "{:?}", out.signals);
        assert_eq!(&out.record[..32], &[0x42; 32]);
        assert_eq!(
            CaptureReport::from_bytes(&out.record[32..]),
            Some(out.report)
        );
        assert!(Record::from_bytes(&out.record[32 + REPORT_BYTES..]).is_some());
        assert_eq!(out.commitment, record_commitment(&s.registry, &out.record));

        // The same through the C interface the app shells call.
        {
            let sc = Scene::standard();
            let flat = |v: &[Vec<u8>]| v.concat();
            let (e0, e1) = (flat(&living[0]), flat(&living[1]));
            let fb: Vec<u8> = fingers
                .iter()
                .map(|f| f.clone().unwrap())
                .collect::<Vec<_>>()
                .concat();
            let pkb = s.pk.to_bytes();
            let (mut rec, mut len, mut com, mut reasons) =
                (core::ptr::null_mut::<u8>(), 0usize, [0u8; 32], 9u8);
            let call = |frames: u32,
                        rec: &mut *mut u8,
                        len: &mut usize,
                        com: &mut [u8; 32],
                        reasons: &mut u8| {
                crate::ffi::hus_station_seal(
                    s.nonce.as_ptr(),
                    FRAME_MS,
                    sc.width as u32,
                    sc.height as u32,
                    e0.as_ptr(),
                    frames,
                    e1.as_ptr(),
                    frames,
                    IMP_W as u32,
                    IMP_H as u32,
                    fb.as_ptr(),
                    2,
                    [1u8, 1].as_ptr(),
                    0,
                    [0x42u8; 32].as_ptr(),
                    s.registry.as_ptr(),
                    pkb.as_ptr(),
                    pkb.len(),
                    rec,
                    len,
                    com.as_mut_ptr(),
                    reasons,
                )
            };
            assert_eq!(
                call(FRAMES as u32, &mut rec, &mut len, &mut com, &mut reasons),
                0
            );
            #[allow(unsafe_code)]
            let record = unsafe { core::slice::from_raw_parts(rec, len) }.to_vec();
            crate::ffi::hus_free_buffer(rec as *mut core::ffi::c_void);
            assert_eq!((reasons, com), (0, record_commitment(&s.registry, &record)));
            assert_eq!(record.len(), out.record.len());
            // A session too short for the reflex check: refused, with a reason.
            assert_eq!(call(40, &mut rec, &mut len, &mut com, &mut reasons), -1);
            #[allow(unsafe_code)]
            let err = unsafe { std::ffi::CStr::from_ptr(crate::ffi::hus_last_error()) }
                .to_string_lossy()
                .into_owned();
            assert!(err.contains("Reflex"), "{err}");
        }

        // A missing finger and the agent's flag are carried in the report.
        let out = run(&s, &living, &[Some(finger(9800)), None], true).unwrap();
        assert_eq!(out.report.reasons, reason::MISSING_PART | reason::AGENT);

        // Patterned lenses: the pupils react, but the print doesn't stretch.
        let lensed = [
            frames(&t0, &ratios, true, false, 100),
            frames(&t1, &ratios, true, false, 100),
        ];
        let out = run(&s, &lensed, &fingers, false).unwrap();
        assert_ne!(
            out.report.reasons & reason::LENS_SUSPECT,
            0,
            "{:?}",
            out.signals
        );

        // A print or a glass eye: no reflex, refused.
        let still = [
            frames(&t0, &ratios, false, true, 100),
            frames(&t1, &ratios, false, true, 100),
        ];
        assert!(matches!(
            run(&s, &still, &fingers, false),
            Err(StationError::Reflex { eye: 0, .. })
        ));
    }
}

//! Which enrolments get the full comparison.
//!
//! Normally an enrolment is screened by irises: every stored person by a
//! cheap iris test, then both irises decide for the few that come close
//! (`mpc::job::screen_epoch`). Fingers are stored for everyone but compared
//! only on the **full path**: the new person against everyone, irises and
//! fingers, one bit opened. It catches a duplicate who hides their irises
//! (patterned lenses) or whose irises read poorly. Two things send an
//! enrolment there:
//!
//! - **The capture report**, set by the attested HUS app at the station
//!   from what it measured ([`assess`]). It travels inside the record, ahead
//!   of the encrypted part, so the record commitment the app binds covers
//!   it: no relay can strip it.
//! - **A random audit** drawn by the committee at job time from its joint
//!   coin ([`audit_due`]), which no one can predict or suppress. A lens the
//!   station misses is still caught with that probability on every
//!   attempt.

use crate::iris::lens::LensCheck;

pub const REPORT_VERSION: u8 = 1;
/// Bytes of the capture report in a stored record.
pub const REPORT_BYTES: usize = 2;

/// Reasons for the full path, one bit each.
pub mod reason {
    /// An eye's texture didn't move with its pupil (`iris::lens`).
    pub const LENS_SUSPECT: u8 = 1;
    /// The lens check couldn't tell (the pupil barely moved, or no codes).
    pub const LENS_INCONCLUSIVE: u8 = 2;
    /// An eye's code has too few usable bits to carry the decision alone.
    pub const LOW_IRIS_QUALITY: u8 = 4;
    /// The pupil reflex passed, but without a clear margin.
    pub const WEAK_REFLEX: u8 = 8;
    /// A part is declared missing (an exception record).
    pub const MISSING_PART: u8 = 16;
    /// The supervising agent asked for it.
    pub const AGENT: u8 = 32;
}

/// Usable share of an iris code below which it counts as low quality. The
/// code itself is refused below 0.35; between the two it is kept, but the
/// fingers must be compared too.
pub const LOW_QUALITY_FRACTION: f32 = 0.70;
/// Reflex correlation below which the pass is weak (the check needs 0.85).
pub const WEAK_REFLEX_CORRELATION: f32 = 0.92;

/// What the station measured.
#[derive(Debug, Clone)]
pub struct CaptureSignals {
    /// Per eye; `None` for an eye declared missing.
    pub lens: [Option<LensCheck>; 2],
    pub iris_valid_fraction: [Option<f32>; 2],
    pub reflex_correlation: f32,
    /// Any finger declared missing.
    pub missing_finger: bool,
    pub agent_flag: bool,
}

/// The report the record carries: `version ‖ reasons`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CaptureReport {
    pub reasons: u8,
}

impl CaptureReport {
    pub fn needs_full(&self) -> bool {
        self.reasons != 0
    }

    pub fn to_bytes(&self) -> [u8; REPORT_BYTES] {
        [REPORT_VERSION, self.reasons]
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        match b {
            [REPORT_VERSION, reasons, ..] => Some(CaptureReport { reasons: *reasons }),
            _ => None,
        }
    }
}

/// The report for what the station measured.
pub fn assess(s: &CaptureSignals) -> CaptureReport {
    let mut r = 0;
    for eye in 0..2 {
        match (&s.lens[eye], s.iris_valid_fraction[eye]) {
            (None, _) | (_, None) => r |= reason::MISSING_PART,
            (Some(l), Some(f)) => {
                match l {
                    LensCheck::Suspect { .. } => r |= reason::LENS_SUSPECT,
                    LensCheck::Inconclusive => r |= reason::LENS_INCONCLUSIVE,
                    LensCheck::Follows { .. } => {}
                }
                if f < LOW_QUALITY_FRACTION {
                    r |= reason::LOW_IRIS_QUALITY;
                }
            }
        }
    }
    if s.reflex_correlation < WEAK_REFLEX_CORRELATION {
        r |= reason::WEAK_REFLEX;
    }
    if s.missing_finger {
        r |= reason::MISSING_PART;
    }
    if s.agent_flag {
        r |= reason::AGENT;
    }
    CaptureReport { reasons: r }
}

/// Whether the committee audits this job: one in `one_in` (0 never), from
/// the job's joint coin, drawn after the record is fixed.
pub fn audit_due(coin: &[u8; 32], one_in: u32) -> bool {
    use sha2::{Digest, Sha256};
    if one_in == 0 {
        return false;
    }
    let h = Sha256::digest([b"HUS-AUDIT-v1".as_slice(), coin].concat());
    u32::from_le_bytes(h[..4].try_into().unwrap()) % one_in == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clean() -> CaptureSignals {
        CaptureSignals {
            lens: [Some(LensCheck::Follows { distance: 0.05 }); 2],
            iris_valid_fraction: [Some(0.85); 2],
            reflex_correlation: 0.97,
            missing_finger: false,
            agent_flag: false,
        }
    }

    #[test]
    #[allow(clippy::type_complexity)]
    fn clean_captures_take_the_iris_screen_and_anything_odd_the_full_path() {
        assert!(!assess(&clean()).needs_full());
        let cases: [(fn(&mut CaptureSignals), u8); 6] = [
            (
                |s| s.lens[1] = Some(LensCheck::Suspect { distance: 0.4 }),
                reason::LENS_SUSPECT,
            ),
            (
                |s| s.lens[0] = Some(LensCheck::Inconclusive),
                reason::LENS_INCONCLUSIVE,
            ),
            (
                |s| s.iris_valid_fraction[0] = Some(0.5),
                reason::LOW_IRIS_QUALITY,
            ),
            (|s| s.reflex_correlation = 0.88, reason::WEAK_REFLEX),
            (|s| s.lens[1] = None, reason::MISSING_PART),
            (|s| s.agent_flag = true, reason::AGENT),
        ];
        for (change, want) in cases {
            let mut s = clean();
            change(&mut s);
            let r = assess(&s);
            assert_eq!(r.reasons, want);
            assert_eq!(CaptureReport::from_bytes(&r.to_bytes()), Some(r));
        }
        assert_eq!(CaptureReport::from_bytes(&[9, 0]), None, "unknown version");
    }

    #[test]
    fn audits_follow_the_coin_at_the_set_rate() {
        assert!(!audit_due(&[1; 32], 0));
        assert!(audit_due(&[1; 32], 1));
        let hits = (0..4000u32).filter(|i| {
            let mut c = [0u8; 32];
            c[..4].copy_from_slice(&i.to_le_bytes());
            audit_due(&c, 20)
        });
        let n = hits.count();
        assert!((150..250).contains(&n), "{n} of 4000 at one in 20");
    }
}

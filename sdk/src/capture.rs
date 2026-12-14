//! Raw biometric capture from the enrolment agent's USB scanners.
//!
//! HUS owns the capture pipeline — no app ever sees the raw data. Both
//! modalities arrive as 8-bit grayscale images from a dedicated scanner
//! attached to the agent's Android device: a near-infrared iris camera and a
//! 500 ppi optical fingerprint scanner. The native layer (FFI) feeds the
//! scanner's buffers into this module.

use crate::config::Modality;
use crate::error::CaptureError;
use alloc::vec;
use alloc::vec::Vec;

// ---------------------------------------------------------------------------
// Metadata about a raw capture
// ---------------------------------------------------------------------------
#[derive(Debug, Clone)]
pub struct CaptureMeta {
    pub modality: Modality,
    /// Width in pixels.
    pub width: u32,
    /// Height in pixels.
    pub height: u32,
    /// Unused by the image modalities; kept 0.
    pub sample_rate: u32,
    /// Timestamp (ms since epoch, best-effort).
    pub timestamp_ms: u64,
    /// Duration of the capture in ms.
    pub duration_ms: u32,
}

/// Earliest plausible capture timestamp: 2000-01-01T00:00:00Z in epoch ms.
pub const MIN_TIMESTAMP_MS: u64 = 946_684_800_000;
/// Maximum allowed device-clock drift into the future.
pub const MAX_CLOCK_SKEW_MS: u64 = 5 * 60 * 1000;

// ---------------------------------------------------------------------------
// Raw sensor data — the app never sees this
// ---------------------------------------------------------------------------
#[derive(Debug, Clone)]
pub struct RawCapture {
    pub meta: CaptureMeta,
    /// Image pixels, row-major: 8-bit grayscale (width × height bytes) as the
    /// scanners deliver them, or RGBA (× 4) from a colour source.
    pub data: Vec<u8>,
}

impl RawCapture {
    /// Validate capture metadata and data consistency.
    /// Returns `Ok(())` if all bounds checks pass.
    ///
    /// Under the `std` feature the timestamp is checked against the wall
    /// clock (allowing `MAX_CLOCK_SKEW_MS` of device-clock drift). Without
    /// `std` only the plausibility bounds are enforced.
    pub fn validate(&self) -> Result<(), CaptureError> {
        #[cfg(feature = "std")]
        {
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
                .unwrap_or(0);
            self.validate_at(now_ms)
        }
        #[cfg(not(feature = "std"))]
        {
            self.validate_inner(None)
        }
    }

    /// Validate against an explicit wall-clock value (`now_ms`, epoch
    /// milliseconds). Rejects timestamps earlier than `MIN_TIMESTAMP_MS`
    /// and timestamps more than `MAX_CLOCK_SKEW_MS` in the future.
    pub fn validate_at(&self, now_ms: u64) -> Result<(), CaptureError> {
        self.validate_inner(Some(now_ms))
    }

    fn validate_inner(&self, now_ms: Option<u64>) -> Result<(), CaptureError> {
        if self.data.is_empty() {
            return Err(CaptureError::InsufficientData);
        }
        if self.meta.timestamp_ms == 0 {
            return Err(CaptureError::InvalidMetadata("timestamp_ms is 0"));
        }
        if self.meta.timestamp_ms < MIN_TIMESTAMP_MS {
            return Err(CaptureError::InvalidMetadata(
                "timestamp_ms before 2000-01-01 (implausible)",
            ));
        }
        if let Some(now) = now_ms {
            if self.meta.timestamp_ms > now.saturating_add(MAX_CLOCK_SKEW_MS) {
                return Err(CaptureError::InvalidMetadata(
                    "timestamp_ms is in the future",
                ));
            }
        }
        // Both modalities are images.
        if self.meta.width == 0 || self.meta.height == 0 {
            return Err(CaptureError::InvalidMetadata("image width/height is 0"));
        }
        let pixels = (self.meta.width as usize)
            .checked_mul(self.meta.height as usize)
            .unwrap_or(usize::MAX);
        if self.data.len() < pixels || self.data.len() > pixels.saturating_mul(8) {
            return Err(CaptureError::InvalidMetadata(
                "image data size inconsistent with dimensions",
            ));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Capture trait — every modality implements this
// ---------------------------------------------------------------------------
pub trait Capture {
    fn modality(&self) -> Modality;
    /// Blocking capture from the device sensor.
    /// On WASM this may yield to the event loop.
    fn capture(&mut self) -> Result<RawCapture, CaptureError>;
}

// ---------------------------------------------------------------------------
// Mock data generator for testing and integration demos
// ---------------------------------------------------------------------------
pub struct MockCapture {
    pub modality: Modality,
    counter: u64,
    data_override: Option<Vec<u8>>,
}

impl MockCapture {
    pub fn new(modality: Modality) -> Self {
        Self {
            modality,
            counter: 0,
            data_override: None,
        }
    }

    /// Create a mock capture that returns the given raw data verbatim.
    pub fn with_data(modality: Modality, data: Vec<u8>) -> Self {
        Self {
            modality,
            counter: 0,
            data_override: Some(data),
        }
    }
}

impl Capture for MockCapture {
    fn modality(&self) -> Modality {
        self.modality
    }
    fn capture(&mut self) -> Result<RawCapture, CaptureError> {
        self.counter += 1;
        let (w, h) = MOCK_SIZE;
        let data = if let Some(ref d) = self.data_override {
            d.clone()
        } else {
            // A textured grayscale image (a flat one would fail liveness).
            let mut img = vec![0u8; (w * h) as usize];
            for (i, p) in img.iter_mut().enumerate() {
                let (x, y) = (i as u32 % w, i as u32 / w);
                *p = (((x * 7 + y * 13) ^ (self.counter as u32 * 31)) & 0xff) as u8;
            }
            img
        };

        Ok(RawCapture {
            meta: CaptureMeta {
                modality: self.modality,
                width: w,
                height: h,
                sample_rate: 0,
                timestamp_ms: 1_700_000_000_000 + self.counter * 1000,
                duration_ms: 500,
            },
            data,
        })
    }
}

/// Width and height of a [`MockCapture`] image.
pub const MOCK_SIZE: (u32, u32) = (32, 32);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_rejects_empty_data() {
        let cap = RawCapture {
            meta: CaptureMeta {
                modality: Modality::Iris,
                width: 32,
                height: 32,
                sample_rate: 0,
                timestamp_ms: 1_700_000_000_000,
                duration_ms: 0,
            },
            data: vec![],
        };
        assert_eq!(cap.validate(), Err(CaptureError::InsufficientData));
    }

    #[test]
    fn validate_rejects_zero_timestamp() {
        let cap = RawCapture {
            meta: CaptureMeta {
                modality: Modality::Iris,
                width: 32,
                height: 32,
                sample_rate: 0,
                timestamp_ms: 0,
                duration_ms: 0,
            },
            data: vec![0x80; 32 * 32 * 4],
        };
        assert_eq!(
            cap.validate(),
            Err(CaptureError::InvalidMetadata("timestamp_ms is 0"))
        );
    }

    #[test]
    fn validate_rejects_image_with_zero_dimensions() {
        let cap = RawCapture {
            meta: CaptureMeta {
                modality: Modality::Iris,
                width: 0,
                height: 0,
                sample_rate: 0,
                timestamp_ms: 1_700_000_000_000,
                duration_ms: 0,
            },
            data: vec![0x80; 100],
        };
        assert_eq!(
            cap.validate(),
            Err(CaptureError::InvalidMetadata("image width/height is 0"))
        );
    }

    #[test]
    fn validate_rejects_data_smaller_than_the_image() {
        let cap = RawCapture {
            meta: CaptureMeta {
                modality: Modality::Fingerprint,
                width: 32,
                height: 32,
                sample_rate: 0,
                timestamp_ms: 1_700_000_000_000,
                duration_ms: 0,
            },
            data: vec![0x80; 32 * 32 - 1],
        };
        assert_eq!(
            cap.validate(),
            Err(CaptureError::InvalidMetadata(
                "image data size inconsistent with dimensions"
            ))
        );
    }

    #[test]
    fn validate_passes_valid_image() {
        let cap = RawCapture {
            meta: CaptureMeta {
                modality: Modality::Iris,
                width: 32,
                height: 32,
                sample_rate: 0,
                timestamp_ms: 1_700_000_000_000,
                duration_ms: 0,
            },
            data: vec![0x80; 32 * 32 * 4],
        };
        assert!(cap.validate().is_ok());
    }

    #[test]
    fn validate_rejects_implausible_timestamp() {
        let cap = RawCapture {
            meta: CaptureMeta {
                modality: Modality::Iris,
                width: 32,
                height: 32,
                sample_rate: 0,
                timestamp_ms: 1000,
                duration_ms: 0,
            },
            data: vec![0x80; 32 * 32 * 4],
        };
        assert_eq!(
            cap.validate(),
            Err(CaptureError::InvalidMetadata(
                "timestamp_ms before 2000-01-01 (implausible)"
            ))
        );
    }

    #[test]
    fn validate_rejects_future_timestamp_beyond_skew() {
        let cap = RawCapture {
            meta: CaptureMeta {
                modality: Modality::Iris,
                width: 32,
                height: 32,
                sample_rate: 0,
                timestamp_ms: 1_700_000_000_000 + MAX_CLOCK_SKEW_MS + 1,
                duration_ms: 0,
            },
            data: vec![0x80; 32 * 32 * 4],
        };
        assert_eq!(
            cap.validate_at(1_700_000_000_000),
            Err(CaptureError::InvalidMetadata(
                "timestamp_ms is in the future"
            ))
        );
    }

    #[test]
    fn validate_accepts_timestamp_within_skew() {
        let cap = RawCapture {
            meta: CaptureMeta {
                modality: Modality::Iris,
                width: 32,
                height: 32,
                sample_rate: 0,
                timestamp_ms: 1_700_000_000_000 + MAX_CLOCK_SKEW_MS,
                duration_ms: 0,
            },
            data: vec![0x80; 32 * 32 * 4],
        };
        assert!(cap.validate_at(1_700_000_000_000).is_ok());
    }

    #[test]
    fn validate_passes_grayscale_scanner_image() {
        let mut mock = MockCapture::new(Modality::Fingerprint);
        let cap = mock.capture().unwrap();
        assert_eq!(cap.data.len(), (MOCK_SIZE.0 * MOCK_SIZE.1) as usize);
        assert!(cap.validate_at(1_700_000_000_000).is_ok());
    }
}

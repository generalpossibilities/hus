//! Biometric feature extraction — raw scanner image → fixed-dim embedding.
//!
//! Both modalities (iris, fingerprint) need a model; it runs through
//! tract-onnx when the `ml` feature is enabled. Without a loaded model,
//! [`get_extractor`] returns a stub that reports `ModelNotLoaded`.

use crate::capture::RawCapture;
use crate::config::Modality;
use crate::error::ExtractionError;
use alloc::boxed::Box;
use alloc::vec::Vec;

// ---------------------------------------------------------------------------
// Result of extraction
// ---------------------------------------------------------------------------
#[derive(Debug, Clone)]
pub struct Embedding {
    pub modality: Modality,
    /// Fixed-dimension float vector fed into the projection matrix.
    pub vector: Vec<f32>,
}

// ---------------------------------------------------------------------------
// Extraction trait
// ---------------------------------------------------------------------------
pub trait Extractor {
    fn modality(&self) -> Modality;
    fn extract(&self, capture: &RawCapture) -> Result<Embedding, ExtractionError>;
}

// ---------------------------------------------------------------------------
// Extractor registry
// ---------------------------------------------------------------------------

/// The extractor for a modality before its model is loaded: a stub that
/// errors with `ModelNotLoaded`. Use [`get_ml_extractor`] with the model.
pub fn get_extractor(modality: Modality) -> Result<Box<dyn Extractor>, ExtractionError> {
    Ok(Box::new(MlStubExtractor(modality)))
}

/// Create an extractor from a loaded ONNX model.
/// Only available when the `ml` feature is enabled.
#[cfg(feature = "ml")]
pub fn get_ml_extractor(
    modality: Modality,
    model_bytes: &[u8],
) -> Result<Box<dyn Extractor>, ExtractionError> {
    Ok(Box::new(crate::onnx::TractOnnxExtractor::new(
        modality,
        model_bytes,
    )?))
}

#[cfg(not(feature = "ml"))]
pub fn get_ml_extractor(
    _modality: Modality,
    _model_bytes: &[u8],
) -> Result<Box<dyn Extractor>, ExtractionError> {
    Err(ExtractionError::ModelNotLoaded("ml feature disabled"))
}

/// Stub that returns `ModelNotLoaded` until a model is loaded.
struct MlStubExtractor(Modality);

impl Extractor for MlStubExtractor {
    fn modality(&self) -> Modality {
        self.0
    }
    fn extract(&self, _capture: &RawCapture) -> Result<Embedding, ExtractionError> {
        Err(ExtractionError::ModelNotLoaded(match self.0 {
            Modality::Iris => "IrisExtractor",
            Modality::Fingerprint => "FingerprintExtractor",
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::{Capture, MockCapture};

    #[test]
    fn stubs_return_model_not_loaded() {
        for m in Modality::all() {
            let raw = MockCapture::new(*m).capture().unwrap();
            let extractor = get_extractor(*m).unwrap();
            assert_eq!(extractor.modality(), *m);
            assert!(matches!(
                extractor.extract(&raw),
                Err(ExtractionError::ModelNotLoaded(_))
            ));
        }
    }
}

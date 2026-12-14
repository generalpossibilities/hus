use alloc::vec::Vec;

// ---------------------------------------------------------------------------
// Modality enum — the biometrics HUS captures and verifies
// ---------------------------------------------------------------------------
//
// HUS uses only the two modalities proven to de-duplicate whole populations:
// iris and fingerprint, each captured by a dedicated USB scanner at an
// enrolment agent. The ids are the on-chain encoding and never change
// (0, 2, 4, 5 and 6 belonged to the removed face, voice, keystroke, touch and
// gait modalities and must not be reused).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Modality {
    /// Iris — near-infrared USB iris camera.
    Iris,
    /// Fingerprint — USB optical fingerprint scanner (500 ppi).
    Fingerprint,
}

impl Modality {
    /// Numeric id matching the on-chain encoding.
    pub const fn id(&self) -> u8 {
        match self {
            Modality::Iris => 1,
            Modality::Fingerprint => 3,
        }
    }

    pub fn from_id(id: u8) -> Result<Self, &'static str> {
        match id {
            1 => Ok(Modality::Iris),
            3 => Ok(Modality::Fingerprint),
            _ => Err("invalid modality id"),
        }
    }

    /// All modalities HUS supports.
    pub const fn all() -> &'static [Modality] {
        &[Modality::Iris, Modality::Fingerprint]
    }

    /// Human-readable name.
    pub const fn name(&self) -> &'static str {
        match self {
            Modality::Iris => "iris",
            Modality::Fingerprint => "fingerprint",
        }
    }

    /// Template stability over many years (0–100).
    pub const fn template_stability(&self) -> u8 {
        match self {
            Modality::Iris => 98,
            Modality::Fingerprint => 95,
        }
    }

    /// Liveness challenge types suited to this modality.
    pub const fn liveness_type(&self) -> &'static [&'static str] {
        match self {
            Modality::Iris => &["hold_still", "vary_light"],
            Modality::Fingerprint => &["swipe", "lift_repeat"],
        }
    }
}

// ---------------------------------------------------------------------------
// Per-modality configuration
// ---------------------------------------------------------------------------
#[derive(Debug, Clone)]
pub struct ModalityConfig {
    pub modality: Modality,
    /// Dimension of the raw embedding produced by the extractor.
    pub raw_dim: usize,
    /// Dimension after matrix projection (obfuscated).
    pub proj_dim: usize,
    /// Max allowable L2 distance for a match.
    pub threshold: f32,
    /// Minimum uniqueness score (0–100) to accept.
    pub min_score: u8,
    /// Number of times to capture for template enrollment.
    pub enrollment_captures: usize,
}

impl ModalityConfig {
    /// Build a config from on-chain values, filling in SDK defaults for
    /// `raw_dim`, `threshold`, and `enrollment_captures`.
    pub fn from_chain(modality: Modality, proj_dim: usize, min_score: u8) -> Self {
        let defaults = Self::for_modality(modality);
        Self {
            modality,
            raw_dim: defaults.raw_dim,
            proj_dim,
            threshold: defaults.threshold,
            min_score,
            enrollment_captures: defaults.enrollment_captures,
        }
    }

    pub const fn for_modality(m: Modality) -> Self {
        match m {
            Modality::Iris => Self {
                modality: m,
                raw_dim: 256,
                proj_dim: 64,
                threshold: 0.6,
                min_score: 90,
                enrollment_captures: 2,
            },
            Modality::Fingerprint => Self {
                modality: m,
                raw_dim: 128,
                proj_dim: 48,
                threshold: 0.5,
                min_score: 90,
                enrollment_captures: 4,
            },
        }
    }
}

// ---------------------------------------------------------------------------
// Modality selection — what an app signs up for
// ---------------------------------------------------------------------------
#[derive(Debug, Clone)]
pub struct ModalitySelection {
    /// The modalities required (at least 2, i.e. both iris and fingerprint).
    modalities: Vec<Modality>,
    /// Per-modality configs (from chain or defaults).
    configs: Vec<ModalityConfig>,
}

impl ModalitySelection {
    pub fn new(modalities: Vec<Modality>) -> Result<Self, &'static str> {
        if modalities.len() < 2 {
            return Err("at least 2 modalities are required");
        }
        for i in 0..modalities.len() {
            for j in (i + 1)..modalities.len() {
                if modalities[i] == modalities[j] {
                    return Err("duplicate modality in selection");
                }
            }
        }
        let configs: Vec<ModalityConfig> = modalities
            .iter()
            .map(|m| ModalityConfig::for_modality(*m))
            .collect();
        Ok(Self {
            modalities,
            configs,
        })
    }

    /// Both modalities with their default configs.
    pub fn iris_and_fingerprint() -> Self {
        Self::new(Modality::all().to_vec()).expect("two distinct modalities")
    }

    /// Build from a list of `ModalityConfig` objects returned by the chain.
    /// Validates >= 2 entries with unique modalities.
    pub fn from_chain_configs(configs: Vec<ModalityConfig>) -> Result<Self, &'static str> {
        if configs.len() < 2 {
            return Err("at least 2 modalities are required");
        }
        for i in 0..configs.len() {
            for j in (i + 1)..configs.len() {
                if configs[i].modality == configs[j].modality {
                    return Err("duplicate modality in chain config");
                }
            }
        }
        let modalities: Vec<Modality> = configs.iter().map(|c| c.modality).collect();
        Ok(Self {
            modalities,
            configs,
        })
    }

    pub fn modalities(&self) -> &[Modality] {
        &self.modalities
    }

    /// Minimum number of modalities that must pass: all of them.
    pub fn required_passing(&self) -> usize {
        self.modalities.len()
    }

    pub fn configs(&self) -> &[ModalityConfig] {
        &self.configs
    }
}

// ---------------------------------------------------------------------------
// Legacy compatibility constants
// ---------------------------------------------------------------------------
pub const DEFAULT_RAW_DIM: usize = 512;
pub const DEFAULT_PROJ_DIM: usize = 128;
pub const DEFAULT_THRESHOLD: f32 = 1.0;
pub const UNIQUENESS_MIN_SCORE: u8 = 80;

#[derive(Debug, Clone)]
pub struct HusConfig {
    pub raw_dim: usize,
    pub proj_dim: usize,
    pub threshold: f32,
    pub uniqueness_min_score: u8,
}

impl HusConfig {
    pub const fn default() -> Self {
        Self {
            raw_dim: DEFAULT_RAW_DIM,
            proj_dim: DEFAULT_PROJ_DIM,
            threshold: DEFAULT_THRESHOLD,
            uniqueness_min_score: UNIQUENESS_MIN_SCORE,
        }
    }

    pub const fn custom(raw_dim: usize, proj_dim: usize, threshold: f32, min_score: u8) -> Self {
        Self {
            raw_dim,
            proj_dim,
            threshold,
            uniqueness_min_score: min_score,
        }
    }
}

impl Default for HusConfig {
    fn default() -> Self {
        Self::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn at_least_two_modalities_required() {
        assert!(ModalitySelection::new(vec![Modality::Iris]).is_err());
        assert!(ModalitySelection::new(vec![Modality::Iris, Modality::Fingerprint]).is_ok());
        assert!(ModalitySelection::new(vec![]).is_err());
    }

    #[test]
    fn duplicates_rejected() {
        assert!(ModalitySelection::new(vec![Modality::Iris, Modality::Iris]).is_err());
    }

    #[test]
    fn all_modalities_have_config() {
        for m in Modality::all() {
            let cfg = ModalityConfig::for_modality(*m);
            assert!(cfg.raw_dim > 0);
            assert!(cfg.proj_dim > 0);
            assert!(cfg.proj_dim < cfg.raw_dim);
            assert!(!m.name().is_empty());
        }
    }

    #[test]
    fn ids_are_stable_and_removed_ids_are_refused() {
        assert_eq!(Modality::Iris.id(), 1);
        assert_eq!(Modality::Fingerprint.id(), 3);
        for m in Modality::all() {
            assert_eq!(Modality::from_id(m.id()), Ok(*m));
        }
        for gone in [0u8, 2, 4, 5, 6] {
            assert!(
                Modality::from_id(gone).is_err(),
                "id {gone} must stay retired"
            );
        }
    }

    #[test]
    fn both_modalities_must_pass() {
        assert_eq!(
            ModalitySelection::iris_and_fingerprint().required_passing(),
            2
        );
    }
}

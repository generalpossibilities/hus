//! The `VkBlob` that `ZKHALO2VERIFYWITHVK` takes as its `vk_cell` payload:
//!
//! ```text
//!   0   8  magic           b"VKBLOB\0\0"
//!   8   1  version         1
//!   9   1  transcript_kind 0 (Blake2b SHPLONK)
//!  10   6  reserved        0
//!  16   4  config_len      u32 LE, then config_json (serde_json BaseCircuitParams)
//!   …   4  vk_len          u32 LE, then vk_bytes (VerifyingKey, SerdeFormat::RawBytes)
//! ```
//!
//! `RawBytes` (not `RawBytesUnchecked`) because the opcode checks every
//! group element is on the curve.

use halo2_base::gates::circuit::builder::BaseCircuitBuilder;
use halo2_base::gates::circuit::BaseCircuitParams;
use halo2_base::halo2_proofs::halo2curves::bn256::{Fr, G1Affine};
use halo2_base::halo2_proofs::plonk::VerifyingKey;
use halo2_base::halo2_proofs::SerdeFormat;

pub const MAGIC: [u8; 8] = *b"VKBLOB\0\0";
pub const VERSION: u8 = 1;
pub const TRANSCRIPT_BLAKE2B: u8 = 0;

pub fn encode(config: &BaseCircuitParams, vk: &VerifyingKey<G1Affine>) -> Vec<u8> {
    let config_json = serde_json::to_vec(config).expect("BaseCircuitParams serializes");
    let mut vk_bytes = Vec::new();
    vk.write(&mut vk_bytes, SerdeFormat::RawBytes).expect("writing to a Vec cannot fail");
    let mut out = Vec::with_capacity(24 + config_json.len() + vk_bytes.len());
    out.extend_from_slice(&MAGIC);
    out.push(VERSION);
    out.push(TRANSCRIPT_BLAKE2B);
    out.extend_from_slice(&[0u8; 6]);
    out.extend_from_slice(&(config_json.len() as u32).to_le_bytes());
    out.extend_from_slice(&config_json);
    out.extend_from_slice(&(vk_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(&vk_bytes);
    out
}

/// Parse a blob the way the opcode does (header, both chunks, no trailing
/// bytes, `k` consistent with the key).
pub fn decode(blob: &[u8]) -> Result<(BaseCircuitParams, VerifyingKey<G1Affine>), &'static str> {
    if blob.len() < 24 || blob[..8] != MAGIC {
        return Err("bad magic");
    }
    if blob[8] != VERSION {
        return Err("bad version");
    }
    if blob[9] != TRANSCRIPT_BLAKE2B {
        return Err("unknown transcript");
    }
    let chunk = |at: usize| -> Result<(&[u8], usize), &'static str> {
        let len = u32::from_le_bytes(blob.get(at..at + 4).ok_or("truncated")?.try_into().unwrap()) as usize;
        let body = blob.get(at + 4..at + 4 + len).ok_or("truncated")?;
        Ok((body, at + 4 + len))
    };
    let (config_json, next) = chunk(16)?;
    let (vk_bytes, end) = chunk(next)?;
    if end != blob.len() {
        return Err("trailing bytes");
    }
    let config: BaseCircuitParams = serde_json::from_slice(config_json).map_err(|_| "bad config")?;
    let vk = VerifyingKey::<G1Affine>::read::<_, BaseCircuitBuilder<Fr>>(&mut &vk_bytes[..], SerdeFormat::RawBytes, config.clone())
        .map_err(|_| "bad verifying key")?;
    if vk.get_domain().k() as usize != config.k {
        return Err("k mismatch");
    }
    Ok((config, vk))
}

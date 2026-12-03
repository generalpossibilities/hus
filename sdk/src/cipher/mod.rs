//! Symmetric ciphers for record bodies stored on chain.
//!
//! A record body is encrypted on the phone with a fresh key in counter
//! mode; the custody committee later decrypts it **inside the MPC**, so that
//! nobody sees the template ([`crate::mpc::cipher`]). What matters is how
//! many AND gates the keystream costs on shares:
//!
//! - [`aes`]: AES-256 (records) and AES-128, the standard. Its S-box is an
//!   inversion in GF(2⁸).
//! - [`lowmc`]: LowMC, designed for MPC: a partial layer of 3-bit S-boxes
//!   (3 ANDs each) and free linear layers.
//!
//! Counter-mode block `b` encrypts `nonce (12 bytes) ‖ b (4 bytes, big
//! endian)`; the keystream is XORed with the data.

pub mod aes;
pub mod lowmc;

/// The cipher record bodies are sealed with. Records use AES-256: the
/// most-studied block cipher, so no instance needs anyone's sign-off, and a
/// 256-bit key keeps 128-bit security against a quantum search (Grover);
/// records are kept for good. On shares it costs 14 rounds of
/// Boyar–Peralta's 34-AND S-box, about 1.4× AES-128, paid once per new
/// record. AES-128 and LowMC stay for measurements.
#[derive(Debug, Clone)]
pub enum RecordCipher {
    Aes256,
    Aes128,
    LowMc(lowmc::LowMc),
}

impl RecordCipher {
    /// What records are sealed with.
    pub const RECORDS: RecordCipher = RecordCipher::Aes256;

    /// Counter mode under the 32-byte record key (AES-128 and LowMC use its
    /// first 16 bytes).
    pub fn ctr(&self, key: &[u8; 32], nonce: &[u8; 12], data: &[u8]) -> alloc::vec::Vec<u8> {
        let half: &[u8; 16] = key[..16].try_into().unwrap();
        match self {
            RecordCipher::Aes256 => aes::ctr_256(key, nonce, data),
            RecordCipher::Aes128 => aes::ctr(half, nonce, data),
            RecordCipher::LowMc(c) => c.ctr(half, nonce, data),
        }
    }
}

/// The counter-mode input block of block number `b`.
pub fn ctr_block(nonce: &[u8; 12], b: u32) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..12].copy_from_slice(nonce);
    out[12..].copy_from_slice(&b.to_be_bytes());
    out
}

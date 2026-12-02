//! Symmetric ciphers for record bodies stored on chain.
//!
//! A record body is encrypted on the phone with a fresh key in counter
//! mode; the custody committee later decrypts it **inside the MPC**, so that
//! nobody sees the template ([`crate::mpc::cipher`]). What matters is how
//! many AND gates the keystream costs on shares:
//!
//! - [`aes`]: AES-128, the standard. Its S-box is an inversion in GF(2⁸).
//! - [`lowmc`]: LowMC, designed for MPC: a partial layer of 3-bit S-boxes
//!   (3 ANDs each) and free linear layers.
//!
//! Counter-mode block `b` encrypts `nonce (12 bytes) ‖ b (4 bytes, big
//! endian)`; the keystream is XORed with the data.

pub mod aes;
pub mod lowmc;

/// The cipher record bodies are sealed with. Records use AES-128: the
/// most-studied block cipher, so no instance needs anyone's sign-off. On
/// shares it costs about 7× LowMC's AND gates (Boyar–Peralta's 34-AND
/// S-box), paid once per new record. LowMC stays for measurements.
#[derive(Debug, Clone)]
pub enum RecordCipher {
    Aes128,
    LowMc(lowmc::LowMc),
}

impl RecordCipher {
    /// What records are sealed with.
    pub const RECORDS: RecordCipher = RecordCipher::Aes128;

    pub fn ctr(&self, key: &[u8; 16], nonce: &[u8; 12], data: &[u8]) -> alloc::vec::Vec<u8> {
        match self {
            RecordCipher::Aes128 => aes::ctr(key, nonce, data),
            RecordCipher::LowMc(c) => c.ctr(key, nonce, data),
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

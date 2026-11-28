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

/// The counter-mode input block of block number `b`.
pub fn ctr_block(nonce: &[u8; 12], b: u32) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..12].copy_from_slice(nonce);
    out[12..].copy_from_slice(&b.to_be_bytes());
    out
}

//! AES-128 (FIPS-197), encryption only, and counter mode.

use alloc::vec::Vec;

/// Multiply in GF(2⁸) modulo x⁸ + x⁴ + x³ + x + 1.
pub fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    while b != 0 {
        if b & 1 != 0 {
            p ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    p
}

/// x²⁵⁴ = x⁻¹ (and 0 for 0), by the same addition chain the MPC uses.
pub fn gf_inv(x: u8) -> u8 {
    let sq = |v: u8| gf_mul(v, v);
    let x2 = sq(x);
    let x3 = gf_mul(x2, x);
    let x12 = sq(sq(x3));
    let x15 = gf_mul(x12, x3);
    let x240 = sq(sq(sq(sq(x15))));
    let x252 = gf_mul(x240, x12);
    gf_mul(x252, x2)
}

/// The AES S-box: inversion, then the affine map with constant 0x63.
pub fn sbox(x: u8) -> u8 {
    let b = gf_inv(x);
    let mut out = 0u8;
    for i in 0..8 {
        let bit = (b >> i)
            ^ (b >> ((i + 4) % 8))
            ^ (b >> ((i + 5) % 8))
            ^ (b >> ((i + 6) % 8))
            ^ (b >> ((i + 7) % 8));
        out |= (bit & 1) << i;
    }
    out ^ 0x63
}

pub const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

/// The round keys of a 16- or 32-byte key (11 or 15 of them): FIPS-197's
/// word-wise expansion with `Nk` = 4 or 8.
pub fn round_keys(key: &[u8]) -> Vec<[u8; 16]> {
    let nk = key.len() / 4;
    assert!(nk == 4 || nk == 8, "AES-128 or AES-256");
    let words = 4 * (nk + 7);
    let mut w: Vec<[u8; 4]> = key.chunks(4).map(|c| [c[0], c[1], c[2], c[3]]).collect();
    for i in nk..words {
        let mut t = w[i - 1];
        if i % nk == 0 {
            t = [sbox(t[1]), sbox(t[2]), sbox(t[3]), sbox(t[0])];
            t[0] ^= RCON[i / nk - 1];
        } else if nk > 6 && i % nk == 4 {
            t = t.map(sbox);
        }
        w.push(core::array::from_fn(|b| w[i - nk][b] ^ t[b]));
    }
    w.chunks(4)
        .map(|c| core::array::from_fn(|k| c[k / 4][k % 4]))
        .collect()
}

/// The 11 round keys of AES-128.
pub fn expand_key(key: &[u8; 16]) -> [[u8; 16]; 11] {
    round_keys(key).try_into().unwrap()
}

fn shift_rows(s: &mut [u8; 16]) {
    let old = *s;
    for r in 0..4 {
        for c in 0..4 {
            s[r + 4 * c] = old[r + 4 * ((c + r) % 4)];
        }
    }
}

fn mix_columns(s: &mut [u8; 16]) {
    for c in 0..4 {
        let a = [s[4 * c], s[4 * c + 1], s[4 * c + 2], s[4 * c + 3]];
        for r in 0..4 {
            s[4 * c + r] =
                gf_mul(a[r], 2) ^ gf_mul(a[(r + 1) % 4], 3) ^ a[(r + 2) % 4] ^ a[(r + 3) % 4];
        }
    }
}

/// Encrypt one block with AES-128.
pub fn encrypt_block(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    encrypt_with(&round_keys(key), block)
}

/// Encrypt one block with AES-256.
pub fn encrypt_block_256(key: &[u8; 32], block: &[u8; 16]) -> [u8; 16] {
    encrypt_with(&round_keys(key), block)
}

fn encrypt_with(rk: &[[u8; 16]], block: &[u8; 16]) -> [u8; 16] {
    let last = rk.len() - 1;
    let mut s = *block;
    for i in 0..16 {
        s[i] ^= rk[0][i];
    }
    for (r, k) in rk.iter().enumerate().skip(1) {
        for b in s.iter_mut() {
            *b = sbox(*b);
        }
        shift_rows(&mut s);
        if r != last {
            mix_columns(&mut s);
        }
        for i in 0..16 {
            s[i] ^= k[i];
        }
    }
    s
}

/// Encrypt or decrypt `data` in counter mode with AES-128.
pub fn ctr(key: &[u8; 16], nonce: &[u8; 12], data: &[u8]) -> Vec<u8> {
    ctr_with(&round_keys(key), nonce, data)
}

/// Encrypt or decrypt `data` in counter mode with AES-256.
pub fn ctr_256(key: &[u8; 32], nonce: &[u8; 12], data: &[u8]) -> Vec<u8> {
    ctr_with(&round_keys(key), nonce, data)
}

fn ctr_with(rk: &[[u8; 16]], nonce: &[u8; 12], data: &[u8]) -> Vec<u8> {
    data.chunks(16)
        .enumerate()
        .flat_map(|(b, chunk)| {
            let ks = encrypt_with(rk, &super::ctr_block(nonce, b as u32));
            chunk
                .iter()
                .zip(ks)
                .map(|(d, k)| d ^ k)
                .collect::<Vec<u8>>()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fips_197_vector() {
        // FIPS-197 Appendix C.1.
        let key: [u8; 16] = core::array::from_fn(|i| i as u8);
        let pt: [u8; 16] = core::array::from_fn(|i| (i as u8) * 0x11);
        let ct = [
            0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4,
            0xc5, 0x5a,
        ];
        assert_eq!(encrypt_block(&key, &pt), ct);
        assert_eq!((sbox(0x00), sbox(0x53), sbox(0xff)), (0x63, 0xed, 0x16));
        // FIPS-197 Appendix C.3 (AES-256).
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let ct = [
            0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49,
            0x60, 0x89,
        ];
        assert_eq!(encrypt_block_256(&key, &pt), ct);
        // FIPS-197 Appendix A.3: the last round key of the 256-bit example.
        let key: [u8; 32] = [
            0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d,
            0x77, 0x81, 0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3,
            0x09, 0x14, 0xdf, 0xf4,
        ];
        let last = [
            0xfe, 0x48, 0x90, 0xd1, 0xe6, 0x18, 0x8d, 0x0b, 0x04, 0x6d, 0xf3, 0x44, 0x70, 0x6c,
            0x63, 0x1e,
        ];
        assert_eq!(round_keys(&key)[14], last);
    }

    #[test]
    fn counter_mode_round_trips() {
        let (key, nonce) = ([7u8; 16], [9u8; 12]);
        let data: Vec<u8> = (0..100u8).collect();
        let enc = ctr(&key, &nonce, &data);
        assert_ne!(enc, data);
        assert_eq!(ctr(&key, &nonce, &enc), data);
    }
}

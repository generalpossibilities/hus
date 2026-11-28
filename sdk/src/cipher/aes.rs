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
        let bit = (b >> i) ^ (b >> ((i + 4) % 8)) ^ (b >> ((i + 5) % 8)) ^ (b >> ((i + 6) % 8)) ^ (b >> ((i + 7) % 8));
        out |= (bit & 1) << i;
    }
    out ^ 0x63
}

pub const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

/// The 11 round keys.
pub fn expand_key(key: &[u8; 16]) -> [[u8; 16]; 11] {
    let mut rk = [[0u8; 16]; 11];
    rk[0] = *key;
    for r in 1..11 {
        let prev = rk[r - 1];
        let mut t = [prev[13], prev[14], prev[15], prev[12]]; // RotWord of the last word
        for b in t.iter_mut() {
            *b = sbox(*b);
        }
        t[0] ^= RCON[r - 1];
        for c in 0..4 {
            for i in 0..4 {
                let before = if c == 0 { t[i] } else { rk[r][4 * (c - 1) + i] };
                rk[r][4 * c + i] = prev[4 * c + i] ^ before;
            }
        }
    }
    rk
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
            s[4 * c + r] = gf_mul(a[r], 2) ^ gf_mul(a[(r + 1) % 4], 3) ^ a[(r + 2) % 4] ^ a[(r + 3) % 4];
        }
    }
}

/// Encrypt one block.
pub fn encrypt_block(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    let rk = expand_key(key);
    let mut s = *block;
    for i in 0..16 {
        s[i] ^= rk[0][i];
    }
    for (r, k) in rk.iter().enumerate().skip(1) {
        for b in s.iter_mut() {
            *b = sbox(*b);
        }
        shift_rows(&mut s);
        if r != 10 {
            mix_columns(&mut s);
        }
        for i in 0..16 {
            s[i] ^= k[i];
        }
    }
    s
}

/// Encrypt or decrypt `data` in counter mode.
pub fn ctr(key: &[u8; 16], nonce: &[u8; 12], data: &[u8]) -> Vec<u8> {
    data.chunks(16)
        .enumerate()
        .flat_map(|(b, chunk)| {
            let ks = encrypt_block(key, &super::ctr_block(nonce, b as u32));
            chunk.iter().zip(ks).map(|(d, k)| d ^ k).collect::<Vec<u8>>()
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
        let ct = [0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5, 0x5a];
        assert_eq!(encrypt_block(&key, &pt), ct);
        assert_eq!((sbox(0x00), sbox(0x53), sbox(0xff)), (0x63, 0xed, 0x16));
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

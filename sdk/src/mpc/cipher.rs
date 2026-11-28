//! Counter-mode keystreams computed on shares, and record bodies decrypted
//! into shares.
//!
//! The committee holds the record key `k` only as shares (from the threshold
//! decryption of the record's capsule). It computes the keystream on
//! shares, one lane per counter block, and XORs in the public ciphertext,
//! which is free. The result is the template, secret-shared, and nobody has
//! seen it.

use alloc::vec::Vec;

use super::rss::{and_all, Bits, Engine};
use crate::cipher::lowmc::LowMc;
use crate::cipher::{aes::RCON, ctr_block};

/// A 128-bit key, shared: bit `8i + j` (bit `j` of byte `i`), one lane each.
pub struct SharedKey {
    pub bits: Vec<Bits>,
}

pub fn share_key(key: &[u8; 16], rng: &mut impl rand::RngCore) -> SharedKey {
    SharedKey { bits: (0..128).map(|t| Bits::share(&[key[t / 8] >> (t % 8) & 1 == 1], rng)).collect() }
}

fn broadcast(b: &Bits, lanes: usize) -> Bits {
    b.gather(&alloc::vec![0; lanes])
}

/// The counter blocks as public planes: plane `8i + j`, lane `b`.
fn counter_planes(nonce: &[u8; 12], blocks: usize) -> Vec<Bits> {
    let ctr: Vec<[u8; 16]> = (0..blocks).map(|b| ctr_block(nonce, b as u32)).collect();
    (0..128).map(|t| Bits::public(&ctr.iter().map(|c| c[t / 8] >> (t % 8) & 1 == 1).collect::<Vec<_>>())).collect()
}

// ---------- GF(2⁸) on shared bytes (8 planes, least significant first) ----------

type Byte = [Bits; 8];

/// Reduce a 15-plane product modulo x⁸ + x⁴ + x³ + x + 1 (linear).
fn reduce(mut c: Vec<Bits>) -> Byte {
    for k in (8..15).rev() {
        let v = c[k].clone();
        for off in [8usize, 7, 5, 4] {
            c[k - off] = c[k - off].xor(&v);
        }
    }
    core::array::from_fn(|i| c[i].clone())
}

fn square(a: &Byte) -> Byte {
    let lanes = a[0].lanes;
    let mut c = alloc::vec![Bits::zero(lanes); 15];
    for i in 0..8 {
        c[2 * i] = a[i].clone();
    }
    reduce(c)
}

/// `x · y` in GF(2⁸): 64 ANDs per lane, one round.
fn gf_mul(e: &mut Engine, x: &Byte, y: &Byte) -> Byte {
    let lanes = x[0].lanes;
    let (mut xs, mut ys) = (Vec::with_capacity(64), Vec::with_capacity(64));
    for i in 0..8 {
        for j in 0..8 {
            xs.push(x[i].clone());
            ys.push(y[j].clone());
        }
    }
    let p = and_all(e, &xs, &ys);
    let mut c = alloc::vec![Bits::zero(lanes); 15];
    for i in 0..8 {
        for j in 0..8 {
            c[i + j] = c[i + j].xor(&p[8 * i + j]);
        }
    }
    reduce(c)
}

/// The AES S-box on every lane: x²⁵⁴ by 4 multiplications (4 rounds, 256
/// ANDs), then the affine map.
fn sbox(e: &mut Engine, x: &Byte) -> Byte {
    let x2 = square(x);
    let x3 = gf_mul(e, &x2, x);
    let x12 = square(&square(&x3));
    let x15 = gf_mul(e, &x12, &x3);
    let x240 = square(&square(&square(&square(&x15))));
    let x252 = gf_mul(e, &x240, &x12);
    let b = gf_mul(e, &x252, &x2);
    core::array::from_fn(|i| {
        let mut v = b[i].xor(&b[(i + 4) % 8]).xor(&b[(i + 5) % 8]).xor(&b[(i + 6) % 8]).xor(&b[(i + 7) % 8]);
        if 0x63 >> i & 1 == 1 {
            v = v.not();
        }
        v
    })
}

fn xtime(a: &Byte) -> Byte {
    [a[7].clone(), a[0].xor(&a[7]), a[1].clone(), a[2].xor(&a[7]), a[3].xor(&a[7]), a[4].clone(), a[5].clone(), a[6].clone()]
}

fn xor_byte(a: &Byte, b: &Byte) -> Byte {
    core::array::from_fn(|i| a[i].xor(&b[i]))
}

fn byte_of(planes: &[Bits], i: usize) -> Byte {
    core::array::from_fn(|j| planes[8 * i + j].clone())
}

/// AES-128 counter-mode keystream for `blocks` blocks, on shares: 128
/// planes, one lane per block. Each round's 16 state S-boxes and the key
/// schedule's 4 run in the same rounds (40 rounds in all).
pub fn aes_keystream(e: &mut Engine, key: &SharedKey, nonce: &[u8; 12], blocks: usize) -> Vec<Bits> {
    let mut rk: Vec<Bits> = key.bits.clone();
    let mut s: Vec<Bits> =
        counter_planes(nonce, blocks).iter().zip(&rk).map(|(c, k)| c.xor(&broadcast(k, blocks))).collect();
    for r in 1..=10 {
        // One batched byte: 16 state bytes (lanes 16·blocks), then the key
        // schedule's RotWord bytes 13, 14, 15, 12 (4 lanes).
        let rot = [13usize, 14, 15, 12];
        let batched: Byte = core::array::from_fn(|j| {
            let mut parts: Vec<&Bits> = (0..16).map(|i| &s[8 * i + j]).collect();
            for &b in &rot {
                parts.push(&rk[8 * b + j]);
            }
            Bits::concat(&parts)
        });
        let out = sbox(e, &batched);
        let sub: Vec<Byte> = (0..16).map(|i| core::array::from_fn(|j| out[j].slice(i * blocks, blocks))).collect();
        let mut t: Vec<Byte> = (0..4).map(|w| core::array::from_fn(|j| out[j].slice(16 * blocks + w, 1))).collect();
        for (j, plane) in t[0].iter_mut().enumerate() {
            if RCON[r - 1] >> j & 1 == 1 {
                *plane = plane.not();
            }
        }
        // Next round key.
        let mut next = alloc::vec![Bits::zero(1); 128];
        for c in 0..4 {
            for i in 0..4 {
                let before = if c == 0 { t[i].clone() } else { byte_of(&next, 4 * (c - 1) + i) };
                let v = xor_byte(&byte_of(&rk, 4 * c + i), &before);
                for j in 0..8 {
                    next[8 * (4 * c + i) + j] = v[j].clone();
                }
            }
        }
        rk = next;
        // ShiftRows, MixColumns (not in the last round), AddRoundKey.
        let shifted: Vec<Byte> = (0..16).map(|idx| {
            let (row, col) = (idx % 4, idx / 4);
            sub[row + 4 * ((col + row) % 4)].clone()
        }).collect();
        let mixed: Vec<Byte> = if r == 10 {
            shifted
        } else {
            let mut m = shifted.clone();
            for c in 0..4 {
                let a: Vec<&Byte> = (0..4).map(|row| &shifted[4 * c + row]).collect();
                for row in 0..4 {
                    let two = xtime(a[row]);
                    let three = xor_byte(&xtime(a[(row + 1) % 4]), a[(row + 1) % 4]);
                    m[4 * c + row] = xor_byte(&xor_byte(&two, &three), &xor_byte(a[(row + 2) % 4], a[(row + 3) % 4]));
                }
            }
            m
        };
        s = (0..128).map(|t| mixed[t / 8][t % 8].xor(&broadcast(&rk[t], blocks))).collect();
    }
    s
}

/// LowMC counter-mode keystream on shares: `3m` ANDs per block per round,
/// one round per LowMC round.
pub fn lowmc_keystream(e: &mut Engine, c: &LowMc, key: &SharedKey, nonce: &[u8; 12], blocks: usize) -> Vec<Bits> {
    assert_eq!((c.n, c.k), (128, 128));
    let apply = |m: &crate::cipher::lowmc::Matrix, v: &[Bits]| -> Vec<Bits> {
        m.rows
            .iter()
            .map(|row| {
                let mut acc = Bits::zero(v[0].lanes);
                for (t, plane) in v.iter().enumerate() {
                    if row[t / 64] >> (t % 64) & 1 == 1 {
                        acc = acc.xor(plane);
                    }
                }
                acc
            })
            .collect()
    };
    let round_key = |i: usize| -> Vec<Bits> { apply(&c.key[i], &key.bits).iter().map(|b| broadcast(b, blocks)).collect() };
    let mut s: Vec<Bits> = counter_planes(nonce, blocks).iter().zip(round_key(0)).map(|(p, k)| p.xor(&k)).collect();
    for r in 0..c.rounds {
        let (mut xs, mut ys) = (Vec::new(), Vec::new());
        for j in 0..c.m {
            let (a, b, cc) = (&s[3 * j], &s[3 * j + 1], &s[3 * j + 2]);
            xs.extend([b.clone(), a.clone(), a.clone()]);
            ys.extend([cc.clone(), cc.clone(), b.clone()]);
        }
        let p = and_all(e, &xs, &ys);
        for j in 0..c.m {
            let (a, b, cc) = (s[3 * j].clone(), s[3 * j + 1].clone(), s[3 * j + 2].clone());
            let (bc, ac, ab) = (&p[3 * j], &p[3 * j + 1], &p[3 * j + 2]);
            s[3 * j] = a.xor(bc);
            s[3 * j + 1] = a.xor(&b).xor(ac);
            s[3 * j + 2] = a.xor(&b).xor(&cc).xor(ab);
        }
        s = apply(&c.linear[r], &s);
        let rk = round_key(r + 1);
        for (t, plane) in s.iter_mut().enumerate() {
            let mut v = plane.xor(&rk[t]);
            if c.constants[r][t / 64] >> (t % 64) & 1 == 1 {
                v = v.not();
            }
            *plane = v;
        }
    }
    s
}

/// XOR the public ciphertext into a shared keystream: the plaintext,
/// shared, lane `8·byte + bit`. Free.
pub fn decrypt_into_shares(keystream: &[Bits], body: &[u8]) -> Bits {
    let blocks = keystream[0].lanes;
    let all = Bits::concat(&keystream.iter().collect::<Vec<_>>());
    let idx: Vec<usize> = (0..body.len() * 8)
        .map(|l| {
            let (byte, j) = (l / 8, l % 8);
            let (b, i) = (byte / 16, byte % 16);
            assert!(b < blocks);
            (8 * i + j) * blocks + b
        })
        .collect();
    let bits: Vec<bool> = body.iter().flat_map(|&v| (0..8).map(move |j| v >> j & 1 == 1)).collect();
    all.gather(&idx).xor(&Bits::public(&bits))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cipher::aes;
    use rand::{Rng, SeedableRng};

    fn opened(e: &mut Engine, b: &Bits) -> Vec<u8> {
        b.reveal(e).chunks(8).map(|c| c.iter().enumerate().map(|(j, &x)| (x as u8) << j).sum()).collect()
    }

    #[test]
    fn aes_on_shares_decrypts_a_body() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(21);
        let key: [u8; 16] = rng.gen();
        let nonce: [u8; 12] = rng.gen();
        let template: Vec<u8> = (0..100).map(|_| rng.gen()).collect();
        let body = aes::ctr(&key, &nonce, &template);
        let mut e = Engine::new([6; 32]);
        let ks = aes_keystream(&mut e, &share_key(&key, &mut rng), &nonce, body.len().div_ceil(16));
        let shared = decrypt_into_shares(&ks, &body);
        assert_eq!(opened(&mut e, &shared), template);
    }

    #[test]
    fn lowmc_on_shares_decrypts_a_body() {
        let c = LowMc::prototype(6);
        let mut rng = rand::rngs::StdRng::seed_from_u64(22);
        let key: [u8; 16] = rng.gen();
        let nonce: [u8; 12] = rng.gen();
        let template: Vec<u8> = (0..100).map(|_| rng.gen()).collect();
        let body = c.ctr(&key, &nonce, &template);
        let mut e = Engine::new([7; 32]);
        let ks = lowmc_keystream(&mut e, &c, &share_key(&key, &mut rng), &nonce, body.len().div_ceil(16));
        let shared = decrypt_into_shares(&ks, &body);
        assert_eq!(opened(&mut e, &shared), template);
    }

    #[test]
    #[ignore = "measurement; run with --nocapture"]
    fn cost_per_record() {
        // A version-3 record: 9,216-byte template plus about 15 KiB of MCC
        // cylinders, 24,576 bytes = 1,536 blocks. Measured on 64 blocks and
        // scaled (the cost per block is constant; AES's key schedule is
        // shared by all blocks).
        let mut rng = rand::rngs::StdRng::seed_from_u64(23);
        let key = share_key(&rng.gen(), &mut rng);
        let nonce: [u8; 12] = rng.gen();
        let (blocks, record_blocks) = (64usize, 1536u64);
        let mut e = Engine::new([8; 32]);
        aes_keystream(&mut e, &key, &nonce, blocks);
        let per_block = e.and_gates as f64 / blocks as f64;
        std::println!(
            "AES-128: {:.0} AND/block, {} rounds; record ≈ {:.1} M AND, {:.1} MiB sent",
            per_block,
            e.rounds,
            per_block * record_blocks as f64 / 1e6,
            per_block * record_blocks as f64 * 3.0 / 8.0 / 1048576.0
        );
        for rounds in [20usize, 25, 30] {
            let c = LowMc::prototype(rounds);
            let mut e = Engine::new([9; 32]);
            lowmc_keystream(&mut e, &c, &key, &nonce, blocks);
            let per_block = e.and_gates as f64 / blocks as f64;
            std::println!(
                "LowMC-128 m=10 r={rounds}: {:.0} AND/block, {} rounds; record ≈ {:.2} M AND, {:.2} MiB sent",
                per_block,
                e.rounds,
                per_block * record_blocks as f64 / 1e6,
                per_block * record_blocks as f64 * 3.0 / 8.0 / 1048576.0
            );
        }
    }
}

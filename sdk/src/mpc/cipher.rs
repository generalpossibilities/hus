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
use crate::cipher::RecordCipher;
use crate::cipher::{aes::RCON, ctr_block};

/// A shared key (256 bits for records; AES-128 and LowMC use the first
/// 128): bit `8i + j` (bit `j` of byte `i`), one lane each.
pub struct SharedKey {
    pub bits: Vec<Bits>,
}

pub fn share_key(key: &[u8], rng: &mut impl rand::RngCore) -> SharedKey {
    SharedKey {
        bits: (0..8 * key.len())
            .map(|t| Bits::share(&[key[t / 8] >> (t % 8) & 1 == 1], rng))
            .collect(),
    }
}

fn broadcast(b: &Bits, lanes: usize) -> Bits {
    b.gather(&alloc::vec![0; lanes])
}

/// The counter blocks as public planes: plane `8i + j`, lane `b`.
fn counter_planes(nonce: &[u8; 12], blocks: usize) -> Vec<Bits> {
    let ctr: Vec<[u8; 16]> = (0..blocks).map(|b| ctr_block(nonce, b as u32)).collect();
    (0..128)
        .map(|t| {
            Bits::public(
                &ctr.iter()
                    .map(|c| c[t / 8] >> (t % 8) & 1 == 1)
                    .collect::<Vec<_>>(),
            )
        })
        .collect()
}

// ---------- AES on shared bytes (8 planes, least significant first) ----------

type Byte = [Bits; 8];

/// Boyar and Peralta's AES S-box circuit ("A depth-16 circuit for the AES
/// S-box", 2012): 34 ANDs in AND-depth 4, against 256 ANDs for the
/// inversion by multiplications. `+` is XOR, `x` AND, `#` XNOR; `U0` is the
/// input's most significant bit and `S0` the output's.
const BOYAR_PERALTA: &str = "
T1 = U0 + U3
T2 = U0 + U5
T3 = U0 + U6
T4 = U3 + U5
T5 = U4 + U6
T6 = T1 + T5
T7 = U1 + U2
T8 = U7 + T6
T9 = U7 + T7
T10 = T6 + T7
T11 = U1 + U5
T12 = U2 + U5
T13 = T3 + T4
T14 = T6 + T11
T15 = T5 + T11
T16 = T5 + T12
T17 = T9 + T16
T18 = U3 + U7
T19 = T7 + T18
T20 = T1 + T19
T21 = U6 + U7
T22 = T7 + T21
T23 = T2 + T22
T24 = T2 + T10
T25 = T20 + T17
T26 = T3 + T16
T27 = T1 + T12
M1 = T13 x T6
M2 = T23 x T8
M3 = T14 + M1
M4 = T19 x U7
M5 = M4 + M1
M6 = T3 x T16
M7 = T22 x T9
M8 = T26 + M6
M9 = T20 x T17
M10 = M9 + M6
M11 = T1 x T15
M12 = T4 x T27
M13 = M12 + M11
M14 = T2 x T10
M15 = M14 + M11
M16 = M3 + M2
M17 = M5 + T24
M18 = M8 + M7
M19 = M10 + M15
M20 = M16 + M13
M21 = M17 + M15
M22 = M18 + M13
M23 = M19 + T25
M24 = M22 + M23
M25 = M22 x M20
M26 = M21 + M25
M27 = M20 + M21
M28 = M23 + M25
M29 = M28 x M27
M30 = M26 x M24
M31 = M20 x M23
M32 = M27 x M31
M33 = M27 + M25
M34 = M21 x M22
M35 = M24 x M34
M36 = M24 + M25
M37 = M21 + M29
M38 = M32 + M33
M39 = M23 + M30
M40 = M35 + M36
M41 = M38 + M40
M42 = M37 + M39
M43 = M37 + M38
M44 = M39 + M40
M45 = M42 + M41
M46 = M44 x T6
M47 = M40 x T8
M48 = M39 x U7
M49 = M43 x T16
M50 = M38 x T9
M51 = M37 x T17
M52 = M42 x T15
M53 = M45 x T27
M54 = M41 x T10
M55 = M44 x T13
M56 = M40 x T23
M57 = M39 x T19
M58 = M43 x T3
M59 = M38 x T22
M60 = M37 x T20
M61 = M42 x T1
M62 = M45 x T4
M63 = M41 x T2
L0 = M61 + M62
L1 = M50 + M56
L2 = M46 + M48
L3 = M47 + M55
L4 = M54 + M58
L5 = M49 + M61
L6 = M62 + L5
L7 = M46 + L3
L8 = M51 + M59
L9 = M52 + M53
L10 = M53 + L4
L11 = M60 + L2
L12 = M48 + M51
L13 = M50 + L0
L14 = M52 + M61
L15 = M55 + L1
L16 = M56 + L0
L17 = M57 + L1
L18 = M58 + L8
L19 = M63 + L4
L20 = L0 + L1
L21 = L1 + L7
L22 = L3 + L12
L23 = L18 + L2
L24 = L15 + L9
L25 = L6 + L10
L26 = L7 + L9
L27 = L8 + L10
L28 = L11 + L14
L29 = L11 + L17
S0 = L6 + L24
S1 = L16 # L26
S2 = L19 # L28
S3 = L6 + L21
S4 = L20 + L22
S5 = L25 + L29
S6 = L13 # L27
S7 = L6 # L23
";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Op {
    Xor,
    Xnor,
    And,
}

/// One gate: wire `out` = `a op b`, with the AND depth of `out`.
struct Gate {
    out: usize,
    op: Op,
    a: usize,
    b: usize,
    depth: usize,
}

/// The circuit as gates over wires: 0..8 are U0..U7; `outputs[i]` is Si.
struct Circuit {
    gates: Vec<Gate>,
    wires: usize,
    outputs: [usize; 8],
    depth: usize,
}

fn boyar_peralta() -> Circuit {
    let mut names: Vec<&str> = alloc::vec!["U0", "U1", "U2", "U3", "U4", "U5", "U6", "U7"];
    let mut depth: Vec<usize> = alloc::vec![0; 8];
    let mut gates = Vec::new();
    let find = |names: &[&str], n: &str| {
        names
            .iter()
            .position(|&m| m == n)
            .expect("wire defined before use")
    };
    for line in BOYAR_PERALTA
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
    {
        let t: Vec<&str> = line.split_whitespace().collect();
        let (a, b) = (find(&names, t[2]), find(&names, t[4]));
        let op = match t[3] {
            "+" => Op::Xor,
            "#" => Op::Xnor,
            _ => Op::And,
        };
        let d = depth[a].max(depth[b]) + (op == Op::And) as usize;
        gates.push(Gate {
            out: names.len(),
            op,
            a,
            b,
            depth: d,
        });
        names.push(t[0]);
        depth.push(d);
    }
    let outputs = core::array::from_fn(|i| find(&names, &alloc::format!("S{i}")));
    let max = depth.iter().copied().max().unwrap_or(0);
    Circuit {
        gates,
        wires: names.len(),
        outputs,
        depth: max,
    }
}

/// The AES S-box on every lane by the Boyar–Peralta circuit: 34 ANDs per
/// lane in 4 rounds, each round's ANDs in one batch.
fn sbox(e: &mut Engine, x: &Byte) -> Byte {
    let c = boyar_peralta();
    let mut w: Vec<Option<Bits>> = alloc::vec![None; c.wires];
    for i in 0..8 {
        w[i] = Some(x[7 - i].clone());
    }
    for d in 0..=c.depth {
        // The linear gates at this depth (their inputs are ready, in order).
        for g in c.gates.iter().filter(|g| g.op != Op::And && g.depth == d) {
            let v = w[g.a].as_ref().unwrap().xor(w[g.b].as_ref().unwrap());
            w[g.out] = Some(if g.op == Op::Xnor { v.not() } else { v });
        }
        // Then every AND one deeper, in one round.
        let ands: Vec<&Gate> = c
            .gates
            .iter()
            .filter(|g| g.op == Op::And && g.depth == d + 1)
            .collect();
        if ands.is_empty() {
            continue;
        }
        let xs: Vec<Bits> = ands.iter().map(|g| w[g.a].clone().unwrap()).collect();
        let ys: Vec<Bits> = ands.iter().map(|g| w[g.b].clone().unwrap()).collect();
        for (g, v) in ands.iter().zip(and_all(e, &xs, &ys)) {
            w[g.out] = Some(v);
        }
    }
    core::array::from_fn(|i| w[c.outputs[7 - i]].clone().unwrap())
}

fn xtime(a: &Byte) -> Byte {
    [
        a[7].clone(),
        a[0].xor(&a[7]),
        a[1].clone(),
        a[2].xor(&a[7]),
        a[3].xor(&a[7]),
        a[4].clone(),
        a[5].clone(),
        a[6].clone(),
    ]
}

fn xor_byte(a: &Byte, b: &Byte) -> Byte {
    core::array::from_fn(|i| a[i].xor(&b[i]))
}

/// AES-128 counter-mode keystream for `blocks` blocks, on shares (the
/// key's first 128 bits): 128 planes, one lane per block.
pub fn aes_keystream(
    e: &mut Engine,
    key: &SharedKey,
    nonce: &[u8; 12],
    blocks: usize,
) -> Vec<Bits> {
    aes_ctr_shares(e, &key.bits[..128], nonce, blocks)
}

/// AES-256 counter-mode keystream (the key's 256 bits), as above.
pub fn aes256_keystream(
    e: &mut Engine,
    key: &SharedKey,
    nonce: &[u8; 12],
    blocks: usize,
) -> Vec<Bits> {
    aes_ctr_shares(e, &key.bits[..256], nonce, blocks)
}

/// AES in counter mode on shares for a 128- or 256-bit key (`Nk` = 4 or 8
/// words). Round `r`'s 16 state S-boxes per block and the key schedule's 4
/// that make round key `r` run in one batch: 10 or 14 batches of AND depth
/// 4 each.
fn aes_ctr_shares(e: &mut Engine, key: &[Bits], nonce: &[u8; 12], blocks: usize) -> Vec<Bits> {
    let nk = key.len() / 32;
    assert!(nk == 4 || nk == 8);
    let nr = nk + 6;
    // The key schedule's words, four bytes of one-lane planes each.
    let mut w: Vec<[Byte; 4]> = (0..nk)
        .map(|c| {
            core::array::from_fn(|b| core::array::from_fn(|j| key[8 * (4 * c + b) + j].clone()))
        })
        .collect();
    let round_key = |w: &[[Byte; 4]], r: usize| -> Vec<Bits> {
        (0..128)
            .map(|t| w[4 * r + t / 32][t / 8 % 4][t % 8].clone())
            .collect()
    };
    let mut s: Vec<Bits> = counter_planes(nonce, blocks)
        .iter()
        .zip(round_key(&w, 0))
        .map(|(c, k)| c.xor(&broadcast(&k, blocks)))
        .collect();
    for r in 1..=nr {
        // Round key r's first word needs an S-boxed word (rotated when
        // i ≡ 0 mod Nk), unless it is still one of the key's own.
        let i = 4 * r;
        let sched: Option<[usize; 4]> = (i >= nk).then(|| {
            if i % nk == 0 {
                [1, 2, 3, 0]
            } else {
                [0, 1, 2, 3]
            }
        });
        let batched: Byte = core::array::from_fn(|j| {
            let mut parts: Vec<&Bits> = (0..16).map(|q| &s[8 * q + j]).collect();
            if let Some(order) = &sched {
                for &b in order {
                    parts.push(&w[i - 1][b][j]);
                }
            }
            Bits::concat(&parts)
        });
        let out = sbox(e, &batched);
        let sub: Vec<Byte> = (0..16)
            .map(|q| core::array::from_fn(|j| out[j].slice(q * blocks, blocks)))
            .collect();
        if sched.is_some() {
            let mut t: [Byte; 4] = core::array::from_fn(|b| {
                core::array::from_fn(|j| out[j].slice(16 * blocks + b, 1))
            });
            if i % nk == 0 {
                for (j, plane) in t[0].iter_mut().enumerate() {
                    if RCON[i / nk - 1] >> j & 1 == 1 {
                        *plane = plane.not();
                    }
                }
            }
            for c in 0..4 {
                let prev: [Byte; 4] = if c == 0 {
                    t.clone()
                } else {
                    w[i + c - 1].clone()
                };
                let word: [Byte; 4] =
                    core::array::from_fn(|b| xor_byte(&w[i + c - nk][b], &prev[b]));
                w.push(word);
            }
        }
        // ShiftRows, MixColumns (not in the last round), AddRoundKey.
        let shifted: Vec<Byte> = (0..16)
            .map(|idx| {
                let (row, col) = (idx % 4, idx / 4);
                sub[row + 4 * ((col + row) % 4)].clone()
            })
            .collect();
        let mixed: Vec<Byte> = if r == nr {
            shifted
        } else {
            let mut m = shifted.clone();
            for c in 0..4 {
                let a: Vec<&Byte> = (0..4).map(|row| &shifted[4 * c + row]).collect();
                for row in 0..4 {
                    let two = xtime(a[row]);
                    let three = xor_byte(&xtime(a[(row + 1) % 4]), a[(row + 1) % 4]);
                    m[4 * c + row] = xor_byte(
                        &xor_byte(&two, &three),
                        &xor_byte(a[(row + 2) % 4], a[(row + 3) % 4]),
                    );
                }
            }
            m
        };
        let rk = round_key(&w, r);
        s = (0..128)
            .map(|t| mixed[t / 8][t % 8].xor(&broadcast(&rk[t], blocks)))
            .collect();
    }
    s
}

/// LowMC counter-mode keystream on shares: `3m` ANDs per block per round,
/// one round per LowMC round.
pub fn lowmc_keystream(
    e: &mut Engine,
    c: &LowMc,
    key: &SharedKey,
    nonce: &[u8; 12],
    blocks: usize,
) -> Vec<Bits> {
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
    let round_key = |i: usize| -> Vec<Bits> {
        apply(&c.key[i], &key.bits[..128])
            .iter()
            .map(|b| broadcast(b, blocks))
            .collect()
    };
    let mut s: Vec<Bits> = counter_planes(nonce, blocks)
        .iter()
        .zip(round_key(0))
        .map(|(p, k)| p.xor(&k))
        .collect();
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
/// The keystream of `cipher` on shares.
pub fn record_keystream(
    e: &mut Engine,
    cipher: &RecordCipher,
    key: &SharedKey,
    nonce: &[u8; 12],
    blocks: usize,
) -> Vec<Bits> {
    match cipher {
        RecordCipher::Aes256 => aes256_keystream(e, key, nonce, blocks),
        RecordCipher::Aes128 => aes_keystream(e, key, nonce, blocks),
        RecordCipher::LowMc(c) => lowmc_keystream(e, c, key, nonce, blocks),
    }
}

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
    let bits: Vec<bool> = body
        .iter()
        .flat_map(|&v| (0..8).map(move |j| v >> j & 1 == 1))
        .collect();
    all.gather(&idx).xor(&Bits::public(&bits))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cipher::aes;
    use rand::{Rng, SeedableRng};

    fn opened(e: &mut Engine, b: &Bits) -> Vec<u8> {
        b.reveal(e)
            .chunks(8)
            .map(|c| c.iter().enumerate().map(|(j, &x)| (x as u8) << j).sum())
            .collect()
    }

    /// The circuit on plain bits.
    fn sbox_plain(x: u8) -> u8 {
        let c = boyar_peralta();
        let mut w = alloc::vec![false; c.wires];
        for i in 0..8 {
            w[i] = x >> (7 - i) & 1 == 1;
        }
        for g in &c.gates {
            w[g.out] = match g.op {
                Op::Xor => w[g.a] ^ w[g.b],
                Op::Xnor => !(w[g.a] ^ w[g.b]),
                Op::And => w[g.a] & w[g.b],
            };
        }
        (0..8).map(|i| (w[c.outputs[i]] as u8) << (7 - i)).sum()
    }

    #[test]
    fn the_circuit_is_the_aes_sbox() {
        let c = boyar_peralta();
        assert_eq!(c.gates.iter().filter(|g| g.op == Op::And).count(), 34);
        assert_eq!(c.depth, 4, "AND depth");
        for x in 0..=255u8 {
            assert_eq!(sbox_plain(x), aes::sbox(x), "input {x:#04x}");
        }
        // And on shares, all 256 inputs in one batch.
        let mut rng = rand::rngs::StdRng::seed_from_u64(20);
        let mut e = Engine::new([5; 32]);
        let x: Byte = core::array::from_fn(|j| {
            Bits::share(
                &(0..=255u8).map(|v| v >> j & 1 == 1).collect::<Vec<_>>(),
                &mut rng,
            )
        });
        let y = sbox(&mut e, &x);
        let planes: Vec<Vec<bool>> = y.iter().map(|p| p.reveal(&mut e)).collect();
        for v in 0..256 {
            let got: u8 = (0..8).map(|j| (planes[j][v] as u8) << j).sum();
            assert_eq!(got, aes::sbox(v as u8));
        }
        assert_eq!(e.and_gates, 34 * 256);
    }

    #[test]
    fn aes_on_shares_decrypts_a_body() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(21);
        let key: [u8; 16] = rng.gen();
        let nonce: [u8; 12] = rng.gen();
        let template: Vec<u8> = (0..100).map(|_| rng.gen()).collect();
        let body = aes::ctr(&key, &nonce, &template);
        let mut e = Engine::new([6; 32]);
        let ks = aes_keystream(
            &mut e,
            &share_key(&key, &mut rng),
            &nonce,
            body.len().div_ceil(16),
        );
        let shared = decrypt_into_shares(&ks, &body);
        assert_eq!(opened(&mut e, &shared), template);
        let g128 = e.and_gates;

        // AES-256, the records' cipher: same body, 32-byte key.
        let key: [u8; 32] = rng.gen();
        let body = aes::ctr_256(&key, &nonce, &template);
        let mut e = Engine::new([6; 32]);
        let ks = aes256_keystream(
            &mut e,
            &share_key(&key, &mut rng),
            &nonce,
            body.len().div_ceil(16),
        );
        assert_eq!(opened(&mut e, &decrypt_into_shares(&ks, &body)), template);
        // 14 rounds of 16 S-boxes per block, 13 key-schedule S-boxes in all.
        let blocks = body.len().div_ceil(16) as u64;
        assert_eq!(e.and_gates, 34 * (14 * 16 * blocks + 13 * 4));
        assert_eq!(g128, 34 * (10 * 16 * blocks + 10 * 4));
        // The FIPS-197 C.3 block on shares.
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let mut e = Engine::new([5; 32]);
        let one = aes256_keystream(&mut e, &share_key(&key, &mut rng), &[0; 12], 1);
        let got = opened(&mut e, &Bits::concat(&one.iter().collect::<Vec<_>>()));
        assert_eq!(
            got,
            aes::encrypt_block_256(&key, &crate::cipher::ctr_block(&[0; 12], 0)).to_vec()
        );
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
        let ks = lowmc_keystream(
            &mut e,
            &c,
            &share_key(&key, &mut rng),
            &nonce,
            body.len().div_ceil(16),
        );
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
        let raw: [u8; 32] = rng.gen();
        let key = share_key(&raw, &mut rng);
        let nonce: [u8; 12] = rng.gen();
        let (blocks, record_blocks) = (64usize, 1536u64);
        let mut e = Engine::new([8; 32]);
        aes256_keystream(&mut e, &key, &nonce, blocks);
        let per_block = e.and_gates as f64 / blocks as f64;
        std::println!(
            "AES-256: {:.0} AND/block, {} rounds; record ≈ {:.1} M AND, {:.1} MiB sent",
            per_block,
            e.rounds,
            per_block * record_blocks as f64 / 1e6,
            per_block * record_blocks as f64 * 3.0 / 8.0 / 1048576.0
        );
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

//! The hashes, natively (the AIR proves the same permutation).

use p3_field::integers::QuotientMap;
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_koala_bear::{default_koalabear_poseidon2_16, KoalaBear, Poseidon2KoalaBear};
use p3_symmetric::Permutation;

pub type F = KoalaBear;
pub type Digest = [F; 8];

pub const TAG_NULLIFIER: u32 = 1;
pub const TAG_IDENTITY: u32 = 2;
pub const TAG_SCOPE: u32 = 3;

fn perm() -> Poseidon2KoalaBear<16> {
    default_koalabear_poseidon2_16()
}

/// The width-16 permutation.
pub fn permute(state: [F; 16]) -> [F; 16] {
    perm().permute(state)
}

fn first8(s: [F; 16]) -> Digest {
    core::array::from_fn(|i| s[i])
}

pub fn node(l: &Digest, r: &Digest) -> Digest {
    first8(permute(core::array::from_fn(|i| {
        if i < 8 {
            l[i]
        } else {
            r[i - 8]
        }
    })))
}

pub fn identity(secret: &Digest) -> Digest {
    first8(permute(core::array::from_fn(|i| match i {
        0..=7 => secret[i],
        8 => F::from_u32(TAG_IDENTITY),
        _ => F::ZERO,
    })))
}

pub fn nullifier(secret: &Digest, scope: &[F; 7]) -> Digest {
    first8(permute(core::array::from_fn(|i| match i {
        0..=7 => secret[i],
        8 => F::from_u32(TAG_NULLIFIER),
        _ => scope[i - 9],
    })))
}

/// 32 bytes as 9 elements of 30 bits (little-endian bit order): one-to-one.
pub fn pack(bytes: &[u8; 32]) -> [F; 9] {
    core::array::from_fn(|k| {
        let mut v = 0u32;
        for b in 0..30 {
            let i = 30 * k + b;
            if i < 256 && bytes[i / 8] >> (i % 8) & 1 == 1 {
                v |= 1 << b;
            }
        }
        F::from_u32(v)
    })
}

pub fn scope_elements(scope: &[u8; 32]) -> [F; 7] {
    let p = pack(scope);
    let s = permute(core::array::from_fn(|i| match i {
        0..=8 => p[i],
        9 => F::from_u32(TAG_SCOPE),
        _ => F::ZERO,
    }));
    core::array::from_fn(|i| s[i])
}

pub fn signal_elements(signal: &[u8; 32]) -> [F; 9] {
    pack(signal)
}

/// An empty or revoked leaf.
pub const EMPTY: Digest = [F::ZERO; 8];

/// The empty subtree's root at `level` (0: [`EMPTY`]).
pub fn zero(level: usize) -> Digest {
    let mut z = EMPTY;
    for _ in 0..level {
        z = node(&z, &z);
    }
    z
}

/// The empty subtrees' roots at every level 0 ..= DEPTH (one permutation
/// per level).
pub fn zeros() -> [Digest; crate::DEPTH + 1] {
    let mut out = [EMPTY; crate::DEPTH + 1];
    for h in 1..=crate::DEPTH {
        out[h] = node(&out[h - 1], &out[h - 1]);
    }
    out
}

pub fn digest_to_bytes(d: &Digest) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, e) in d.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&e.as_canonical_u32().to_le_bytes());
    }
    out
}

/// `None` unless every element is canonical (< p).
pub fn digest_from_bytes(b: &[u8; 32]) -> Option<Digest> {
    let mut out = [F::ZERO; 8];
    for (i, e) in out.iter_mut().enumerate() {
        *e =
            F::from_canonical_checked(u32::from_le_bytes(b[4 * i..4 * i + 4].try_into().unwrap()))?;
    }
    Some(out)
}

/// Every level of the tree over `leaves` (missing ones empty), bottom up:
/// level h has ⌈n / 2ʰ⌉ nodes.
fn levels(leaves: &[Digest]) -> alloc::vec::Vec<alloc::vec::Vec<Digest>> {
    let z = zeros();
    let mut out = alloc::vec![leaves.to_vec()];
    for h in 0..crate::DEPTH {
        let next = out[h]
            .chunks(2)
            .map(|p| node(&p[0], p.get(1).unwrap_or(&z[h])))
            .collect();
        out.push(next);
    }
    out
}

/// The siblings of leaf `index` (leaf upwards) in the tree over `leaves`.
pub fn path(leaves: &[Digest], index: usize) -> [Digest; crate::DEPTH] {
    let z = zeros();
    let lv = levels(leaves);
    core::array::from_fn(|h| lv[h].get((index >> h) ^ 1).copied().unwrap_or(z[h]))
}

/// The root of the tree over `leaves`.
pub fn root_of(leaves: &[Digest]) -> Digest {
    levels(leaves)[crate::DEPTH]
        .first()
        .copied()
        .unwrap_or(zeros()[crate::DEPTH])
}

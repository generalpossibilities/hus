// Copied from avm/groth16-avm/tools/poseidon-fuel/src/poseidon.rs (checked there against the circuits' test vectors).
//! pse-poseidon's optimized permutation and sponge (T = 3, rate 2, 8 + 57
//! rounds), matching halo2-base's in-circuit hasher.

use crate::consts::*;
use crate::field::Fr;

pub struct Spec {
    start: [[Fr; 3]; 5],
    partial: [Fr; 57],
    end: [[Fr; 3]; 3],
    mds: [[Fr; 3]; 3],
    pre_sparse: [[Fr; 3]; 3],
    sparse_row: [[Fr; 3]; 57],
    sparse_col: [[Fr; 2]; 57],
}

fn conv3(a: &[[u8; 32]; 3]) -> [Fr; 3] {
    [Fr::from_le(&a[0]), Fr::from_le(&a[1]), Fr::from_le(&a[2])]
}

impl Spec {
    pub fn new() -> Spec {
        Spec {
            start: core::array::from_fn(|i| conv3(&START[i])),
            partial: core::array::from_fn(|i| Fr::from_le(&PARTIAL[i])),
            end: core::array::from_fn(|i| conv3(&END[i])),
            mds: core::array::from_fn(|i| conv3(&MDS[i])),
            pre_sparse: core::array::from_fn(|i| conv3(&PRE_SPARSE[i])),
            sparse_row: core::array::from_fn(|i| conv3(&SPARSE_ROW[i])),
            sparse_col: core::array::from_fn(|i| [Fr::from_le(&SPARSE_COL_HAT[i][0]), Fr::from_le(&SPARSE_COL_HAT[i][1])]),
        }
    }
}

#[inline]
fn pow5(x: &Fr) -> Fr {
    let x2 = x.mul(x);
    x2.mul(&x2).mul(x)
}

#[inline]
fn sbox_full(s: &mut [Fr; 3]) {
    for e in s.iter_mut() {
        *e = pow5(e);
    }
}

#[inline]
fn add3(s: &mut [Fr; 3], c: &[Fr; 3]) {
    for i in 0..3 {
        s[i] = s[i].add(&c[i]);
    }
}

#[inline]
fn apply(m: &[[Fr; 3]; 3], s: &mut [Fr; 3]) {
    let mut out = [Fr::ZERO; 3];
    for i in 0..3 {
        out[i] = m[i][0].mul(&s[0]).add(&m[i][1].mul(&s[1])).add(&m[i][2].mul(&s[2]));
    }
    *s = out;
}

pub fn permute(sp: &Spec, s: &mut [Fr; 3]) {
    add3(s, &sp.start[0]);
    for i in 1..4 {
        sbox_full(s);
        add3(s, &sp.start[i]);
        apply(&sp.mds, s);
    }
    sbox_full(s);
    add3(s, &sp.start[4]);
    apply(&sp.pre_sparse, s);
    for i in 0..57 {
        s[0] = pow5(&s[0]);
        s[0] = s[0].add(&sp.partial[i]);
        let w = *s;
        let r = &sp.sparse_row[i];
        s[0] = r[0].mul(&w[0]).add(&r[1].mul(&w[1])).add(&r[2].mul(&w[2]));
        s[1] = sp.sparse_col[i][0].mul(&w[0]).add(&w[1]);
        s[2] = sp.sparse_col[i][1].mul(&w[0]).add(&w[2]);
    }
    for i in 0..3 {
        sbox_full(s);
        add3(s, &sp.end[i]);
        apply(&sp.mds, s);
    }
    sbox_full(s);
    apply(&sp.mds, s);
}

/// The sponge for a fixed-length message, as pse-poseidon's
/// `update(message); squeeze()`.
pub fn hash(sp: &Spec, message: &[Fr]) -> Fr {
    // Capacity element 2^64 (pse-poseidon's State::default).
    let mut s = [Fr([0, 1, 0, 0]).mul(&crate::field::R2_FR), Fr::ZERO, Fr::ZERO];
    let mut chunks = message.chunks_exact(2);
    for c in &mut chunks {
        s[1] = s[1].add(&c[0]);
        s[2] = s[2].add(&c[1]);
        permute(sp, &mut s);
    }
    let rest = chunks.remainder();
    let one = Fr::from_u64(1);
    if rest.len() == 1 {
        s[1] = s[1].add(&rest[0]);
        s[2] = s[2].add(&one);
    } else {
        s[1] = s[1].add(&one);
    }
    permute(sp, &mut s);
    s[1]
}

pub fn node(sp: &Spec, l: &Fr, r: &Fr) -> Fr {
    hash(sp, &[*l, *r])
}

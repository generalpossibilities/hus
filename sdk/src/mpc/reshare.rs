//! Handing shared values over to a new committee: the registry key's
//! shares ([`super::custody`]) and the kept ring shares of enrolled
//! templates, all mod 2¹⁶.
//!
//! A value is `x = x₀ + x₁ + x₂`; old operator `i` holds parts `i` and
//! `i + 1`, so part `j` is held by old operators `j` and `j − 1`. Both
//! holders deal it, **identically**, from a seed they share: three fresh
//! parts `y_{j,0}, y_{j,1}` (from the seed) and `y_{j,2} = x_j − y_{j,0} −
//! y_{j,1}` ([`deal`]). New operator `k` receives `y_{j,k}` and `y_{j,k+1}`
//! of every part `j` from both of its holders, checks the two copies are
//! equal (one cheating old operator can't change a part, only make the
//! hand-over abort), and keeps `z_k = Σⱼ y_{j,k}` and `z_{k+1}`
//! ([`collect`]). The value is the same; every share is new.
//!
//! **Privacy.** New operator `k` sees two of the three pieces of each part,
//! which say nothing about it (the third is random to it). An old operator
//! and a *different* new operator together still lack, for every part, a
//! piece from a seed only the part's holders know. Old operators delete
//! their shares afterwards; until then, as before the hand-over, any two
//! old operators could reconstruct.

use alloc::vec::Vec;
use rand::{RngCore, SeedableRng};

/// The three new parts of an old part, from the holders' shared seed and
/// a label naming the hand-over (both holders must use the same).
pub fn deal(part: &[u16], seed: &[u8; 32], label: &[u8]) -> [Vec<u16>; 3] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"HUS-RESHARE-v1");
    h.update(seed);
    h.update((label.len() as u64).to_le_bytes());
    h.update(label);
    let mut rng = rand::rngs::StdRng::from_seed(h.finalize().into());
    let y0: Vec<u16> = part.iter().map(|_| rng.next_u32() as u16).collect();
    let y1: Vec<u16> = part.iter().map(|_| rng.next_u32() as u16).collect();
    let y2 = part
        .iter()
        .zip(&y0)
        .zip(&y1)
        .map(|((x, a), b)| x.wrapping_sub(*a).wrapping_sub(*b))
        .collect();
    [y0, y1, y2]
}

/// New operator `k`'s parts `k` and `k + 1`, from `pieces[j] = (y_{j,k},
/// y_{j,k+1})` for every old part `j`.
pub fn collect(pieces: &[[Vec<u16>; 2]; 3]) -> [Vec<u16>; 2] {
    let n = pieces[0][0].len();
    let mut z = [alloc::vec![0u16; n], alloc::vec![0u16; n]];
    for p in pieces {
        for (s, piece) in z.iter_mut().zip(p) {
            for (a, b) in s.iter_mut().zip(piece) {
                *a = a.wrapping_add(*b);
            }
        }
    }
    z
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::Rng;

    #[test]
    fn the_value_survives_and_every_share_is_new() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(1);
        let x: Vec<u16> = (0..500).map(|_| rng.gen()).collect();
        let p0: Vec<u16> = (0..500).map(|_| rng.gen()).collect();
        let p1: Vec<u16> = (0..500).map(|_| rng.gen()).collect();
        let p2: Vec<u16> = x
            .iter()
            .zip(&p0)
            .zip(&p1)
            .map(|((v, a), b)| v.wrapping_sub(*a).wrapping_sub(*b))
            .collect();
        let old = [p0, p1, p2];
        let seeds: [[u8; 32]; 3] = core::array::from_fn(|j| [j as u8 + 7; 32]);
        // Part j is dealt by old operators j and j − 1: both deals agree.
        let deals: Vec<[Vec<u16>; 3]> = (0..3)
            .map(|j| deal(&old[j], &seeds[j], b"epoch 2"))
            .collect();
        for j in 0..3 {
            assert_eq!(
                deal(&old[j], &seeds[j], b"epoch 2"),
                deals[j],
                "the second holder deals the same"
            );
        }
        let new: Vec<[Vec<u16>; 2]> = (0..3)
            .map(|k| {
                collect(&core::array::from_fn(|j| {
                    [deals[j][k].clone(), deals[j][(k + 1) % 3].clone()]
                }))
            })
            .collect();
        // New operator k holds parts k and k + 1; neighbours agree on the shared one.
        for k in 0..3 {
            assert_eq!(new[k][1], new[(k + 1) % 3][0]);
        }
        let back: Vec<u16> = (0..500)
            .map(|l| {
                new[0][0][l]
                    .wrapping_add(new[1][0][l])
                    .wrapping_add(new[2][0][l])
            })
            .collect();
        assert_eq!(back, x, "the same value");
        assert_ne!(new[0][0], old[0], "fresh shares");
        // Another hand-over label gives other shares of the same value.
        assert_ne!(deal(&old[0], &seeds[0], b"epoch 3"), deals[0]);
    }
}

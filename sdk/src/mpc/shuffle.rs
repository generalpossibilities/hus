//! An oblivious shuffle of stored records: the operators reorder every
//! record by a permutation none of them knows, and a cheater who drops,
//! duplicates, swaps or alters a record makes the check fail.
//!
//! **Three steps, one per pair.** In step `j` operators `j` and `j + 1`
//! permute every record by `πⱼ`, drawn from PRF key `j + 1`, which only
//! they hold. Operator `j + 2` sends nothing and learns nothing. Each
//! operator sits out one step, so none knows the composition `π₂∘π₁∘π₀`.
//!
//! **One step.** With `x = x₀ + x₁ + x₂` and operator `i` holding `xᵢ, xᵢ₊₁`:
//!
//! 1. operator `j` takes `a = xⱼ + xⱼ₊₁` and operator `j + 1` takes
//!    `b = xⱼ₊₂`, so `a + b = x` (two-party shares between the pair);
//! 2. both permute their records by `πⱼ`;
//! 3. new shares: `yⱼ` from key `j` (held by `j` and `j + 2`), `yⱼ₊₂` from
//!    key `j + 2` (held by `j + 1` and `j + 2`); operator `j` sends
//!    `πⱼ(a) − yⱼ` and operator `j + 1` sends `πⱼ(b) − yⱼ₊₂`, each masked by
//!    a share the receiver doesn't hold; their sum is `yⱼ₊₁`.
//!
//! So `y = πⱼ(x)`, freshly shared, for one element per value sent by each
//! of the pair.
//!
//! **The check.** Before the first step every value gets a MAC `α·x` under
//! a fresh key ([`super::arith::authenticate`]), and the MACs are shuffled
//! alongside, by the same linear steps. At the end
//! [`super::malicious::verify_macs`] checks them. If a pair member permutes
//! its side differently, or changes what it sends, the value and MAC parts
//! no longer agree: their error is a combination of terms `mᵢ − α·aᵢ`,
//! which it can't predict without `α`.
//!
//! Records are independent column by column, so a large store can be
//! shuffled a block of columns at a time ([`shuffle_block`]), with the same
//! permutation for every block and one check at the end.

use alloc::vec::Vec;
use rand::{RngCore, SeedableRng};

use super::arith::{authenticate, Arith, Macs};
use super::rss::{Engine, Tamper};

fn stream(e: &Engine, k: usize, label: &[u8]) -> rand::rngs::StdRng {
    let w = e.derive(k, label, 4);
    let mut seed = [0u8; 32];
    for (i, x) in w.iter().enumerate() {
        seed[8 * i..8 * i + 8].copy_from_slice(&x.to_le_bytes());
    }
    rand::rngs::StdRng::from_seed(seed)
}

fn tag(label: &[u8], what: &[u8], step: usize, block: u64) -> Vec<u8> {
    let mut v = b"HUS-SHUFFLE/".to_vec();
    v.extend_from_slice(&(label.len() as u64).to_le_bytes());
    v.extend_from_slice(label);
    v.extend_from_slice(what);
    v.push(step as u8);
    v.extend_from_slice(&block.to_le_bytes());
    v
}

/// The permutation of step `j` on `n` records (`out[k] = in[perm[k]]`):
/// from key `j + 1`, held by operators `j` and `j + 1` only. The same for
/// every block of a shuffle.
fn permutation(e: &Engine, n: usize, label: &[u8], j: usize) -> Vec<usize> {
    let mut rng = stream(e, (j + 1) % 3, &tag(label, b"perm", j, 0));
    let mut perm: Vec<usize> = (0..n).collect();
    for i in (1..n).rev() {
        let r = ((rng.next_u64() as u128 * (i as u128 + 1)) >> 64) as usize;
        perm.swap(i, r);
    }
    perm
}

fn permute(v: &[u64], perm: &[usize], lanes: usize) -> Vec<u64> {
    let mut out = Vec::with_capacity(v.len());
    for &src in perm {
        out.extend_from_slice(&v[src * lanes..(src + 1) * lanes]);
    }
    out
}

fn words(e: &Engine, k: usize, label: &[u8], n: usize) -> Vec<u64> {
    let mut rng = stream(e, k, label);
    (0..n).map(|_| rng.next_u64()).collect()
}

fn to_bytes(v: &[u64]) -> Vec<u8> {
    v.iter().flat_map(|w| w.to_le_bytes()).collect()
}

fn from_bytes(b: &[u8], n: usize) -> Vec<u64> {
    assert_eq!(b.len(), 8 * n, "shuffle message of the wrong length");
    b.chunks_exact(8)
        .map(|c| u64::from_le_bytes(c.try_into().unwrap()))
        .collect()
}

/// One step: the pair `(j, j + 1)` permutes and reshares both the values
/// and their MACs.
fn step(
    e: &mut Engine,
    j: usize,
    xs: [&Arith; 2],
    n: usize,
    lanes: usize,
    label: &[u8],
    block: u64,
) -> [Arith; 2] {
    let (p0, p1, out) = (j, (j + 1) % 3, (j + 2) % 3);
    let total = n * lanes;
    // Only the pair holds key j + 1; the operator sitting out never needs it.
    let in_pair = e.me().is_none_or(|me| me == p0 || me == p1);
    let perm = if in_pair {
        permutation(e, n, label, j)
    } else {
        Vec::new()
    };
    let cheat = match e.tamper {
        Some(Tamper::Shuffle { party, step, swap })
            if step == j && (party == p0 || party == p1) && n >= 2 =>
        {
            Some((party, swap))
        }
        _ => None,
    };
    // The permutation a pair member actually applies.
    let perm_of = |party: usize| -> Vec<usize> {
        let mut p = perm.clone();
        if cheat == Some((party, true)) {
            p.swap(0, 1);
        }
        p
    };
    let y_of = |e: &Engine, k: usize, which: usize| {
        words(
            e,
            k,
            &tag(label, if which == 0 { b"yv" } else { b"ym" }, j, block),
            total,
        )
    };
    let sub = |a: &[u64], b: &[u64]| -> Vec<u64> {
        a.iter().zip(b).map(|(x, y)| x.wrapping_sub(*y)).collect()
    };
    let add = |a: &[u64], b: &[u64]| -> Vec<u64> {
        a.iter().zip(b).map(|(x, y)| x.wrapping_add(*y)).collect()
    };
    let alter = |party: usize, c: &mut Vec<u64>, which: usize| {
        if cheat == Some((party, false)) && which == 0 {
            c[0] = c[0].wrapping_add(1);
        }
    };
    // What each pair member sends, for values (0) and MACs (1).
    let send0 = |e: &Engine, which: usize, x: &Arith| -> Vec<u64> {
        let a = add(&x.parts[p0], &x.parts[p1]);
        let mut c = sub(&permute(&a, &perm_of(p0), lanes), &y_of(e, p0, which));
        alter(p0, &mut c, which);
        c
    };
    let send1 = |e: &Engine, which: usize, x: &Arith| -> Vec<u64> {
        let mut c = sub(
            &permute(&x.parts[out], &perm_of(p1), lanes),
            &y_of(e, out, which),
        );
        alter(p1, &mut c, which);
        c
    };
    e.rounds += 1;
    e.sent_bits += 2 * 2 * 64 * total as u64;
    let me = e.me();
    let mut result: [Arith; 2] = [Arith::zero(total), Arith::zero(total)];
    match me {
        None => {
            for (which, x) in xs.iter().enumerate() {
                let (c0, c1) = (send0(e, which, x), send1(e, which, x));
                result[which].parts[p0] = y_of(e, p0, which);
                result[which].parts[out] = y_of(e, out, which);
                result[which].parts[p1] = add(&c0, &c1);
            }
        }
        Some(me) if me == p0 || me == p1 => {
            let mine: Vec<Vec<u64>> = xs
                .iter()
                .enumerate()
                .map(|(which, x)| {
                    if me == p0 {
                        send0(e, which, x)
                    } else {
                        send1(e, which, x)
                    }
                })
                .collect();
            let peer = if me == p0 { p1 } else { p0 };
            let got = from_bytes(&e.talk(peer, to_bytes(&mine.concat())), 2 * total);
            for which in 0..2 {
                result[which].parts[p1] =
                    add(&mine[which], &got[which * total..(which + 1) * total]);
                let k = if me == p0 { p0 } else { out };
                result[which].parts[k] = y_of(e, k, which);
            }
        }
        Some(_) => {
            for (which, r) in result.iter_mut().enumerate() {
                r.parts[p0] = y_of(e, p0, which);
                r.parts[out] = y_of(e, out, which);
            }
        }
    }
    result
}

/// Shuffle one block of columns of `records` (each with the same lanes).
/// `label` names the shuffle: every block of one shuffle must use the same
/// label (and so the same permutation) and a different `block`. The
/// values and their MACs go into `macs`; check them with
/// [`super::malicious::verify_macs`] after the last block, before using
/// the output.
pub fn shuffle_block(
    e: &mut Engine,
    macs: &mut Macs,
    records: &[Arith],
    label: &[u8],
    block: u64,
) -> Vec<Arith> {
    let n = records.len();
    if n == 0 {
        return Vec::new();
    }
    let lanes = records[0].lanes;
    assert!(
        records.iter().all(|r| r.lanes == lanes),
        "records of different lengths"
    );
    let auth = authenticate(e, macs, &Arith::concat(&records.iter().collect::<Vec<_>>()));
    let (mut v, mut m) = (auth.v, auth.m);
    for j in 0..3 {
        let [nv, nm] = step(e, j, [&v, &m], n, lanes, label, block);
        v = nv;
        m = nm;
    }
    macs.wires.push((v.clone(), m));
    (0..n).map(|k| v.slice(k * lanes, lanes)).collect()
}

#[cfg(test)]
mod tests {
    use super::super::malicious::{verify_macs, Abort};
    use super::*;
    use rand::Rng;

    fn records(n: usize, lanes: usize) -> (Vec<Vec<u64>>, Vec<Arith>) {
        let mut rng = rand::rngs::StdRng::seed_from_u64(5);
        let plain: Vec<Vec<u64>> = (0..n)
            .map(|_| (0..lanes).map(|_| rng.gen_range(0..1 << 16)).collect())
            .collect();
        let shared = plain.iter().map(|v| Arith::share(v, &mut rng)).collect();
        (plain, shared)
    }

    fn sorted(mut v: Vec<Vec<u64>>) -> Vec<Vec<u64>> {
        v.sort();
        v
    }

    #[test]
    fn the_same_records_in_another_order_and_every_cheat_is_caught() {
        let (plain, shared) = records(9, 40);
        let mut e = Engine::new([7; 32]);
        let mut macs = Macs::new(&mut e);
        // Two column blocks, as a large store would go.
        let left: Vec<Arith> = shared.iter().map(|r| r.slice(0, 25)).collect();
        let right: Vec<Arith> = shared.iter().map(|r| r.slice(25, 15)).collect();
        let a = shuffle_block(&mut e, &mut macs, &left, b"epoch 1", 0);
        let b = shuffle_block(&mut e, &mut macs, &right, b"epoch 1", 1);
        assert_eq!(verify_macs(&mut e, &mut macs, [8; 32]), Ok(()));
        let out: Vec<Vec<u64>> = a
            .iter()
            .zip(&b)
            .map(|(x, y)| [x.reveal(&mut e), y.reveal(&mut e)].concat())
            .collect();
        assert_eq!(
            sorted(out.clone()),
            sorted(plain.clone()),
            "the same records, block halves kept together"
        );
        assert_ne!(out, plain, "in another order");
        // Another epoch, another order.
        let mut macs = Macs::new(&mut e);
        let c = shuffle_block(&mut e, &mut macs, &shared, b"epoch 2", 0);
        let out2: Vec<Vec<u64>> = c.iter().map(|x| x.reveal(&mut e)).collect();
        assert_eq!(sorted(out2.clone()), sorted(plain.clone()));
        assert_ne!(out2, out);

        for step in 0..3 {
            for party in [step, (step + 1) % 3] {
                for swap in [true, false] {
                    let mut e = Engine::new([7; 32]);
                    let mut macs = Macs::new(&mut e);
                    e.tamper = Some(Tamper::Shuffle { party, step, swap });
                    let _ = shuffle_block(&mut e, &mut macs, &shared, b"epoch 1", 0);
                    e.tamper = None;
                    assert_eq!(
                        verify_macs(&mut e, &mut macs, [9; 32]),
                        Err(Abort::Mac),
                        "step {step} party {party} swap {swap}"
                    );
                }
            }
        }
    }
}

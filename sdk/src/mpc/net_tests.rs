//! Three operators in three threads, talking over channels: every result
//! must equal the simulation's, and each operator holds only its own shares.

use alloc::boxed::Box;
use alloc::vec::Vec;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::thread;

use super::malicious::Abort;
use super::rss::{add, greater, Bits, Engine, Int, Net, Tamper};

/// Unbounded channels: `send` never blocks.
pub struct ChannelNet {
    tx: [Option<Sender<Vec<u8>>>; 3],
    rx: [Option<Receiver<Vec<u8>>>; 3],
}

impl Net for ChannelNet {
    fn send(&mut self, to: usize, data: Vec<u8>) {
        self.tx[to].as_ref().unwrap().send(data).unwrap();
    }
    fn recv(&mut self, from: usize) -> Vec<u8> {
        self.rx[from].as_ref().unwrap().recv().unwrap()
    }
}

/// One `ChannelNet` per operator, fully connected.
pub fn mesh() -> Vec<ChannelNet> {
    let mut nets: Vec<ChannelNet> = (0..3)
        .map(|_| ChannelNet {
            tx: [None, None, None],
            rx: [None, None, None],
        })
        .collect();
    for a in 0..3 {
        for b in 0..3 {
            if a != b {
                let (t, r) = channel();
                nets[a].tx[b] = Some(t);
                nets[b].rx[a] = Some(r);
            }
        }
    }
    nets
}

/// What operator `me` receives of a value the phone shared: its two shares.
pub fn restrict(b: &Bits, me: usize) -> Bits {
    let mut out = b.clone();
    let other = (me + 2) % 3;
    out.parts[other].iter_mut().for_each(|w| *w = 0);
    out
}

fn restrict_int(x: &Int, me: usize) -> Int {
    Int {
        planes: x.planes.iter().map(|p| restrict(p, me)).collect(),
    }
}

/// Run `f` as each of the three operators, with the simulation's PRF keys.
fn run<T: Send + 'static>(
    seed: [u8; 32],
    f: impl Fn(&mut Engine, usize) -> T + Send + Sync + 'static,
) -> Vec<T> {
    let f = std::sync::Arc::new(f);
    let handles: Vec<_> = mesh()
        .into_iter()
        .enumerate()
        .map(|(me, net)| {
            let f = f.clone();
            thread::spawn(move || {
                let (own, next) = Engine::keys_for(seed, me);
                let mut e = Engine::party(me, own, next, Box::new(net));
                f(&mut e, me)
            })
        })
        .collect();
    handles.into_iter().map(|h| h.join().unwrap()).collect()
}

fn share_int(values: &[u64], width: usize, rng: &mut impl rand::RngCore) -> Int {
    Int {
        planes: (0..width)
            .map(|t| {
                Bits::share(
                    &values.iter().map(|v| v >> t & 1 == 1).collect::<Vec<_>>(),
                    rng,
                )
            })
            .collect(),
    }
}

#[test]
fn a_circuit_gives_the_same_result_on_three_operators() {
    use rand::{Rng, SeedableRng};
    let mut rng = rand::rngs::StdRng::seed_from_u64(50);
    let v: Vec<[u64; 3]> = (0..200)
        .map(|_| {
            [
                rng.gen_range(0..1000),
                rng.gen_range(0..1000),
                rng.gen_range(0..2000),
            ]
        })
        .collect();
    let col = |k: usize| v.iter().map(|x| x[k]).collect::<Vec<_>>();
    let (a, b, c) = (
        share_int(&col(0), 12, &mut rng),
        share_int(&col(1), 12, &mut rng),
        share_int(&col(2), 12, &mut rng),
    );
    let want: Vec<bool> = v.iter().map(|x| x[0] + x[1] > x[2]).collect();
    let sums: Vec<u64> = v.iter().map(|x| x[0] + x[1]).collect();

    let (a2, b2, c2) = (a.clone(), b.clone(), c.clone());
    let out = run([51; 32], move |e, me| {
        let (a, b, c) = (
            restrict_int(&a2, me),
            restrict_int(&b2, me),
            restrict_int(&c2, me),
        );
        let s = add(e, &a, &b, 12, false, false);
        let g = greater(e, &s, &c, 12);
        (s.reveal(e), g.reveal(e), e.and_gates, e.rounds)
    });
    for (me, (s, g, gates, rounds)) in out.iter().enumerate() {
        assert_eq!(s, &sums, "operator {me}: sums");
        assert_eq!(g, &want, "operator {me}: comparison");
        assert!(*gates > 0 && *rounds > 0);
    }
    // The simulation does the same work.
    let mut sim = Engine::new([51; 32]);
    let s = add(&mut sim, &a, &b, 12, false, false);
    let _ = greater(&mut sim, &s, &c, 12);
    assert_eq!(out[0].2, sim.and_gates);
}

#[test]
fn verification_passes_honestly_and_catches_a_cheating_operator() {
    use super::malicious::{verify_then_open, Abort};
    use rand::{Rng, SeedableRng};
    let mut rng = rand::rngs::StdRng::seed_from_u64(52);
    let v: Vec<u64> = (0..150).map(|_| rng.gen_range(0..4000)).collect();
    let w: Vec<u64> = (0..150).map(|_| rng.gen_range(0..4000)).collect();
    let (a, b) = (share_int(&v, 13, &mut rng), share_int(&w, 13, &mut rng));
    let want: Vec<bool> = v.iter().zip(&w).map(|(x, y)| x > y).collect();
    for cheat in [
        None,
        Some(Tamper::FlipAnd {
            party: 2,
            call: 2,
            lane: 9,
        }),
        Some(Tamper::BadOpen {
            party: 0,
            open: 3,
            lane: 0,
        }),
        Some(Tamper::BadProof { party: 1, round: 2 }),
    ] {
        let (a2, b2) = (a.clone(), b.clone());
        let out = run([53; 32], move |e, me| {
            e.log = Some(Vec::new());
            e.tamper = cheat;
            let g = greater(e, &restrict_int(&a2, me), &restrict_int(&b2, me), 13);
            verify_then_open(e, [54; 32], &g)
        });
        match cheat {
            None => assert!(
                out.iter().all(|r| r.as_ref() == Ok(&want)),
                "honest: {:?}",
                out.iter().map(|r| r.is_ok()).collect::<Vec<_>>()
            ),
            Some(Tamper::FlipAnd { .. }) => assert!(
                out.iter().all(|r| *r == Err(Abort::Gate)),
                "flipped gate: {out:?}"
            ),
            Some(Tamper::BadOpen { .. }) => {
                // The operators that received the bad share see different
                // views; every operator aborts.
                assert!(out.iter().all(|r| r.is_err()), "bad opening: {out:?}")
            }
            Some(Tamper::BadProof { .. }) => assert!(
                out.iter().all(|r| *r == Err(Abort::Gate)),
                "bad proof: {out:?}"
            ),
            Some(Tamper::RingAdd { .. }) | Some(Tamper::Shuffle { .. }) => {
                unreachable!("not used here")
            }
        }
    }
}

#[test]
fn key_generation_and_a_record_on_three_operators() {
    use super::cipher::{decrypt_into_shares as body_into_shares, record_keystream};
    use super::custody::{cipher_key, decrypt_into_shares, dkg};
    use crate::cipher::RecordCipher;
    use crate::lattice::capsule;
    use rand::{Rng, SeedableRng};
    use std::sync::mpsc;

    // Phase 1: the committee generates its key; each operator publishes b.
    let (pk_tx, pk_rx) = mpsc::channel();
    let (rec_tx, rec_rx) = mpsc::channel::<(Vec<u8>, [u8; 12], Vec<u8>)>();
    let rec_rx = std::sync::Arc::new(std::sync::Mutex::new(Some(rec_rx)));
    let rec_tx = std::sync::Arc::new(std::sync::Mutex::new(Some(rec_tx)));
    let pk_tx = std::sync::Arc::new(std::sync::Mutex::new(pk_tx));
    let cipher = RecordCipher::RECORDS;
    let template: Vec<u8> = {
        let mut r = rand::rngs::StdRng::seed_from_u64(64);
        (0..200).map(|_| r.gen()).collect()
    };
    let expected = template.clone();

    // A "phone" thread waits for the public key and posts a record.
    let phone = {
        let rec_tx = rec_tx.lock().unwrap().take().unwrap();
        let cipher = cipher.clone();
        thread::spawn(move || {
            let pk: capsule::PublicKey = pk_rx.recv().unwrap();
            let mut rng = rand::rngs::StdRng::seed_from_u64(65);
            let nonce: [u8; 12] = rng.gen();
            let (key, ct) = capsule::seal(&pk, &mut rng);
            let capsule = ct.to_bytes();
            let body = cipher.ctr(&key, &nonce, &template);
            // Every operator reads the same public record.
            for _ in 0..3 {
                rec_tx.send((capsule.clone(), nonce, body.clone())).unwrap();
            }
        })
    };
    let out = run([60; 32], move |e, me| {
        let (pk, sk) = dkg(e, &[66; 32], [67; 32]).unwrap();
        if me == 0 {
            pk_tx.lock().unwrap().send(pk.clone()).unwrap();
        }
        let (capsule, nonce, body) = {
            let guard = rec_rx.lock().unwrap();
            guard.as_ref().unwrap().recv().unwrap()
        };
        let ct = capsule::Ciphertext::from_bytes(&capsule).unwrap();
        let key_bits = decrypt_into_shares(e, &sk, &ct);
        let ks = record_keystream(
            e,
            &cipher,
            &cipher_key(&key_bits),
            &nonce,
            body.len().div_ceil(16),
        );
        let shared = body_into_shares(&ks, &body);
        let bytes: Vec<u8> = shared
            .reveal(e)
            .chunks(8)
            .map(|c| c.iter().enumerate().map(|(j, &x)| (x as u8) << j).sum())
            .collect();
        // No operator ever held all three shares of the secret.
        let blind = sk.s.parts[(me + 2) % 3].iter().all(|&c| c == 0);
        (pk, bytes, blind, e.sent_bits)
    });
    phone.join().unwrap();
    for (me, (pk, bytes, blind, _)) in out.iter().enumerate() {
        assert_eq!(pk, &out[0].0, "operator {me} agrees on the public key");
        assert_eq!(bytes, &expected, "operator {me} opens the template");
        assert!(
            blind,
            "operator {me} holds only two of the three secret parts"
        );
    }
}

#[test]
fn the_ring_layer_on_three_operators() {
    use super::arith::{dot, from_bits, to_int, Arith};
    use rand::{Rng, SeedableRng};
    let mut rng = rand::rngs::StdRng::seed_from_u64(31);
    let (n, terms) = (40usize, 25usize);
    let xv: Vec<Vec<u64>> = (0..terms)
        .map(|_| (0..n).map(|_| rng.gen_range(0..500)).collect())
        .collect();
    let yv: Vec<Vec<u64>> = (0..terms)
        .map(|_| (0..n).map(|_| rng.gen_range(0..500)).collect())
        .collect();
    let x: Vec<Arith> = xv.iter().map(|v| Arith::share(v, &mut rng)).collect();
    let y: Vec<Arith> = yv.iter().map(|v| Arith::share(v, &mut rng)).collect();
    let bv: Vec<bool> = (0..130).map(|_| rng.gen()).collect();
    let b = Bits::share(&bv, &mut rng);
    let mine = |a: &Arith, me: usize| {
        let mut out = a.clone();
        out.parts[(me + 2) % 3].iter_mut().for_each(|v| *v = 0);
        out
    };
    let want_dot: Vec<u64> = (0..n)
        .map(|l| (0..terms).map(|t| xv[t][l] * yv[t][l]).sum())
        .collect();
    // dot − 300000 can be negative: its low 21 bits and sign come back as bits.
    let results = run([32; 32], move |e, me| {
        let (xm, ym): (Vec<Arith>, Vec<Arith>) = x
            .iter()
            .zip(&y)
            .map(|(a, c)| (mine(a, me), mine(c, me)))
            .unzip();
        let d = dot(e, &xm, &ym);
        let opened = d.reveal(e);
        let ring_bits = from_bits(e, &[&restrict(&b, me)]).pop().unwrap().reveal(e);
        let low = to_int(e, &d.add_const(300_000u64.wrapping_neg()), 21).reveal(e);
        (opened, ring_bits, low)
    });
    for (opened, ring_bits, low) in results {
        assert_eq!(opened, want_dot);
        assert_eq!(ring_bits, bv.iter().map(|&v| v as u64).collect::<Vec<_>>());
        let want_low: Vec<u64> = want_dot
            .iter()
            .map(|v| v.wrapping_sub(300_000) & ((1 << 21) - 1))
            .collect();
        assert_eq!(low, want_low);
    }
}

#[test]
fn ring_macs_on_three_operators() {
    use super::arith::{auth_dot, auth_from_bits, Macs};
    use super::malicious::verify_macs;
    use rand::{Rng, SeedableRng};
    let mut rng = rand::rngs::StdRng::seed_from_u64(71);
    let bits: Vec<Vec<bool>> = (0..20)
        .map(|_| (0..16).map(|_| rng.gen()).collect())
        .collect();
    let shared: Vec<Bits> = bits.iter().map(|b| Bits::share(b, &mut rng)).collect();
    let want: Vec<u64> = (0..16)
        .map(|l| (0..10).filter(|&t| bits[t][l] && bits[10 + t][l]).count() as u64)
        .collect();
    for cheat in [
        None,
        Some(Tamper::RingAdd {
            party: 1,
            call: 5,
            lane: 2,
            delta: 1,
        }),
    ] {
        let (shared, want) = (shared.clone(), want.clone());
        let out = run([72; 32], move |e, me| {
            let mut macs = Macs::new(e);
            e.tamper = cheat;
            let mine: Vec<Bits> = shared.iter().map(|b| restrict(b, me)).collect();
            let ring = auth_from_bits(e, &mut macs, &mine.iter().collect::<Vec<_>>());
            let d = auth_dot(e, &mut macs, &ring[..10], &ring[10..]);
            e.tamper = None;
            let ok = verify_macs(e, &mut macs, [73; 32]);
            (ok, d.v.reveal(e))
        });
        for (ok, v) in out {
            match cheat {
                None => assert_eq!((ok, v), (Ok(()), want.clone())),
                Some(_) => assert_eq!(ok, Err(Abort::Mac)),
            }
        }
    }
}

#[test]
fn a_stored_share_altered_by_one_holder_is_caught() {
    // Stored shares carry no MACs; they enter products only as second
    // operands, whose MACs come from the (authenticated) first operand.
    use super::arith::{auth_dot, auth_from_bits, stored, Arith, Macs};
    use super::malicious::verify_macs;
    use rand::{Rng, SeedableRng};
    let mut rng = rand::rngs::StdRng::seed_from_u64(91);
    let yv: Vec<Vec<u64>> = (0..6)
        .map(|_| (0..8).map(|_| rng.gen_range(0..2)).collect())
        .collect();
    let kept: Vec<Arith> = yv.iter().map(|v| Arith::share(v, &mut rng)).collect();
    let xb: Vec<Vec<bool>> = (0..6)
        .map(|_| (0..8).map(|_| rng.gen()).collect())
        .collect();
    let fresh: Vec<Bits> = xb.iter().map(|b| Bits::share(b, &mut rng)).collect();
    let want: Vec<u64> = (0..8)
        .map(|l| (0..6).map(|t| xb[t][l] as u64 * yv[t][l]).sum())
        .collect();
    for (alter, slot) in [(false, 0), (true, 1), (true, 2)] {
        let (kept, fresh, want) = (kept.clone(), fresh.clone(), want.clone());
        let out = run([92; 32], move |e, me| {
            let mut macs = Macs::new(e);
            let x = auth_from_bits(
                e,
                &mut macs,
                &fresh
                    .iter()
                    .map(|b| restrict(b, me))
                    .collect::<Vec<_>>()
                    .iter()
                    .collect::<Vec<_>>(),
            );
            let mut mine: Vec<Arith> = kept
                .iter()
                .map(|a| {
                    let mut b = a.clone();
                    b.parts[(me + 2) % 3].iter_mut().for_each(|v| *v = 0);
                    b
                })
                .collect();
            // Operator 1 holds shares 1 and 2; it changes its copy of one
            // (its partner on that share keeps the true one).
            if alter && me == 1 {
                mine[3].parts[slot][5] = mine[3].parts[slot][5].wrapping_add(1);
            }
            let y: Vec<_> = mine.iter().map(stored).collect();
            let d = auth_dot(e, &mut macs, &x, &y);
            let ok = verify_macs(e, &mut macs, [93; 32]);
            (ok, d.v.reveal(e))
        });
        for (ok, v) in out {
            if alter {
                assert!(
                    matches!(ok, Err(Abort::Mac) | Err(Abort::Views)),
                    "slot {slot}: {ok:?}"
                );
            } else {
                assert_eq!((ok, v), (Ok(()), want.clone()));
            }
        }
    }
}

#[test]
fn a_shuffle_on_three_operators() {
    use super::arith::{Arith, Macs};
    use super::malicious::verify_macs;
    use super::shuffle::shuffle_block;
    use rand::{Rng, SeedableRng};
    let mut rng = rand::rngs::StdRng::seed_from_u64(101);
    let plain: Vec<Vec<u64>> = (0..12)
        .map(|_| (0..30).map(|_| rng.gen_range(0..1 << 16)).collect())
        .collect();
    let shared: Vec<Arith> = plain.iter().map(|v| Arith::share(v, &mut rng)).collect();
    let mut want = plain.clone();
    want.sort();
    for cheat in [
        None,
        Some(Tamper::Shuffle {
            party: 2,
            step: 1,
            swap: true,
        }),
        Some(Tamper::Shuffle {
            party: 0,
            step: 2,
            swap: false,
        }),
    ] {
        let shared = shared.clone();
        let out = run([102; 32], move |e, me| {
            let mine: Vec<Arith> = shared
                .iter()
                .map(|a| {
                    let mut b = a.clone();
                    b.parts[(me + 2) % 3].iter_mut().for_each(|v| *v = 0);
                    b
                })
                .collect();
            let mut macs = Macs::new(e);
            e.tamper = cheat;
            let s = shuffle_block(e, &mut macs, &mine, b"net epoch", 0);
            e.tamper = None;
            let ok = verify_macs(e, &mut macs, [103; 32]);
            let opened: Vec<Vec<u64>> = s.iter().map(|r| r.reveal(e)).collect();
            (ok, opened)
        });
        let first = out[0].1.clone();
        for (ok, opened) in out {
            match cheat {
                None => {
                    assert_eq!(ok, Ok(()));
                    assert_eq!(opened, first, "every operator sees the same order");
                    let mut s = opened.clone();
                    s.sort();
                    assert_eq!(s, want);
                    assert_ne!(opened, plain);
                }
                Some(_) => assert!(
                    matches!(ok, Err(Abort::Mac) | Err(Abort::Views)),
                    "{cheat:?}: {ok:?}"
                ),
            }
        }
    }
}

#[test]
fn forked_groups_run_concurrently_on_their_own_channels() {
    use rand::{Rng, SeedableRng};
    let mut rng = rand::rngs::StdRng::seed_from_u64(121);
    let groups = 3usize;
    let data: Vec<(Vec<u64>, Vec<u64>)> = (0..groups)
        .map(|_| {
            (
                (0..50).map(|_| rng.gen_range(0..4000)).collect(),
                (0..50).map(|_| rng.gen_range(0..4000)).collect(),
            )
        })
        .collect();
    let shared: Vec<(Int, Int)> = data
        .iter()
        .map(|(a, b)| (share_int(a, 13, &mut rng), share_int(b, 13, &mut rng)))
        .collect();
    // One mesh per group, handed to each operator.
    let mut meshes: Vec<Vec<ChannelNet>> = (0..groups).map(|_| mesh()).collect();
    let mut per_op: Vec<Vec<ChannelNet>> = (0..3).map(|_| Vec::new()).collect();
    for m in meshes.iter_mut() {
        for (op, net) in m.drain(..).enumerate() {
            per_op[op].push(net);
        }
    }
    let per_op = std::sync::Mutex::new(per_op);
    let shared = std::sync::Arc::new(shared);
    let out = run([122; 32], move |e, me| {
        let nets: Vec<ChannelNet> = std::mem::take(&mut per_op.lock().unwrap()[me]);
        let mut forks: Vec<Engine> = nets
            .into_iter()
            .enumerate()
            .map(|(g, n)| e.fork(g as u64, Some(Box::new(n))))
            .collect();
        let shared = shared.clone();
        std::thread::scope(|s| {
            let hs: Vec<_> = forks
                .iter_mut()
                .enumerate()
                .map(|(g, f)| {
                    let shared = shared.clone();
                    s.spawn(move || {
                        f.log = Some(Vec::new());
                        let (a, b) = &shared[g];
                        let r = greater(f, &restrict_int(a, me), &restrict_int(b, me), 13);
                        super::malicious::verify_then_open(f, [123; 32], &r)
                    })
                })
                .collect();
            hs.into_iter()
                .map(|h| h.join().unwrap())
                .collect::<Vec<_>>()
        })
    });
    for per in out {
        for (g, r) in per.into_iter().enumerate() {
            let want: Vec<bool> = data[g]
                .0
                .iter()
                .zip(&data[g].1)
                .map(|(a, b)| a > b)
                .collect();
            assert_eq!(r, Ok(want), "group {g}");
        }
    }
}

#[test]
fn an_altered_copy_of_an_authenticated_stored_value_is_caught_keeping_the_key() {
    use super::arith::{authenticate, Arith, Macs};
    use super::malicious::check_macs;
    use rand::{Rng, SeedableRng};
    let mut rng = rand::rngs::StdRng::seed_from_u64(131);
    let tags = Arith::share(
        &(0..96).map(|_| rng.gen_range(0..2)).collect::<Vec<u64>>(),
        &mut rng,
    );
    for alter in [None, Some(1usize), Some(2)] {
        let tags = tags.clone();
        let out = run([132; 32], move |e, me| {
            let mut macs = Macs::new(e);
            let mut mine = tags.clone();
            mine.parts[(me + 2) % 3].iter_mut().for_each(|v| *v = 0);
            if let (Some(slot), 1) = (alter, me) {
                mine.parts[slot][40] ^= 1;
            }
            let _ = authenticate(e, &mut macs, &mine);
            check_macs(e, &mut macs, [133; 32])
        });
        for r in out {
            match alter {
                None => assert_eq!(r, Ok(())),
                Some(slot) => assert!(
                    matches!(r, Err(Abort::Mac) | Err(Abort::Views)),
                    "slot {slot}: {r:?}"
                ),
            }
        }
    }
}

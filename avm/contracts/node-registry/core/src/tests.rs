use super::*;
use hus_hybrid_sig::Signer as SigningKey;
use sha2::Digest;

struct Host;
impl Env for Host {
    fn ed25519_verify(&self, key: &[u8; 32], sig: &[u8; 64], msg: &[u8]) -> bool {
        ed25519_dalek::VerifyingKey::from_bytes(key)
            .and_then(|k| k.verify_strict(msg, &ed25519_dalek::Signature::from_bytes(sig)))
            .is_ok()
    }
    fn sha256(&self, data: &[u8]) -> [u8; 32] {
        sha2::Sha256::digest(data).into()
    }
}

const ME: Address = [3u8; 64];
const T0: u32 = 1_800_000_000;

fn params() -> Params {
    Params {
        currency: 0,
        min_stake: 1_000,
        nonreveal_penalty: 100,
        epoch_seconds: 100,
        commit_seconds: 40,
        reveal_seconds: 40,
        committee_size: 3,
        threshold: 2,
        unbonding_epochs: 2,
    }
}

fn fresh() -> Vec<u8> {
    init(&[1; 32], &params().encode(&[7; 32]), T0).unwrap()
}

fn account(i: u8) -> Address {
    let mut a = [0u8; 64];
    a[0] = 0xA0;
    a[63] = i;
    a
}

fn key(i: u8) -> SigningKey {
    SigningKey::from_secret(&[0x40 + i; 32])
}

fn call(from: Option<u8>, value: u128, t: u32) -> Call {
    Call {
        caller: from.map(account),
        value,
        block_time: t,
        block_rand: [9; 32],
    }
}

fn join_body(i: u8) -> Vec<u8> {
    let mut b = key(i).public().to_vec();
    b.extend([0x50 + i; 32]);
    b
}

/// Registry with `n` nodes, node i staking `stakes[i]`.
fn with_nodes(stakes: &[u128]) -> Vec<u8> {
    let mut s = fresh();
    for (i, &stake) in stakes.iter().enumerate() {
        s = join(&s, &join_body(i as u8), &call(Some(i as u8), stake, T0 + 1))
            .unwrap()
            .apply(&s);
    }
    s
}

/// Commit and reveal for every node in `who`, then advance.
fn run_epoch(mut s: Vec<u8>, who: &[u8], reveal_too: &[u8], t_start: u32) -> Vec<u8> {
    let (epoch, _, _) = committee(&s).unwrap();
    for &i in who {
        let c = commitment(&Host, &ME, epoch, i as u32, &[i; 32]);
        s = commit(&s, &c, &call(Some(i), 0, t_start + 5))
            .unwrap()
            .apply(&s);
    }
    for &i in reveal_too {
        s = reveal(&s, &ME, &[i; 32], &call(Some(i), 0, t_start + 45), &Host)
            .unwrap()
            .apply(&s);
    }
    advance(&s, &call(None, 0, t_start + 100), &Host)
        .unwrap()
        .apply(&s)
}

#[test]
fn joining_needs_an_account_a_stake_and_fresh_keys() {
    let s = fresh();
    assert_eq!(
        join(&s, &join_body(0), &call(None, 5_000, T0)),
        Err(Error::NotInternal)
    );
    assert_eq!(
        join(&s, &join_body(0), &call(Some(0), 999, T0)),
        Err(Error::StakeTooLow)
    );
    let s = join(&s, &join_body(0), &call(Some(0), 1_000, T0))
        .unwrap()
        .apply(&s);
    assert_eq!(
        join(&s, &join_body(1), &call(Some(0), 1_000, T0)),
        Err(Error::AlreadyJoined)
    );
    assert_eq!(
        join(&s, &join_body(0), &call(Some(1), 1_000, T0)),
        Err(Error::KeyInUse)
    );
    assert_eq!(node_info(&s, 0), Ok((Status::Active as u8, 1_000, 0)));
    let s = top_up(&s, &call(Some(0), 500, T0)).unwrap().apply(&s);
    assert_eq!(node_info(&s, 0).unwrap().1, 1_500);
}

#[test]
fn commit_and_reveal_keep_to_their_windows() {
    let s = with_nodes(&[1_000, 1_000]);
    let c = commitment(&Host, &ME, 0, 0, &[5; 32]);
    assert_eq!(
        commit(&s, &c, &call(Some(0), 0, T0 + 50)),
        Err(Error::WrongPhase),
        "reveal window"
    );
    let s = commit(&s, &c, &call(Some(0), 0, T0 + 10))
        .unwrap()
        .apply(&s);
    assert_eq!(
        reveal(&s, &ME, &[5; 32], &call(Some(0), 0, T0 + 10), &Host),
        Err(Error::WrongPhase),
        "still committing"
    );
    assert_eq!(
        reveal(&s, &ME, &[6; 32], &call(Some(0), 0, T0 + 50), &Host),
        Err(Error::BadReveal)
    );
    assert_eq!(
        reveal(&s, &ME, &[5; 32], &call(Some(1), 0, T0 + 50), &Host),
        Err(Error::WrongPhase),
        "node 1 never committed"
    );
    let s = reveal(&s, &ME, &[5; 32], &call(Some(0), 0, T0 + 50), &Host)
        .unwrap()
        .apply(&s);
    assert_eq!(
        advance(&s, &call(None, 0, T0 + 99), &Host),
        Err(Error::TooEarly)
    );
    assert!(advance(&s, &call(None, 0, T0 + 100), &Host).is_ok());
}

#[test]
fn committees_are_drawn_by_stake_and_change_with_the_reveals() {
    // Node 0 holds most of the stake: it is in almost every committee.
    let s = with_nodes(&[20_000, 1_000, 1_000, 1_000, 1_000, 1_000]);
    let mut counts = [0u32; 6];
    let mut seeds = Vec::new();
    for k in 0..40u8 {
        let mut x = s.clone();
        let c = commitment(&Host, &ME, 0, 1, &[k; 32]);
        x = commit(&x, &c, &call(Some(1), 0, T0 + 5)).unwrap().apply(&x);
        x = reveal(&x, &ME, &[k; 32], &call(Some(1), 0, T0 + 45), &Host)
            .unwrap()
            .apply(&x);
        x = advance(&x, &call(None, 0, T0 + 100), &Host)
            .unwrap()
            .apply(&x);
        let (epoch, t, members) = committee(&x).unwrap();
        assert_eq!((epoch, t, members.len()), (1, 2, 3));
        let mut ids: Vec<u32> = members.iter().map(|m| m.0).collect();
        ids.dedup();
        assert_eq!(ids.len(), 3, "distinct members");
        for m in &members {
            counts[m.0 as usize] += 1;
        }
        seeds.push(pool(&x).unwrap().2);
    }
    assert!(counts[0] >= 38, "heavy node picked {} of 40", counts[0]);
    seeds.sort();
    seeds.dedup();
    assert_eq!(seeds.len(), 40, "each reveal gives another seed");
}

#[test]
fn a_withheld_reveal_costs_stake_and_fees_go_to_the_committee() {
    let s = with_nodes(&[1_000, 1_000, 1_000]);
    let s = run_epoch(s, &[], &[], T0); // epoch 0 -> 1: first committee (all three)
    let s = pay_fee(&s, &call(Some(9), 3_000, T0 + 110))
        .unwrap()
        .apply(&s);
    // Node 2 commits but withholds its reveal.
    let s = run_epoch(s, &[0, 1, 2], &[0, 1], T0 + 100);
    assert_eq!(node_info(&s, 2).unwrap().1, 900, "penalty");
    for i in 0..3 {
        assert_eq!(
            node_info(&s, i).unwrap().2,
            1_000,
            "equal share of the 3,000 fees"
        );
    }
    assert_eq!(
        pool(&s).unwrap().0,
        100,
        "the penalty waits in the pool for the next epoch"
    );
}

#[test]
fn leaving_unbonds_then_withdraws_everything_once() {
    let s = with_nodes(&[1_000, 1_000, 1_000]);
    let s = run_epoch(s, &[], &[], T0);
    let s = pay_fee(&s, &call(Some(9), 300, T0 + 110))
        .unwrap()
        .apply(&s);
    let s = run_epoch(s, &[], &[], T0 + 100); // rewards 100 each
    let s = leave(&s, &call(Some(1), 0, T0 + 210)).unwrap().apply(&s); // epoch 2, exits at 4
                                                                       // Rewards can be taken now; the stake not yet.
    let u = withdraw(&s, &7u64.to_le_bytes(), &call(Some(1), 0, T0 + 210)).unwrap();
    assert_eq!(
        u.transfer,
        Some(Transfer {
            to: account(1),
            method_id: 7,
            currency: 0,
            amount: 100
        })
    );
    let s = u.apply(&s);
    assert_eq!(
        withdraw(&s, &7u64.to_le_bytes(), &call(Some(1), 0, T0 + 210)),
        Err(Error::NothingToWithdraw)
    );
    let s = run_epoch(s, &[], &[], T0 + 200);
    let s = run_epoch(s, &[], &[], T0 + 300); // epoch 4
                                              // Only two active nodes are left: no full draw, so the committee (with
                                              // node 1, still holding shares) stays, and so does its stake.
    let (_, _, members) = committee(&s).unwrap();
    assert!(members.iter().any(|m| m.0 == 1));
    assert_eq!(
        withdraw(&s, &7u64.to_le_bytes(), &call(Some(1), 0, T0 + 410)),
        Err(Error::NothingToWithdraw),
        "bonded while a holder"
    );
    let s = join(&s, &join_body(3), &call(Some(3), 1_000, T0 + 401))
        .unwrap()
        .apply(&s);
    let s = run_epoch(s, &[], &[], T0 + 400); // epoch 5: a full committee without node 1
    let (_, _, members) = committee(&s).unwrap();
    assert!(
        members.iter().all(|m| m.0 != 1),
        "an exiting node isn't selected"
    );
    let u = withdraw(&s, &7u64.to_le_bytes(), &call(Some(1), 0, T0 + 510)).unwrap();
    assert_eq!(u.transfer.as_ref().unwrap().amount, 1_000);
    let s = u.apply(&s);
    assert_eq!(node_info(&s, 1).unwrap().0, Status::Exited as u8);
    assert_eq!(
        withdraw(&s, &7u64.to_le_bytes(), &call(Some(1), 0, T0 + 510)),
        Err(Error::NotANode)
    );
}

#[test]
fn double_signing_one_slot_is_slashed() {
    let s = with_nodes(&[1_000, 2_000, 1_000]);
    let s = run_epoch(s, &[], &[], T0);
    let registry = [0x52u8; 64];
    let ev = |node: u32, signer: &SigningKey, idb: [u8; 32]| {
        let mut b = node.to_le_bytes().to_vec();
        b.extend_from_slice(&registry);
        b.extend(5u32.to_le_bytes());
        for (id, rec) in [([1u8; 32], [2u8; 32]), (idb, [3u8; 32])] {
            b.extend_from_slice(&id);
            b.extend_from_slice(&rec);
            b.extend(signer.sign(&enroll_message(&registry, 5, &id, &rec)));
        }
        b
    };
    assert_eq!(
        slash(&s, &ev(1, &key(0), [4; 32]), &Host),
        Err(Error::BadEvidence),
        "signed by someone else"
    );
    let mut same = ev(1, &key(1), [1; 32]);
    let second = 72 + 64 + SIG;
    same[second + 32..second + 64].copy_from_slice(&[2u8; 32]);
    assert_eq!(
        slash(&s, &same, &Host),
        Err(Error::BadEvidence),
        "the same enrolment twice is no evidence"
    );
    let s = slash(&s, &ev(1, &key(1), [4; 32]), &Host)
        .unwrap()
        .apply(&s);
    assert_eq!(node_info(&s, 1).unwrap(), (Status::Slashed as u8, 0, 0));
    let (fees, burned, _) = pool(&s).unwrap();
    assert_eq!(
        (fees, burned),
        (1_000, 1_000),
        "half to the pool, half burned"
    );
    assert!(
        committee(&s).unwrap().2.iter().all(|m| m.0 != 1),
        "out of the committee at once"
    );
    assert_eq!(
        slash(&s, &ev(1, &key(1), [4; 32]), &Host),
        Err(Error::BadEvidence),
        "only once"
    );
    assert_eq!(shortfall(&s).unwrap(), 1);
    let s = run_epoch(s, &[], &[], T0 + 100);
    let (_, _, members) = committee(&s).unwrap();
    assert!(members.iter().all(|m| m.0 != 1), "never selected again");
    assert_eq!(members.len(), 2, "no shrinking draw: the holders stay");
    assert_eq!(shortfall(&s).unwrap(), 1);
    // A new node makes a full committee possible again.
    let s = join(&s, &join_body(3), &call(Some(3), 1_000, T0 + 201))
        .unwrap()
        .apply(&s);
    let s = run_epoch(s, &[], &[], T0 + 200);
    assert_eq!(committee(&s).unwrap().2.len(), 3);
    assert_eq!(shortfall(&s).unwrap(), 0);
}

#[test]
fn too_few_nodes_never_elect_a_committee_below_its_size() {
    // One eligible node used to become a committee of one with a
    // threshold of two.
    let s = with_nodes(&[1_000]);
    let s = run_epoch(s, &[], &[], T0);
    let (_, t, members) = committee(&s).unwrap();
    assert_eq!(
        (t, members.len()),
        (2, 0),
        "nothing drawn from one eligible node"
    );
    assert_eq!(shortfall(&s).unwrap(), 3);
}

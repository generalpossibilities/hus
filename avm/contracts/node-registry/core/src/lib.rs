//! NotJustDex node registry: stakes, epochs, committee selection, rewards and
//! slashing for the HUS custody duty. Independent of the AVM SDK, tested
//! natively. See `docs/decentralised-custody.md`, sections 5 and 7.
//!
//! - **Join** by sending a stake (in the registry's stake currency) from the
//!   node's own AVM account, with its signing and transport keys. One node per
//!   account.
//! - **Each epoch** active nodes **commit** to a random value in the commit
//!   window and **reveal** it in the reveal window. After the epoch anyone may
//!   **advance**: the next seed hashes the current seed, the block's random
//!   value and every reveal; a node that committed and didn't reveal loses
//!   `nonreveal_penalty` (so withholding a reveal to bias the seed costs
//!   stake); the epoch's fees go to its committee in equal shares; and the
//!   next committee is drawn from active nodes, weighted by stake, without
//!   replacement.
//! - **Leave** starts unbonding; **withdraw** pays out rewards, and the stake
//!   once unbonding is over.
//! - **Slash**: anyone may submit two different enrolments a node signed for
//!   the same registry slot (HUS registry message format). Its stake goes
//!   half to the fee pool, half is burned; it can never be selected again.
//!
//! A node's signing key is hybrid (`hus-hybrid-sig`): Ed25519 and
//! SLH-DSA-SHA2-128s (64 bytes), the key the HUS registries list for it;
//! slashing evidence must carry both halves of each signature.
//!
//! The seed is only as unbiasable as its inputs: the block producer chooses
//! `block_rand`, and the last revealer can withhold (at the penalty's cost).
//! A threshold BLS beacon from the committee itself is the planned upgrade.

#![cfg_attr(not(test), no_std)]
extern crate alloc;

use alloc::vec::Vec;

pub const MAGIC: [u8; 4] = *b"HUSN";
/// 2: hybrid (Ed25519 + SLH-DSA) signing keys; 1 was Ed25519 alone.
pub const VERSION: u8 = 2;
pub const MAX_COMMITTEE: usize = 32;
pub const DOMAIN: &[u8] = b"NJD-NODE-REGISTRY-v1";
/// The HUS registry's committee message domain (`registry/core`).
pub const REGISTRY_DOMAIN: &[u8] = b"HUS-REGISTRY-v1";

pub type Address = [u8; 64];

// Header layout.
const O_MAGIC: usize = 32;
const O_VERSION: usize = 36;
const O_SIZE: usize = 37;
const O_T: usize = 38;
const O_UNBOND: usize = 39;
const O_CURRENCY: usize = 40;
const O_EPOCH_SECS: usize = 44;
const O_COMMIT_SECS: usize = 48;
const O_REVEAL_SECS: usize = 52;
const O_MIN_STAKE: usize = 56;
const O_PENALTY: usize = 72;
const O_EPOCH: usize = 88;
const O_START: usize = 96;
const O_NODES: usize = 100;
const O_MEMBERS: usize = 104;
const O_POOL: usize = 108;
const O_BURNED: usize = 124;
const O_SEED: usize = 140;
const O_COMMITTEE: usize = 172;
pub const HEADER_LEN: usize = O_COMMITTEE + 4 * MAX_COMMITTEE;

// Node record layout.
const N_OWNER: usize = 0;
const N_SIGN: usize = 64;
const N_TRANSPORT: usize = N_SIGN + KEY;
const N_STAKE: usize = N_TRANSPORT + 32;
const N_REWARDS: usize = N_STAKE + 16;
const N_STATUS: usize = N_REWARDS + 16;
const N_EXIT: usize = N_STATUS + 1;
const N_COMMIT_EPOCH: usize = N_EXIT + 8;
const N_REVEALED: usize = N_COMMIT_EPOCH + 8;
const N_COMMIT: usize = N_REVEALED + 1;
const N_REVEAL: usize = N_COMMIT + 32;
pub const NODE_LEN: usize = N_REVEAL + 32;

pub use hus_hybrid_sig::{KEY, SIG};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Active = 1,
    Exiting = 2,
    Slashed = 3,
    Exited = 4,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidInput,
    BadState,
    /// The call must come from a node's own account (an internal message).
    NotInternal,
    StakeTooLow,
    AlreadyJoined,
    KeyInUse,
    NotANode,
    NotActive,
    WrongPhase,
    BadReveal,
    TooEarly,
    NothingToWithdraw,
    BadEvidence,
}

pub trait Env {
    fn ed25519_verify(&self, key: &[u8; 32], sig: &[u8; 64], msg: &[u8]) -> bool;
    /// The SLH-DSA half of a hybrid signature, hashing with `sha256`.
    fn pq_verify(&self, key: &[u8; 32], sig: &[u8], msg: &[u8]) -> bool {
        hus_hybrid_sig::verify_pq_with(key, sig, msg, |d| self.sha256(d))
    }
    fn sha256(&self, data: &[u8]) -> [u8; 32];
}

/// What the runtime says about the call.
#[derive(Debug, Clone, Copy)]
pub struct Call {
    /// The calling account, for internal messages.
    pub caller: Option<Address>,
    /// Value received in the stake currency.
    pub value: u128,
    pub block_time: u32,
    pub block_rand: [u8; 32],
}

/// A payment the contract sends out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transfer {
    pub to: Address,
    pub method_id: u64,
    pub currency: u32,
    pub amount: u128,
}

/// A state change (header, overwrites after it, appended bytes) and any payment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Update {
    pub header: Vec<u8>,
    pub writes: Vec<(usize, Vec<u8>)>,
    pub append: Vec<u8>,
    pub transfer: Option<Transfer>,
}

impl Update {
    pub fn apply(&self, state: &[u8]) -> Vec<u8> {
        let mut s = state.to_vec();
        s[..HEADER_LEN].copy_from_slice(&self.header);
        for (o, b) in &self.writes {
            s[*o..*o + b.len()].copy_from_slice(b);
        }
        s.extend_from_slice(&self.append);
        s
    }
}

fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
fn u64_at(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}
fn u128_at(b: &[u8], o: usize) -> u128 {
    u128::from_le_bytes(b[o..o + 16].try_into().unwrap())
}
fn put32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(b: &mut [u8], o: usize, v: u64) {
    b[o..o + 8].copy_from_slice(&v.to_le_bytes());
}
fn put128(b: &mut [u8], o: usize, v: u128) {
    b[o..o + 16].copy_from_slice(&v.to_le_bytes());
}

struct View<'a> {
    state: &'a [u8],
    h: Vec<u8>,
}

impl<'a> View<'a> {
    fn of(state: &'a [u8]) -> Result<Self, Error> {
        if state.len() < HEADER_LEN
            || state[O_MAGIC..O_MAGIC + 4] != MAGIC
            || state[O_VERSION] != VERSION
        {
            return Err(Error::BadState);
        }
        if state.len() != HEADER_LEN + NODE_LEN * u32_at(state, O_NODES) as usize {
            return Err(Error::BadState);
        }
        Ok(View {
            state,
            h: state[..HEADER_LEN].to_vec(),
        })
    }
    fn nodes(&self) -> usize {
        u32_at(&self.h, O_NODES) as usize
    }
    fn node(&self, i: usize) -> Vec<u8> {
        let at = HEADER_LEN + i * NODE_LEN;
        self.state[at..at + NODE_LEN].to_vec()
    }
    fn at(i: usize) -> usize {
        HEADER_LEN + i * NODE_LEN
    }
    fn find_owner(&self, owner: &Address) -> Option<usize> {
        (0..self.nodes()).find(|&i| {
            let at = Self::at(i);
            self.state[at..at + 64] == owner[..]
                && self.state[at + N_STATUS] != Status::Exited as u8
        })
    }
    fn epoch(&self) -> u64 {
        u64_at(&self.h, O_EPOCH)
    }
    fn start(&self) -> u32 {
        u32_at(&self.h, O_START)
    }
    fn committee(&self) -> Vec<usize> {
        let m = u32_at(&self.h, O_MEMBERS) as usize;
        (0..m)
            .map(|k| u32_at(&self.h, O_COMMITTEE + 4 * k) as usize)
            .collect()
    }
}

/// Registry parameters (init data).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Params {
    pub currency: u32,
    pub min_stake: u128,
    pub nonreveal_penalty: u128,
    pub epoch_seconds: u32,
    pub commit_seconds: u32,
    pub reveal_seconds: u32,
    pub committee_size: u8,
    pub threshold: u8,
    pub unbonding_epochs: u8,
}

impl Params {
    /// currency u32 ‖ min stake u128 ‖ penalty u128 ‖ epoch, commit, reveal
    /// seconds u32 ‖ committee size u8 ‖ threshold u8 ‖ unbonding epochs u8
    /// ‖ genesis seed (32).
    pub fn encode(&self, genesis_seed: &[u8; 32]) -> Vec<u8> {
        let mut d = self.currency.to_le_bytes().to_vec();
        d.extend(self.min_stake.to_le_bytes());
        d.extend(self.nonreveal_penalty.to_le_bytes());
        d.extend(self.epoch_seconds.to_le_bytes());
        d.extend(self.commit_seconds.to_le_bytes());
        d.extend(self.reveal_seconds.to_le_bytes());
        d.extend([self.committee_size, self.threshold, self.unbonding_epochs]);
        d.extend(genesis_seed);
        d
    }
}

pub const INIT_LEN: usize = 4 + 16 + 16 + 12 + 3 + 32;

pub fn init(owner: &[u8; 32], data: &[u8], block_time: u32) -> Result<Vec<u8>, Error> {
    if data.len() != INIT_LEN {
        return Err(Error::InvalidInput);
    }
    let (size, t, unbond) = (data[48], data[49], data[50]);
    let (epoch, commit, reveal) = (u32_at(data, 36), u32_at(data, 40), u32_at(data, 44));
    if size == 0
        || size as usize > MAX_COMMITTEE
        || t == 0
        || t > size
        || commit + reveal > epoch
        || commit == 0
        || reveal == 0
    {
        return Err(Error::InvalidInput);
    }
    let mut h = alloc::vec![0u8; HEADER_LEN];
    h[..32].copy_from_slice(owner);
    h[O_MAGIC..O_MAGIC + 4].copy_from_slice(&MAGIC);
    h[O_VERSION] = VERSION;
    h[O_SIZE] = size;
    h[O_T] = t;
    h[O_UNBOND] = unbond;
    h[O_CURRENCY..O_CURRENCY + 4].copy_from_slice(&data[0..4]);
    put32(&mut h, O_EPOCH_SECS, epoch);
    put32(&mut h, O_COMMIT_SECS, commit);
    put32(&mut h, O_REVEAL_SECS, reveal);
    h[O_MIN_STAKE..O_MIN_STAKE + 16].copy_from_slice(&data[4..20]);
    h[O_PENALTY..O_PENALTY + 16].copy_from_slice(&data[20..36]);
    put32(&mut h, O_START, block_time);
    h[O_SEED..O_SEED + 32].copy_from_slice(&data[51..83]);
    Ok(h)
}

fn caller(c: &Call) -> Result<Address, Error> {
    c.caller.ok_or(Error::NotInternal)
}

fn done(v: View<'_>, writes: Vec<(usize, Vec<u8>)>) -> Update {
    Update {
        header: v.h,
        writes,
        append: Vec::new(),
        transfer: None,
    }
}

/// Body: hybrid signing key (64) ‖ transport key (32). Value: the stake.
pub fn join(state: &[u8], body: &[u8], c: &Call) -> Result<Update, Error> {
    let mut v = View::of(state)?;
    let owner = caller(c)?;
    if body.len() != KEY + 32 {
        return Err(Error::InvalidInput);
    }
    if c.value < u128_at(&v.h, O_MIN_STAKE) {
        return Err(Error::StakeTooLow);
    }
    if v.find_owner(&owner).is_some() {
        return Err(Error::AlreadyJoined);
    }
    // Neither half of the signing key may be another node's, nor zero.
    let halves = [&body[..32], &body[32..KEY]];
    if halves.iter().any(|h| h.iter().all(|&b| b == 0)) {
        return Err(Error::InvalidInput);
    }
    if (0..v.nodes()).any(|i| {
        let n = v.node(i);
        n[N_SIGN..N_SIGN + 32] == *halves[0] || n[N_SIGN + 32..N_SIGN + KEY] == *halves[1]
    }) {
        return Err(Error::KeyInUse);
    }
    let mut n = alloc::vec![0u8; NODE_LEN];
    n[N_OWNER..N_OWNER + 64].copy_from_slice(&owner);
    n[N_SIGN..N_SIGN + KEY + 32].copy_from_slice(body);
    put128(&mut n, N_STAKE, c.value);
    n[N_STATUS] = Status::Active as u8;
    let count = v.nodes() as u32;
    put32(&mut v.h, O_NODES, count + 1);
    Ok(Update {
        header: v.h,
        writes: Vec::new(),
        append: n,
        transfer: None,
    })
}

fn own_node(v: &View<'_>, c: &Call) -> Result<(usize, Vec<u8>), Error> {
    let i = v.find_owner(&caller(c)?).ok_or(Error::NotANode)?;
    Ok((i, v.node(i)))
}

/// Value: added stake.
pub fn top_up(state: &[u8], c: &Call) -> Result<Update, Error> {
    let v = View::of(state)?;
    let (i, mut n) = own_node(&v, c)?;
    if n[N_STATUS] != Status::Active as u8 || c.value == 0 {
        return Err(Error::NotActive);
    }
    let stake = u128_at(&n, N_STAKE) + c.value;
    put128(&mut n, N_STAKE, stake);
    Ok(done(v, alloc::vec![(View::at(i), n)]))
}

pub fn leave(state: &[u8], c: &Call) -> Result<Update, Error> {
    let v = View::of(state)?;
    let (i, mut n) = own_node(&v, c)?;
    if n[N_STATUS] != Status::Active as u8 {
        return Err(Error::NotActive);
    }
    n[N_STATUS] = Status::Exiting as u8;
    let exit = v.epoch() + v.h[O_UNBOND] as u64;
    put64(&mut n, N_EXIT, exit);
    Ok(done(v, alloc::vec![(View::at(i), n)]))
}

/// Body: the method id on the caller's account that receives the payment.
pub fn withdraw(state: &[u8], body: &[u8], c: &Call) -> Result<Update, Error> {
    let v = View::of(state)?;
    let (i, mut n) = own_node(&v, c)?;
    let method_id = u64_at(body.get(..8).ok_or(Error::InvalidInput)?, 0);
    let mut amount = u128_at(&n, N_REWARDS);
    put128(&mut n, N_REWARDS, 0);
    // A member of the current committee holds shares: its stake stays bonded
    // until a full committee without it is drawn (a shortfall keeps it).
    let unbonded = n[N_STATUS] == Status::Exiting as u8
        && v.epoch() >= u64_at(&n, N_EXIT)
        && !v.committee().contains(&i);
    if unbonded {
        amount += u128_at(&n, N_STAKE);
        put128(&mut n, N_STAKE, 0);
        n[N_STATUS] = Status::Exited as u8;
    }
    if amount == 0 {
        return Err(Error::NothingToWithdraw);
    }
    let currency = u32_at(&v.h, O_CURRENCY);
    let to = caller(c)?;
    let mut u = done(v, alloc::vec![(View::at(i), n)]);
    u.transfer = Some(Transfer {
        to,
        method_id,
        currency,
        amount,
    });
    Ok(u)
}

/// Value: fees an app pays into the pool.
pub fn pay_fee(state: &[u8], c: &Call) -> Result<Update, Error> {
    let mut v = View::of(state)?;
    if c.value == 0 {
        return Err(Error::InvalidInput);
    }
    let pool = u128_at(&v.h, O_POOL);
    put128(&mut v.h, O_POOL, pool + c.value);
    Ok(done(v, Vec::new()))
}

/// What a node commits to: `SHA-256(DOMAIN ‖ "/reveal" ‖ me ‖ epoch ‖ node ‖ value)`.
pub fn commitment(
    env: &impl Env,
    me: &Address,
    epoch: u64,
    node: u32,
    value: &[u8; 32],
) -> [u8; 32] {
    let mut m = Vec::with_capacity(DOMAIN.len() + 7 + 64 + 12 + 32);
    m.extend_from_slice(DOMAIN);
    m.extend_from_slice(b"/reveal");
    m.extend_from_slice(me);
    m.extend_from_slice(&epoch.to_le_bytes());
    m.extend_from_slice(&node.to_le_bytes());
    m.extend_from_slice(value);
    env.sha256(&m)
}

fn phase(v: &View<'_>, t: u32) -> u8 {
    let (start, commit, reveal) = (
        v.start(),
        u32_at(&v.h, O_COMMIT_SECS),
        u32_at(&v.h, O_REVEAL_SECS),
    );
    let into = t.saturating_sub(start);
    if t < start {
        0
    } else if into < commit {
        1
    } else if into < commit + reveal {
        2
    } else {
        3
    }
}

/// Body: the commitment (32).
pub fn commit(state: &[u8], body: &[u8], c: &Call) -> Result<Update, Error> {
    let v = View::of(state)?;
    let (i, mut n) = own_node(&v, c)?;
    if n[N_STATUS] != Status::Active as u8 {
        return Err(Error::NotActive);
    }
    if body.len() != 32 {
        return Err(Error::InvalidInput);
    }
    if phase(&v, c.block_time) != 1 {
        return Err(Error::WrongPhase);
    }
    put64(&mut n, N_COMMIT_EPOCH, v.epoch() + 1); // epoch + 1: 0 means none
    n[N_REVEALED] = 0;
    n[N_COMMIT..N_COMMIT + 32].copy_from_slice(body);
    Ok(done(v, alloc::vec![(View::at(i), n)]))
}

/// Body: the revealed value (32).
pub fn reveal(
    state: &[u8],
    me: &Address,
    body: &[u8],
    c: &Call,
    env: &impl Env,
) -> Result<Update, Error> {
    let v = View::of(state)?;
    let (i, mut n) = own_node(&v, c)?;
    let value: [u8; 32] = body.try_into().map_err(|_| Error::InvalidInput)?;
    if phase(&v, c.block_time) != 2 || u64_at(&n, N_COMMIT_EPOCH) != v.epoch() + 1 {
        return Err(Error::WrongPhase);
    }
    if commitment(env, me, v.epoch(), i as u32, &value) != n[N_COMMIT..N_COMMIT + 32] {
        return Err(Error::BadReveal);
    }
    n[N_REVEALED] = 1;
    n[N_REVEAL..N_REVEAL + 32].copy_from_slice(&value);
    Ok(done(v, alloc::vec![(View::at(i), n)]))
}

/// Close the epoch and open the next (anyone may call, after the epoch).
pub fn advance(state: &[u8], c: &Call, env: &impl Env) -> Result<Update, Error> {
    let mut v = View::of(state)?;
    if phase(&v, c.block_time) != 3 || c.block_time < v.start() + u32_at(&v.h, O_EPOCH_SECS) {
        return Err(Error::TooEarly);
    }
    let epoch = v.epoch();
    let mut nodes: Vec<Vec<u8>> = (0..v.nodes()).map(|i| v.node(i)).collect();
    let mut changed = alloc::vec![false; nodes.len()];

    // Seed: current seed, block randomness and every reveal, in node order.
    let mut m = Vec::new();
    m.extend_from_slice(DOMAIN);
    m.extend_from_slice(b"/seed");
    m.extend_from_slice(&v.h[O_SEED..O_SEED + 32]);
    m.extend_from_slice(&epoch.to_le_bytes());
    m.extend_from_slice(&c.block_rand);
    let penalty = u128_at(&v.h, O_PENALTY);
    let mut pool = u128_at(&v.h, O_POOL);
    // Penalties join the pool after this epoch's fees are shared, so a
    // penalised member doesn't get its own fine back.
    let mut penalties = 0u128;
    for (i, n) in nodes.iter_mut().enumerate() {
        if u64_at(n, N_COMMIT_EPOCH) != epoch + 1 {
            continue;
        }
        if n[N_REVEALED] == 1 {
            m.extend_from_slice(&(i as u32).to_le_bytes());
            m.extend_from_slice(&n[N_REVEAL..N_REVEAL + 32]);
        } else {
            let stake = u128_at(n, N_STAKE);
            let cut = penalty.min(stake);
            put128(n, N_STAKE, stake - cut);
            penalties += cut;
        }
        put64(n, N_COMMIT_EPOCH, 0);
        changed[i] = true;
    }
    let seed = env.sha256(&m);

    // Fees to this epoch's committee, equal shares; the remainder stays.
    let committee = v.committee();
    if !committee.is_empty() && pool > 0 {
        let share = pool / committee.len() as u128;
        for &i in &committee {
            let r = u128_at(&nodes[i], N_REWARDS) + share;
            put128(&mut nodes[i], N_REWARDS, r);
            changed[i] = true;
        }
        pool -= share * committee.len() as u128;
    }
    pool += penalties;

    // Next committee: stake-weighted draws without replacement.
    let min = u128_at(&v.h, O_MIN_STAKE);
    let mut eligible: Vec<(usize, u128)> = nodes
        .iter()
        .enumerate()
        .filter(|(_, n)| n[N_STATUS] == Status::Active as u8 && u128_at(n, N_STAKE) >= min)
        .map(|(i, n)| (i, u128_at(n, N_STAKE)))
        .collect();
    // Too few eligible nodes for a full committee: no draw, the committee
    // that holds the shares stays (an explicit shortfall, see `shortfall`).
    // A smaller committee could fall below the threshold, or below what the
    // nodes can run, and lowering the threshold would weaken the registry.
    let size = v.h[O_SIZE] as usize;
    let short = eligible.len() < size;
    let mut chosen = if short {
        v.committee()
    } else {
        Vec::with_capacity(size)
    };
    let size = if short { 0 } else { size };
    for k in 0..size {
        let total: u128 = eligible.iter().map(|e| e.1).sum();
        let mut d = Vec::with_capacity(36);
        d.extend_from_slice(&seed);
        d.extend_from_slice(&(k as u32).to_le_bytes());
        let r = u128::from_le_bytes(env.sha256(&d)[..16].try_into().unwrap()) % total;
        let (mut acc, mut pick) = (0u128, 0usize);
        for (j, e) in eligible.iter().enumerate() {
            acc += e.1;
            if r < acc {
                pick = j;
                break;
            }
        }
        chosen.push(eligible.remove(pick).0);
    }
    chosen.sort_unstable();

    // The next epoch starts when it is opened.
    let next_start = c.block_time;
    put64(&mut v.h, O_EPOCH, epoch + 1);
    put32(&mut v.h, O_START, next_start);
    put128(&mut v.h, O_POOL, pool);
    v.h[O_SEED..O_SEED + 32].copy_from_slice(&seed);
    put32(&mut v.h, O_MEMBERS, chosen.len() as u32);
    v.h[O_COMMITTEE..O_COMMITTEE + 4 * MAX_COMMITTEE].fill(0);
    for (k, &i) in chosen.iter().enumerate() {
        put32(&mut v.h, O_COMMITTEE + 4 * k, i as u32);
    }
    let writes = changed
        .iter()
        .enumerate()
        .filter(|(_, &c)| c)
        .map(|(i, _)| (View::at(i), nodes[i].clone()))
        .collect();
    Ok(done(v, writes))
}

/// The HUS registry's enrolment message (`registry/core::enroll_message`).
pub fn enroll_message(
    registry: &Address,
    index: u32,
    identity: &[u8; 32],
    record: &[u8; 32],
) -> Vec<u8> {
    let mut m = Vec::with_capacity(REGISTRY_DOMAIN.len() + 7 + 64 + 4 + 64);
    m.extend_from_slice(REGISTRY_DOMAIN);
    m.extend_from_slice(b"/enroll");
    m.extend_from_slice(registry);
    m.extend_from_slice(&index.to_le_bytes());
    m.extend_from_slice(identity);
    m.extend_from_slice(record);
    m
}

/// Body: node (u32) ‖ registry (64) ‖ index (u32) ‖ two × (identity 32 ‖
/// record 32 ‖ hybrid signature 7,920). Two different enrolments for one
/// slot, both signed by the node: its stake goes half to the pool, half
/// burned.
pub fn slash(state: &[u8], body: &[u8], env: &impl Env) -> Result<Update, Error> {
    let mut v = View::of(state)?;
    const E: usize = 64 + SIG;
    if body.len() != 4 + 64 + 4 + 2 * E {
        return Err(Error::InvalidInput);
    }
    let i = u32_at(body, 0) as usize;
    if i >= v.nodes() {
        return Err(Error::NotANode);
    }
    let mut n = v.node(i);
    if n[N_STATUS] == Status::Slashed as u8 || n[N_STATUS] == Status::Exited as u8 {
        return Err(Error::BadEvidence);
    }
    let registry: Address = body[4..68].try_into().unwrap();
    let index = u32_at(body, 68);
    let (a, b) = (&body[72..72 + E], &body[72 + E..72 + 2 * E]);
    if a[..64] == b[..64] {
        return Err(Error::BadEvidence);
    }
    let (ek, pk): ([u8; 32], [u8; 32]) = (
        n[N_SIGN..N_SIGN + 32].try_into().unwrap(),
        n[N_SIGN + 32..N_SIGN + KEY].try_into().unwrap(),
    );
    for e in [a, b] {
        let msg = enroll_message(
            &registry,
            index,
            e[..32].try_into().unwrap(),
            e[32..64].try_into().unwrap(),
        );
        if !env.ed25519_verify(&ek, e[64..128].try_into().unwrap(), &msg)
            || !env.pq_verify(&pk, &e[128..], &msg)
        {
            return Err(Error::BadEvidence);
        }
    }
    let stake = u128_at(&n, N_STAKE);
    put128(&mut n, N_STAKE, 0);
    n[N_STATUS] = Status::Slashed as u8;
    let half = stake / 2;
    let pool = u128_at(&v.h, O_POOL);
    let burned = u128_at(&v.h, O_BURNED);
    put128(&mut v.h, O_POOL, pool + half);
    put128(&mut v.h, O_BURNED, burned + (stake - half));
    // A slashed member leaves the current committee at once.
    let keep: Vec<usize> = v.committee().into_iter().filter(|&m| m != i).collect();
    put32(&mut v.h, O_MEMBERS, keep.len() as u32);
    v.h[O_COMMITTEE..O_COMMITTEE + 4 * MAX_COMMITTEE].fill(0);
    for (k, &m) in keep.iter().enumerate() {
        put32(&mut v.h, O_COMMITTEE + 4 * k, m as u32);
    }
    Ok(done(v, alloc::vec![(View::at(i), n)]))
}

/// Reading: the stake currency id.
pub fn currency(state: &[u8]) -> Result<u32, Error> {
    View::of(state).map(|v| u32_at(&v.h, O_CURRENCY))
}

/// Reading: the current epoch, its threshold, and its committee as
/// (node, hybrid signing key, transport key).
pub fn committee(state: &[u8]) -> Result<(u64, u8, Vec<(u32, [u8; KEY], [u8; 32])>), Error> {
    let v = View::of(state)?;
    let members = v
        .committee()
        .into_iter()
        .map(|i| {
            let n = v.node(i);
            (
                i as u32,
                n[N_SIGN..N_SIGN + KEY].try_into().unwrap(),
                n[N_TRANSPORT..N_TRANSPORT + 32].try_into().unwrap(),
            )
        })
        .collect();
    Ok((v.epoch(), v.h[O_T], members))
}

/// Reading: how many members the committee lacks (0 when it is full). A
/// shortfall keeps the previous committee until enough nodes are eligible.
pub fn shortfall(state: &[u8]) -> Result<u32, Error> {
    let v = View::of(state)?;
    Ok((v.h[O_SIZE] as u32).saturating_sub(v.committee().len() as u32))
}

/// Reading: a node's (status, stake, rewards).
pub fn node_info(state: &[u8], i: u32) -> Result<(u8, u128, u128), Error> {
    let v = View::of(state)?;
    if i as usize >= v.nodes() {
        return Err(Error::NotANode);
    }
    let n = v.node(i as usize);
    Ok((n[N_STATUS], u128_at(&n, N_STAKE), u128_at(&n, N_REWARDS)))
}

/// Reading: (fee pool, burned, seed).
pub fn pool(state: &[u8]) -> Result<(u128, u128, [u8; 32]), Error> {
    let v = View::of(state)?;
    Ok((
        u128_at(&v.h, O_POOL),
        u128_at(&v.h, O_BURNED),
        v.h[O_SEED..O_SEED + 32].try_into().unwrap(),
    ))
}

#[cfg(test)]
mod tests;

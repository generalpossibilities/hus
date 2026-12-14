//! A committee's matching job, end to end, on any engine (a simulation or
//! one networked operator): two records as they sit on chain in, one opened
//! bit out.
//!
//! ```text
//! record = capsule (Saber, 1,472 B) ‖ nonce (12) ‖ body (LowMC-CTR of the matching template)
//! matching template = both irises (code bits, mask bits) ‖ each finger's MCC cylinders
//! ```
//!
//! [`match_records`]: decrypt both capsules into key shares, both bodies
//! into template shares, split the templates by their fixed layout (a
//! public rearrangement of shares), compute iris counts at every shift and
//! MCC strong-cylinder counts for every finger pair, fuse them, **verify
//! every AND gate**, and only then open the "same person" bit.

use alloc::vec::Vec;

use super::arith::to_int;
use super::arith::{auth_from_bits, stored, Arith, Auth, Macs};
use super::cipher::{decrypt_into_shares as body_into_shares, record_keystream};
use super::custody::{cipher_key, decrypt_into_shares, SharedSecret};
use super::fusion::{fuse, fuse_iris_only};
use super::iris::{
    iris_counts_auth, iris_shift_counts, iris_shift_counts_ring, to_ring_irises, RingIris,
    SharedIris,
};
use super::malicious::{check_macs, verify_macs, verify_then_open, Abort};
use super::mcc::{mcc_match, mcc_match_ring, or_groups, to_ring_fingers, RingFinger, SharedFinger};
use super::rss::{Bits, Engine};
use crate::cipher::RecordCipher;
use crate::fingerprint::mcc::{MccMatchParams, MccParams, MccTemplate};
use crate::iris::MIN_COMPARED_BITS;
use crate::iris::{IrisCode, DEFAULT_MAX_SHIFT};
use crate::lattice::capsule::{self, Ciphertext, CIPHERTEXT_BYTES};

/// Where things are in a matching template.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Layout {
    pub iris_rows: usize,
    pub iris_row_bits: usize,
    pub fingers: usize,
    pub mcc: MccParams,
}

impl Default for Layout {
    /// Default iris codes (8 × 256 bits) and four fingers.
    fn default() -> Self {
        Layout {
            iris_rows: 8,
            iris_row_bits: 256,
            fingers: 4,
            mcc: MccParams::default(),
        }
    }
}

impl Layout {
    fn iris_bits(&self) -> usize {
        self.iris_rows * self.iris_row_bits
    }
    fn finger_bits(&self) -> usize {
        self.mcc.max_cylinders * self.mcc.bits()
    }
    /// Bits of a matching template.
    pub fn bits(&self) -> usize {
        4 * self.iris_bits() + self.fingers * self.finger_bits()
    }
    pub fn bytes(&self) -> usize {
        self.bits().div_ceil(8)
    }
}

/// The matching template, made on the phone.
pub fn encode_template(
    layout: &Layout,
    irises: &[IrisCode; 2],
    fingers: &[MccTemplate],
) -> Vec<u8> {
    assert_eq!(fingers.len(), layout.fingers);
    let mut bits: Vec<bool> = Vec::with_capacity(layout.bits());
    for c in irises {
        let b = c.bits();
        assert_eq!(
            (b.rows(), b.row_bits()),
            (layout.iris_rows, layout.iris_row_bits)
        );
        let all = |f: &dyn Fn(Option<bool>) -> bool| -> Vec<bool> {
            (0..b.rows())
                .flat_map(|r| (0..b.row_bits()).map(move |p| (r, p)))
                .map(|(r, p)| f(b.bit(r, p)))
                .collect()
        };
        bits.extend(all(&|v| v == Some(true)));
        bits.extend(all(&|v| v.is_some()));
    }
    for f in fingers {
        for cyl in &f.cylinders {
            bits.extend((0..layout.mcc.bits()).map(|t| cyl[t / 64] >> (t % 64) & 1 == 1));
        }
    }
    let mut out = alloc::vec![0u8; layout.bytes()];
    for (i, &b) in bits.iter().enumerate() {
        out[i / 8] |= (b as u8) << (i % 8);
    }
    out
}

/// A record as stored on chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub capsule: Vec<u8>,
    pub nonce: [u8; 12],
    pub body: Vec<u8>,
}

impl Record {
    /// Encrypt a matching template under the committee's public key.
    pub fn seal(
        pk: &capsule::PublicKey,
        cipher: &RecordCipher,
        template: &[u8],
        rng: &mut impl rand::RngCore,
    ) -> Self {
        let mut nonce = [0u8; 12];
        rng.fill_bytes(&mut nonce);
        let (mut key, ct) = capsule::seal(pk, rng);
        let body = cipher.ctr(&key, &nonce, template);
        zeroize::Zeroize::zeroize(&mut key);
        Record {
            capsule: ct.to_bytes(),
            nonce,
            body,
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.capsule.clone();
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.body);
        out
    }

    /// A record whose body is exactly `layout`'s template: what a job takes
    /// before any MPC runs. A body of another layout would fail mid-job or
    /// leave bytes unmatched.
    pub fn from_bytes_for(b: &[u8], layout: &Layout) -> Option<Self> {
        Self::from_bytes(b).filter(|r| r.body.len() == layout.bytes())
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() < CIPHERTEXT_BYTES + 12 {
            return None;
        }
        Some(Record {
            capsule: b[..CIPHERTEXT_BYTES].to_vec(),
            nonce: b[CIPHERTEXT_BYTES..CIPHERTEXT_BYTES + 12]
                .try_into()
                .unwrap(),
            body: b[CIPHERTEXT_BYTES + 12..].to_vec(),
        })
    }
}

/// Decrypt a record into template shares (lane `8·byte + bit`).
pub fn open_record(
    e: &mut Engine,
    sk: &SharedSecret,
    cipher: &RecordCipher,
    r: &Record,
) -> Option<Bits> {
    let ct = Ciphertext::from_bytes(&r.capsule)?;
    let key = decrypt_into_shares(e, sk, &ct);
    let ks = record_keystream(
        e,
        cipher,
        &cipher_key(&key),
        &r.nonce,
        r.body.len().div_ceil(16),
    );
    Some(body_into_shares(&ks, &r.body))
}

/// Split shared template bits by the layout: a public rearrangement.
pub fn split(layout: &Layout, bits: &Bits) -> ([SharedIris; 2], Vec<SharedFinger>) {
    let ib = layout.iris_bits();
    let iris = |k: usize| SharedIris {
        rows: layout.iris_rows,
        row_bits: layout.iris_row_bits,
        code: bits.slice(2 * k * ib, ib),
        mask: bits.slice((2 * k + 1) * ib, ib),
    };
    let (m, nb, base) = (layout.mcc.max_cylinders, layout.mcc.bits(), 4 * ib);
    let fingers = (0..layout.fingers)
        .map(|f| {
            let at = base + f * layout.finger_bits();
            SharedFinger {
                planes: (0..nb)
                    .map(|t| bits.gather(&(0..m).map(|c| at + c * nb + t).collect::<Vec<_>>()))
                    .collect(),
            }
        })
        .collect();
    ([iris(0), iris(1)], fingers)
}

/// What a job cost this engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JobCost {
    pub and_gates: u64,
    pub rounds: u64,
    pub sent_bits: u64,
}

/// Is `new` the person in `stored`? Everything on shares; every AND gate
/// verified before the one bit is opened. `coin` is the committee's joint
/// random value for verification.
#[allow(clippy::too_many_arguments)]
pub fn match_records(
    e: &mut Engine,
    sk: &SharedSecret,
    cipher: &RecordCipher,
    layout: &Layout,
    stored: &Record,
    new: &Record,
    threshold: u32,
    coin: [u8; 32],
) -> Result<(bool, JobCost), Abort> {
    let (g0, r0, s0) = (e.and_gates, e.rounds, e.sent_bits);
    // HUS_MPC_TRACE=1: time and gates per phase, on stderr.
    let trace = trace::on();
    let mut mark = (trace::Clock::now(), e.and_gates, e.rounds);
    let mut phase = |e: &Engine, name: &str| {
        if trace {
            trace::line(&alloc::format!(
                "phase {name:<10} {:>7.2} s {:>11} ANDs {:>4} rounds",
                mark.0.secs(),
                e.and_gates - mark.1,
                e.rounds - mark.2
            ));
        }
        mark = (trace::Clock::now(), e.and_gates, e.rounds);
    };
    e.log = Some(Vec::new());
    let st = open_record(e, sk, cipher, stored).ok_or(Abort::Gate)?;
    let nw = open_record(e, sk, cipher, new).ok_or(Abort::Gate)?;
    phase(e, "decrypt");
    let (si, sf) = split(layout, &st);
    let (ni, nf) = split(layout, &nw);
    let mut iris_pairs = Vec::new();
    for i in 0..2 {
        for j in 0..2 {
            iris_pairs.push((&ni[i], &si[j]));
        }
    }
    let mut finger_pairs = Vec::new();
    for a in &nf {
        for b in &sf {
            finger_pairs.push((a, b));
        }
    }
    let mp = MccMatchParams::default();
    let counts = iris_shift_counts(e, &iris_pairs, DEFAULT_MAX_SHIFT, 2);
    phase(e, "iris");
    let fingers = mcc_match(e, &finger_pairs, &mp);
    phase(e, "mcc");
    let reference = 0.85 * layout.iris_bits() as f32;
    let score = fuse(
        e,
        1,
        &counts,
        reference,
        &fingers,
        nf.len(),
        sf.len(),
        threshold,
    );
    phase(e, "fuse");
    let opened = verify_then_open(e, coin, &score.duplicate)?;
    phase(e, "verify");
    e.log = None;
    Ok((
        opened[0],
        JobCost {
            and_gates: e.and_gates - g0,
            rounds: e.rounds - r0,
            sent_bits: e.sent_bits - s0,
        },
    ))
}

/// [`match_records`] with the sums of products on the ring
/// ([`super::arith`]): both records are decrypted into bit shares as
/// before, converted to ring shares, compared with
/// [`iris_shift_counts_ring`] and [`mcc_match_ring`], and fused and opened
/// as before. Both layers are checked before anything is opened: the ring
/// products by their MACs ([`verify_macs`]), the AND gates by
/// [`verify_then_open`].
#[allow(clippy::too_many_arguments)]
pub fn match_records_ring(
    e: &mut Engine,
    sk: &SharedSecret,
    cipher: &RecordCipher,
    layout: &Layout,
    stored: &Record,
    new: &Record,
    threshold: u32,
    coin: [u8; 32],
) -> Result<(bool, JobCost), Abort> {
    let (g0, r0, s0) = (e.and_gates, e.rounds, e.sent_bits);
    let trace = trace::on();
    let mut mark = (trace::Clock::now(), e.and_gates, e.sent_bits);
    let mut phase = |e: &Engine, name: &str| {
        if trace {
            trace::line(&alloc::format!(
                "phase {name:<10} {:>7.2} s {:>11} ANDs {:>9} KiB",
                mark.0.secs(),
                e.and_gates - mark.1,
                (e.sent_bits - mark.2) / 8 / 1024
            ));
        }
        mark = (trace::Clock::now(), e.and_gates, e.sent_bits);
    };
    e.log = Some(Vec::new());
    let mut macs = Macs::new(e);
    let st = open_record(e, sk, cipher, stored).ok_or(Abort::Gate)?;
    let nw = open_record(e, sk, cipher, new).ok_or(Abort::Gate)?;
    phase(e, "decrypt");
    let (si, sf) = split(layout, &st);
    let (ni, nf) = split(layout, &nw);
    let irises = to_ring_irises(e, &mut macs, &[&ni[0], &ni[1], &si[0], &si[1]]);
    let fingers: Vec<&SharedFinger> = nf.iter().chain(sf.iter()).collect();
    let rf = to_ring_fingers(e, &mut macs, &fingers);
    phase(e, "to ring");
    let (rnf, rsf) = rf.split_at(nf.len());
    let mut iris_pairs = Vec::new();
    for i in 0..2 {
        for j in 0..2 {
            iris_pairs.push((&irises[i], &irises[2 + j]));
        }
    }
    let finger_pairs: Vec<(&RingFinger, &RingFinger)> = rnf
        .iter()
        .flat_map(|a| rsf.iter().map(move |b| (a, b)))
        .collect();
    let counts = iris_shift_counts_ring(e, &mut macs, &iris_pairs, DEFAULT_MAX_SHIFT, 2);
    phase(e, "iris");
    let fingers = mcc_match_ring(e, &mut macs, &finger_pairs, &MccMatchParams::default());
    phase(e, "mcc");
    let reference = 0.85 * layout.iris_bits() as f32;
    let score = fuse(
        e,
        1,
        &counts,
        reference,
        &fingers,
        nf.len(),
        sf.len(),
        threshold,
    );
    phase(e, "fuse");
    verify_macs(e, &mut macs, coin)?;
    phase(e, "macs");
    let opened = verify_then_open(e, coin, &score.duplicate)?;
    phase(e, "verify");
    e.log = None;
    Ok((
        opened[0],
        JobCost {
            and_gates: e.and_gates - g0,
            rounds: e.rounds - r0,
            sent_bits: e.sent_bits - s0,
        },
    ))
}

/// Candidates compared per batch in [`screen`]: bounds memory (about
/// 20 MB per candidate per operator with four fingers) while keeping rounds
/// shared within a batch.
pub const SCREEN_CHUNK: usize = 8;

/// Ring values of one converted template, in order: iris 0 masked code,
/// iris 0 mask, iris 1 masked code, iris 1 mask (each
/// `iris_rows · iris_row_bits`), then each finger's planes (plane `t` is
/// bit `t` of every cylinder).
pub fn ring_values(layout: &Layout) -> usize {
    4 * layout.iris_bits() + layout.fingers * layout.mcc.bits() * layout.mcc.max_cylinders
}

/// Convert decrypted templates to authenticated ring values (all in the
/// same rounds), laid out as [`ring_values`].
fn to_ring(e: &mut Engine, macs: &mut Macs, layout: &Layout, templates: &[Bits]) -> Vec<Auth> {
    if templates.is_empty() {
        return Vec::new();
    }
    let parts: Vec<([SharedIris; 2], Vec<SharedFinger>)> =
        templates.iter().map(|t| split(layout, t)).collect();
    let codes = Bits::concat(
        &parts
            .iter()
            .flat_map(|(i, _)| i.iter().map(|x| &x.code))
            .collect::<Vec<_>>(),
    );
    let masks = Bits::concat(
        &parts
            .iter()
            .flat_map(|(i, _)| i.iter().map(|x| &x.mask))
            .collect::<Vec<_>>(),
    );
    let masked = e.and(&codes, &masks);
    let ib = layout.iris_bits();
    let mut inputs: Vec<Bits> = Vec::new();
    for (k, (_, fingers)) in parts.iter().enumerate() {
        for eye in 0..2 {
            let at = (2 * k + eye) * ib;
            inputs.push(masked.slice(at, ib));
            inputs.push(masks.slice(at, ib));
        }
        for f in fingers {
            inputs.extend(f.planes.iter().cloned());
        }
    }
    let ring = auth_from_bits(e, macs, &inputs.iter().collect::<Vec<_>>());
    let per = 4 + layout.fingers * layout.mcc.bits();
    ring.chunks(per)
        .map(|c| Auth::concat(&c.iter().collect::<Vec<_>>()))
        .collect()
}

/// The irises and fingers of a template's ring values.
fn ring_parts(layout: &Layout, flat: &Auth) -> (Vec<RingIris>, Vec<RingFinger>) {
    let (ib, nb, m) = (
        layout.iris_bits(),
        layout.mcc.bits(),
        layout.mcc.max_cylinders,
    );
    let irises = (0..2)
        .map(|eye| RingIris {
            rows: layout.iris_rows,
            row_bits: layout.iris_row_bits,
            masked: flat.slice(2 * eye * ib, ib),
            mask: flat.slice((2 * eye + 1) * ib, ib),
        })
        .collect();
    let fingers = (0..layout.fingers)
        .map(|f| RingFinger {
            planes: (0..nb)
                .map(|t| flat.slice(4 * ib + (f * nb + t) * m, m))
                .collect(),
        })
        .collect();
    (irises, fingers)
}

/// A stored person to compare against: ring shares kept from an earlier
/// job, or the encrypted record when there are none (or they can't be
/// used), to be converted now.
#[derive(Clone, Copy)]
pub enum Candidate<'a> {
    Shares(&'a Arith),
    Record(&'a Record),
}

/// What [`screen`] found.
pub struct Screening {
    /// Some candidate is the same person. Which one is never opened.
    pub duplicate: bool,
    /// The new record's ring shares, to keep if it is enrolled.
    pub new_shares: Arith,
    /// Ring shares of the candidates given as records, in their order.
    pub converted: Vec<Arith>,
    /// Positions of the shuffled store that stage 1 found close (opened:
    /// anonymous positions, not registry entries). Empty without a store.
    pub close: Vec<usize>,
    pub cost: JobCost,
}

/// Stage 1's test, for one eye pairing at one shift: at least
/// [`MIN_COMPARED_BITS`] bits compared and a raw distance below 3/8, i.e.
/// `3n − 8d − 1 ≥ 0`. Fusion counts iris evidence only up to a normalized
/// distance of 0.34, which with at most 2,048 bits is a raw distance of at
/// most 0.3525, so every pairing fusion could count passes, with margin.
pub const STAGE1_NUM: u64 = 3;
pub const STAGE1_DEN: u64 = 8;
/// Positions screened per batch in stage 1.
pub const STAGE1_CHUNK: usize = 64;

fn sub_coin(coin: &[u8; 32], what: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest([b"HUS-JOB-COIN/".as_slice(), what, coin].concat()).into()
}

/// Where an epoch's shuffled positions come from: memory, or files read on
/// demand (a node's epoch store), so stage 1 never holds more than a batch
/// per group. A position is [`epoch_values`]: the member's iris values,
/// then its [`member_tag`] as 0/1 values. The shuffled store holds irises
/// only: fingers are compared only on the full path, against kept shares in
/// registry order.
pub trait PositionSource: Sync {
    fn len(&self) -> usize;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// Position `k`: iris values ‖ tag.
    fn position(&self, k: usize, layout: &Layout) -> Arith;
}

impl PositionSource for Vec<Arith> {
    fn len(&self) -> usize {
        Vec::len(self)
    }
    fn position(&self, k: usize, _: &Layout) -> Arith {
        self[k].clone()
    }
}

/// Bits of a member's tag in the epoch: enough that no member's tag equals
/// a revoked member's by chance (a million members against 64 revoked: about
/// 2⁻²⁸ per job).
pub const TAG_BITS: usize = 48;

/// The tag an epoch position carries, from the member's record commitment:
/// public, but hidden once shuffled. Revoked members are masked by tag.
pub fn member_tag(record_commitment: &[u8; 32]) -> [bool; TAG_BITS] {
    use sha2::{Digest, Sha256};
    let h = Sha256::digest([b"HUS-EPOCH-TAG-v1".as_slice(), record_commitment].concat());
    core::array::from_fn(|t| h[t / 8] >> (t % 8) & 1 == 1)
}

/// A member's tag as public ring values 0/1, to append to its iris values
/// before the shuffle (which re-randomizes the shares).
pub fn tag_values(record_commitment: &[u8; 32]) -> Arith {
    Arith::public(&member_tag(record_commitment).map(|b| b as u64))
}

/// Values per epoch position: irises, then the tag.
pub fn epoch_values(layout: &Layout) -> usize {
    iris_values(layout) + TAG_BITS
}

/// Members revoked since the shuffle may be compared against no longer:
/// past this many, the epoch is retired (everyone compared in full) until
/// the next reshuffle.
pub const MAX_REVOKED_PER_EPOCH: usize = 64;

/// Ring values of a template's irises: masked code and mask of both eyes.
pub fn iris_values(layout: &Layout) -> usize {
    4 * layout.iris_bits()
}

/// The irises of a template's ring values (whole, or iris values only).
fn iris_parts(layout: &Layout, flat: &Auth) -> Vec<RingIris> {
    let ib = layout.iris_bits();
    (0..2)
        .map(|eye| RingIris {
            rows: layout.iris_rows,
            row_bits: layout.iris_row_bits,
            masked: flat.slice(2 * eye * ib, ib),
            mask: flat.slice((2 * eye + 1) * ib, ib),
        })
        .collect()
}

/// One group of stage 1: positions `range` of `source`, a batch at a time,
/// on its own engine; check its MACs (keeping `α`) and gates, then open its
/// close bits. Returns the close positions.
#[allow(clippy::too_many_arguments)]
fn stage1_group(
    e: &mut Engine,
    mut macs: Macs,
    layout: &Layout,
    ni: &[RingIris],
    source: &dyn PositionSource,
    range: core::ops::Range<usize>,
    revoked: &[[bool; TAG_BITS]],
    coin: [u8; 32],
) -> Result<Vec<usize>, Abort> {
    e.log = Some(Vec::new());
    let mut bits = Vec::new();
    let mut at = range.start;
    let iv = iris_values(layout);
    while at < range.end {
        let end = (at + STAGE1_CHUNK).min(range.end);
        let batch: Vec<Arith> = (at..end).map(|k| source.position(k, layout)).collect();
        let irises: Vec<Arith> = batch.iter().map(|p| p.slice(0, iv)).collect();
        let close = iris_screen(e, &mut macs, layout, ni, &irises);
        if revoked.is_empty() {
            bits.push(close);
        } else {
            let tags: Vec<Arith> = batch.iter().map(|p| p.slice(iv, TAG_BITS)).collect();
            let alive = not_revoked(e, &mut macs, &tags, revoked);
            bits.push(e.and(&close, &alive));
        }
        at = end;
    }
    let bits = Bits::concat(&bits.iter().collect::<Vec<_>>());
    check_macs(e, &mut macs, sub_coin(&coin, b"stage1-macs"))?;
    super::dzk::verify_gates(e, sub_coin(&coin, b"stage1-gates"))?;
    let opened = super::dzk::open_checked(e, &bits)?;
    e.log = None;
    Ok(range
        .zip(opened)
        .filter(|(_, c)| *c)
        .map(|(k, _)| k)
        .collect())
}

/// One shared bit per position: its tag matches none of `revoked`. The tag
/// values are authenticated (so a holder's altered copy fails the MAC
/// check), turned into bits (the low bit of each), and compared with every
/// revoked tag; nothing is opened, so no one learns which position was
/// revoked.
fn not_revoked(
    e: &mut Engine,
    macs: &mut Macs,
    tags: &[Arith],
    revoked: &[[bool; TAG_BITS]],
) -> Bits {
    let n = tags.len();
    let auth =
        super::arith::authenticate(e, macs, &Arith::concat(&tags.iter().collect::<Vec<_>>()));
    let bits = to_int(e, &auth.v, 1).planes.pop().unwrap(); // lane p·TAG_BITS + t
                                                            // For revoked r, lane (r, p, t) is 1 where the bits differ.
    let differ: Vec<Bits> = revoked
        .iter()
        .map(|tag| {
            let mask: Vec<bool> = (0..n * TAG_BITS).map(|l| tag[l % TAG_BITS]).collect();
            bits.xor(&Bits::public(&mask))
        })
        .collect();
    let mismatch = or_groups(
        e,
        &Bits::concat(&differ.iter().collect::<Vec<_>>()),
        TAG_BITS,
    ); // lane (r, p)
       // Revoked if some r has no mismatch: alive = AND over r of mismatch.
    let r = revoked.len();
    let by_pos: Vec<usize> = (0..n * r).map(|l| (l % r) * n + l / r).collect(); // lane (p, r)
    or_groups(e, &mismatch.gather(&by_pos).not(), r).not()
}

/// Stage 1: one shared bit per shuffled position, "some eye pairing is
/// close at some shift" ([`STAGE1_NUM`]/[`STAGE1_DEN`]). The counts are dot
/// products on the ring (stored irises as second operands, no MACs
/// needed); only the two signs per lane go back to bits.
fn iris_screen(
    e: &mut Engine,
    macs: &mut Macs,
    layout: &Layout,
    ni: &[RingIris],
    shuffled: &[Arith],
) -> Bits {
    let mut out = Vec::new();
    for chunk in shuffled.chunks(STAGE1_CHUNK) {
        let flats: Vec<Auth> = chunk.iter().map(stored).collect();
        let parts: Vec<Vec<RingIris>> = flats.iter().map(|f| iris_parts(layout, f)).collect();
        let mut pairs = Vec::with_capacity(4 * chunk.len());
        for si in &parts {
            for i in 0..2 {
                for j in 0..2 {
                    pairs.push((&ni[i], &si[j]));
                }
            }
        }
        let (both, shifts) = iris_counts_auth(e, macs, &pairs, DEFAULT_MAX_SHIFT, 2);
        let lanes = both.lanes() / 2;
        let (d, n) = (both.slice(0, lanes), both.slice(lanes, lanes));
        let close = n
            .scale(STAGE1_NUM)
            .sub(&d.scale(STAGE1_DEN))
            .add_const(macs, u64::MAX);
        let enough = n.add_const(macs, (MIN_COMPARED_BITS as u64).wrapping_neg());
        // |3n|, |8d| ≤ 8·2048 < 2¹⁵: 16 bits hold both signs.
        let int = to_int(e, &Arith::concat(&[&close.v, &enough.v]), 16);
        let sign = &int.planes[15];
        let ok = e.and(&sign.slice(0, lanes).not(), &sign.slice(lanes, lanes).not());
        out.push(or_groups(e, &ok, 4 * shifts));
    }
    Bits::concat(&out.iter().collect::<Vec<_>>())
}

/// The committee's whole decision for a new record against every stored
/// person at once:
///
/// 1. decrypt the new record and any candidate given as a record into bit
///    shares, and convert them to authenticated ring values;
/// 2. use the stored ring shares as they are: they only enter products as
///    second operands, whose MACs come from the new record
///    ([`super::arith::stored`]);
/// 3. compare the new person with every candidate in the same rounds
///    (iris counts and MCC on the ring, fusion on bits);
/// 4. OR the candidates' decisions, check both layers (MACs, then AND
///    gates), and open **one bit**: already registered or not.
///
/// The operators learn nothing else, not even which stored person matched.
#[allow(clippy::too_many_arguments)]
pub fn screen(
    e: &mut Engine,
    sk: &SharedSecret,
    cipher: &RecordCipher,
    layout: &Layout,
    new: &Record,
    candidates: &[Candidate],
    threshold: u32,
    coin: [u8; 32],
) -> Result<Screening, Abort> {
    screen_epoch(
        e, sk, cipher, layout, new, None, candidates, threshold, coin,
    )
}

/// The epoch's shuffled store for [`screen_epoch`], and the engines that
/// screen it concurrently: one per group, from [`Engine::fork`] (an
/// operator's each with its own channel). Positions are split into
/// contiguous groups; each group reveals only its own close positions,
/// which are anonymous like all positions, so no group learns more than
/// the screen as a whole.
pub struct Stage1<'a> {
    pub source: &'a dyn PositionSource,
    pub groups: &'a mut [Engine],
    /// Record commitments of epoch members revoked since the shuffle (at
    /// most [`MAX_REVOKED_PER_EPOCH`]): masked obliviously by tag.
    pub revoked: &'a [[u8; 32]],
}

/// The two-stage screen:
///
/// 1. decrypt and convert the new record, as in [`screen`];
/// 2. **stage 1** over `shuffled`, the epoch's shuffled store
///    ([`super::shuffle`]): an iris test per position ([`iris_screen`]);
///    check the MACs (keeping `α`, [`check_macs`]) and the AND gates, then
///    open which positions are close. Positions are anonymous: the
///    operators learn how many are close and, within an epoch, whether two
///    attempts were close to the same one, never which registry entry;
/// 3. **stage 2**: the close positions are decided on both irises alone
///    (fusion with no finger evidence); every `recent` candidate (enrolled
///    since the shuffle) gets the full comparison, as in [`screen`]; one bit
///    is opened for all of them.
///
/// A duplicate whose irises are hidden (patterned lenses) passes stage 1
/// unseen unless it is in `recent`: flagged captures must go through
/// [`screen`] against everyone.
#[allow(clippy::too_many_arguments)]
pub fn screen_epoch(
    e: &mut Engine,
    sk: &SharedSecret,
    cipher: &RecordCipher,
    layout: &Layout,
    new: &Record,
    stage1: Option<Stage1>,
    recent: &[Candidate],
    threshold: u32,
    coin: [u8; 32],
) -> Result<Screening, Abort> {
    let (g0, r0, s0) = (e.and_gates, e.rounds, e.sent_bits);
    let trace = trace::on();
    let mut mark = (trace::Clock::now(), e.and_gates, e.sent_bits);
    let mut phase = |e: &Engine, name: &str| {
        if trace {
            trace::line(&alloc::format!(
                "phase {name:<12} {:>7.2} s {:>11} ANDs {:>9} KiB",
                mark.0.secs(),
                e.and_gates - mark.1,
                (e.sent_bits - mark.2) / 8 / 1024
            ));
        }
        mark = (trace::Clock::now(), e.and_gates, e.sent_bits);
    };
    e.log = Some(Vec::new());
    let mut macs = Macs::new(e);

    // 1. The new record: decrypt and convert.
    let nt = open_record(e, sk, cipher, new).ok_or(Abort::Gate)?;
    let new_flat = to_ring(e, &mut macs, layout, &[nt]).pop().unwrap();
    phase(e, "new record");
    let (ni, nf) = ring_parts(layout, &new_flat);

    // Stage 1 over the shuffled store, in concurrent groups.
    let mut close = Vec::new();
    let mut loaded: Vec<Arith> = Vec::new();
    let (mut g_gates, mut g_rounds, mut g_sent) = (0u64, 0u64, 0u64);
    if let Some(st) = stage1 {
        let n = st.source.len();
        let g = st.groups.len().clamp(1, n.max(1));
        let per = n.div_ceil(g);
        let ni_ref = &ni;
        assert!(
            st.revoked.len() <= MAX_REVOKED_PER_EPOCH,
            "too many revocations for one epoch; reshuffle"
        );
        let revoked_tags: Vec<[bool; TAG_BITS]> = st.revoked.iter().map(member_tag).collect();
        let rt = &revoked_tags;
        type GroupRun<'a> = alloc::boxed::Box<
            dyn FnOnce() -> (Result<Vec<usize>, Abort>, (u64, u64, u64)) + Send + 'a,
        >;
        let jobs: Vec<GroupRun> = st.groups[..g]
            .iter_mut()
            .enumerate()
            .map(|(i, ge)| {
                let (lo, hi) = ((i * per).min(n), ((i + 1) * per).min(n));
                let m = macs.sibling();
                let src = st.source;
                let gc = sub_coin(&coin, &(i as u64).to_le_bytes());
                alloc::boxed::Box::new(move || {
                    let before = (ge.and_gates, ge.rounds, ge.sent_bits);
                    let r = stage1_group(ge, m, layout, ni_ref, src, lo..hi, rt, gc);
                    (
                        r,
                        (
                            ge.and_gates - before.0,
                            ge.rounds - before.1,
                            ge.sent_bits - before.2,
                        ),
                    )
                }) as GroupRun
            })
            .collect();
        let results: Vec<Result<Vec<usize>, Abort>> = run_all(jobs)
            .into_iter()
            .map(|(r, (a, b, c))| {
                g_gates += a;
                g_rounds = g_rounds.max(b);
                g_sent += c;
                r
            })
            .collect();
        for r in results {
            close.extend(r?);
        }
        close.sort_unstable();
        loaded = close
            .iter()
            .map(|&k| st.source.position(k, layout).slice(0, iris_values(layout)))
            .collect();
        phase(e, "stage 1");
    }
    let mut verdicts = Vec::new();
    // Stage 2 for the close positions: both irises decide, as fusion with
    // no finger evidence.
    if !loaded.is_empty() {
        let flats: Vec<Auth> = loaded.iter().map(stored).collect();
        let parts: Vec<Vec<RingIris>> = flats.iter().map(|f| iris_parts(layout, f)).collect();
        let mut pairs = Vec::new();
        for si in &parts {
            for i in 0..2 {
                for j in 0..2 {
                    pairs.push((&ni[i], &si[j]));
                }
            }
        }
        let counts = iris_shift_counts_ring(e, &mut macs, &pairs, DEFAULT_MAX_SHIFT, 2);
        let reference = 0.85 * layout.iris_bits() as f32;
        verdicts.push(fuse_iris_only(
            e,
            loaded.len(),
            &counts,
            reference,
            threshold,
        ));
        phase(e, "stage 2");
    }
    let all: Vec<Candidate> = recent.to_vec();
    let candidates = &all[..];

    // Stage 2 (or the only stage): candidates in chunks, so memory doesn't
    // grow with the registry.
    let mut converted = Vec::new();
    for chunk in candidates.chunks(SCREEN_CHUNK) {
        let mut templates = Vec::new();
        for c in chunk {
            if let Candidate::Record(r) = c {
                templates.push(open_record(e, sk, cipher, r).ok_or(Abort::Gate)?);
            }
        }
        let mut fresh = to_ring(e, &mut macs, layout, &templates).into_iter();
        // Kept shares are only ever second operands: no MACs needed
        // (`arith::stored`).
        let flats: Vec<Auth> = chunk
            .iter()
            .map(|c| match c {
                Candidate::Shares(a) => stored(a),
                Candidate::Record(_) => {
                    let f = fresh.next().unwrap();
                    converted.push(f.v.clone());
                    f
                }
            })
            .collect();
        phase(e, "candidates");
        let parts: Vec<(Vec<RingIris>, Vec<RingFinger>)> =
            flats.iter().map(|f| ring_parts(layout, f)).collect();
        let mut iris_pairs = Vec::new();
        let mut finger_pairs = Vec::new();
        for (si, sf) in &parts {
            for i in 0..2 {
                for j in 0..2 {
                    iris_pairs.push((&ni[i], &si[j]));
                }
            }
            for a in &nf {
                for b in sf {
                    finger_pairs.push((a, b));
                }
            }
        }
        let counts = iris_shift_counts_ring(e, &mut macs, &iris_pairs, DEFAULT_MAX_SHIFT, 2);
        let fingers = mcc_match_ring(e, &mut macs, &finger_pairs, &MccMatchParams::default());
        phase(e, "compare");
        let reference = 0.85 * layout.iris_bits() as f32;
        let score = fuse(
            e,
            chunk.len(),
            &counts,
            reference,
            &fingers,
            layout.fingers,
            layout.fingers,
            threshold,
        );
        verdicts.push(score.duplicate);
        phase(e, "fuse");
    }
    // 4. One bit: any candidate.
    let joined = Bits::concat(&verdicts.iter().collect::<Vec<_>>());
    let duplicate = if joined.lanes == 0 {
        Bits::zero(1)
    } else {
        or_groups(e, &joined, joined.lanes)
    };
    verify_macs(e, &mut macs, coin)?;
    let opened = verify_then_open(e, coin, &duplicate)?;
    phase(e, "verify");
    e.log = None;
    Ok(Screening {
        duplicate: opened[0],
        new_shares: new_flat.v,
        converted,
        close,
        cost: JobCost {
            and_gates: e.and_gates - g0 + g_gates,
            rounds: e.rounds - r0 + g_rounds,
            sent_bits: e.sent_bits - s0 + g_sent,
        },
    })
}

/// This operator's two shares of stored ring values, as kept on disk: the
/// low 16 bits of shares `me` and `me + 1` (every value that matters lives
/// in the low 16 bits, and the sum of truncated shares agrees with the
/// value there).
pub fn shares_to_bytes(me: usize, a: &Arith) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 * a.lanes);
    for p in [me, (me + 1) % 3] {
        for v in &a.parts[p] {
            out.extend_from_slice(&(*v as u16).to_le_bytes());
        }
    }
    out
}

/// The inverse of [`shares_to_bytes`], for `lanes` values.
pub fn shares_from_bytes(me: usize, b: &[u8], lanes: usize) -> Option<Arith> {
    if b.len() != 4 * lanes {
        return None;
    }
    let mut a = Arith::zero(lanes);
    for (k, p) in [me, (me + 1) % 3].into_iter().enumerate() {
        a.parts[p] = b[2 * k * lanes..2 * (k + 1) * lanes]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]) as u64)
            .collect();
    }
    Some(a)
}

/// A synthetic person's matching template, for demos (feature `synth`):
/// irises from texture seeds `1000 + 2·eyes` and `1001 + 2·eyes` (as the
/// SDK's tests), the layout's fingers from masters `9700 + 4·id + k`;
/// `visit` 0 is a clean capture, anything else a harder one (rotation,
/// eyelid, noise; displaced, distorted, dry fingers).
#[cfg(any(test, feature = "synth"))]
pub fn demo_template(layout: &Layout, eyes: u64, id: u64, visit: u64) -> Vec<u8> {
    use crate::fingerprint::mcc::mcc_template;
    use crate::fingerprint::synth::{impression, master, Press, IMP_H, IMP_W};
    use crate::fingerprint::{fingerprint_template, FingerImage};
    use crate::iris::synth::{render, Scene, Texture};
    use crate::iris::{iris_code, Circle, GrayImage, IrisCodeParams};
    let scene = if visit == 0 {
        Scene::standard()
    } else {
        Scene {
            pupil: Circle {
                x: 300.0,
                y: 252.0,
                r: 50.0,
            },
            iris: Circle {
                x: 303.0,
                y: 249.0,
                r: 112.0,
            },
            rotation: 0.04,
            noise: 6.0,
            upper_lid: Some(249.0 - 0.65 * 112.0),
            noise_seed: 7 + visit,
            ..Scene::standard()
        }
    };
    let iris = |t: u64| {
        let px = render(&Texture::new(t), &scene);
        iris_code(
            &GrayImage::new(scene.width, scene.height, &px).unwrap(),
            &IrisCodeParams::default(),
        )
        .unwrap()
        .0
    };
    let irises = [iris(1000 + 2 * eyes), iris(1001 + 2 * eyes)];
    let fingers: Vec<MccTemplate> = (0..layout.fingers as u64)
        .map(|k| {
            let seed = 9700 + 4 * id + k;
            let press = if visit == 0 {
                Press {
                    seed,
                    ..Press::clean()
                }
            } else {
                Press {
                    rotation: 0.15,
                    dx: 10.0,
                    dy: -8.0,
                    distortion: 2.0,
                    noise: 9.0,
                    dry: 0.2,
                    seed: 60 + seed,
                }
            };
            let px = impression(&master(seed), &press);
            mcc_template(
                fingerprint_template(&FingerImage::new(IMP_W, IMP_H, &px).unwrap())
                    .unwrap()
                    .minutiae(),
                &layout.mcc,
            )
        })
        .collect();
    encode_template(layout, &irises, &fingers)
}

/// Run the groups' jobs: concurrently with std, one after another without
/// (every operator runs them in the same order, so they still pair up).
fn run_all<T: Send>(jobs: Vec<alloc::boxed::Box<dyn FnOnce() -> T + Send + '_>>) -> Vec<T> {
    #[cfg(feature = "std")]
    {
        std::thread::scope(|s| {
            let hs: Vec<_> = jobs.into_iter().map(|j| s.spawn(j)).collect();
            hs.into_iter()
                .map(|h| h.join().expect("a stage-1 group panicked"))
                .collect()
        })
    }
    #[cfg(not(feature = "std"))]
    {
        jobs.into_iter().map(|j| j()).collect()
    }
}

/// HUS_MPC_TRACE=1: time and gates per phase, on stderr (std builds only).
mod trace {
    #[cfg(feature = "std")]
    pub fn on() -> bool {
        std::env::var_os("HUS_MPC_TRACE").is_some()
    }
    #[cfg(not(feature = "std"))]
    pub fn on() -> bool {
        false
    }
    #[cfg(feature = "std")]
    pub struct Clock(std::time::Instant);
    #[cfg(not(feature = "std"))]
    pub struct Clock;
    impl Clock {
        #[cfg(feature = "std")]
        pub fn now() -> Self {
            Clock(std::time::Instant::now())
        }
        #[cfg(not(feature = "std"))]
        pub fn now() -> Self {
            Clock
        }
        #[cfg(feature = "std")]
        pub fn secs(&self) -> f64 {
            self.0.elapsed().as_secs_f64()
        }
        #[cfg(not(feature = "std"))]
        pub fn secs(&self) -> f64 {
            0.0
        }
    }
    #[cfg(feature = "std")]
    pub fn line(s: &str) {
        std::eprintln!("{s}");
    }
    #[cfg(not(feature = "std"))]
    pub fn line(_: &str) {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fusion::{threshold, DEFAULT_FALSE_REFUSAL_EXP};
    use rand::SeedableRng;

    use super::demo_template as template;

    #[test]
    #[ignore = "measurement; run with --nocapture"]
    fn stage1_cost_per_position() {
        let layout = Layout::default();
        let cipher = RecordCipher::RECORDS;
        let mut e = Engine::new([110; 32]);
        let (pk, sk) = super::super::custody::dkg(&mut e, &[111; 32], [112; 32]).unwrap();
        let mut rng = rand::rngs::StdRng::seed_from_u64(115);
        let t = threshold(1_000_000, DEFAULT_FALSE_REFUSAL_EXP);
        let r = Record::seal(&pk, &cipher, &template(&layout, 81, 81, 0), &mut rng);
        let one = screen(&mut e, &sk, &cipher, &layout, &r, &[], t, [116; 32])
            .unwrap()
            .new_shares;
        let probe = Record::seal(&pk, &cipher, &template(&layout, 85, 85, 1), &mut rng);
        let mut prev: Option<(u64, u64, f64)> = None;
        for n in [64usize, 320] {
            let ep = Arith::concat(&[&one.slice(0, iris_values(&layout)), &tag_values(&[0; 32])]);
            let store = vec![ep; n];
            let mut groups = vec![e.fork(0, None)];
            let t0 = std::time::Instant::now();
            let s = screen_epoch(
                &mut e,
                &sk,
                &cipher,
                &layout,
                &probe,
                Some(Stage1 {
                    source: &store,
                    groups: &mut groups,
                    revoked: &[],
                }),
                &[],
                t,
                [117; 32],
            )
            .unwrap();
            let secs = t0.elapsed().as_secs_f64();
            assert!(!s.duplicate && s.close.is_empty());
            if let Some((b, g, t)) = prev {
                let k = (n - 64) as f64;
                std::println!(
                    "stage 1 per position, 4 fingers: {:.2} KiB per operator, {:.0} ANDs, {:.1} ms (simulating all three operators)",
                    (s.cost.sent_bits - b) as f64 / 8.0 / 1024.0 / 3.0 / k,
                    (s.cost.and_gates - g) as f64 / k,
                    (secs - t) * 1000.0 / k
                );
            }
            prev = Some((s.cost.sent_bits, s.cost.and_gates, secs));
        }
        // The same 320 positions in 1, 2 and 4 concurrent groups.
        let store =
            vec![Arith::concat(&[&one.slice(0, iris_values(&layout)), &tag_values(&[0; 32])]); 320];
        for g in [1u64, 2, 4] {
            let mut groups: Vec<Engine> = (0..g).map(|i| e.fork(i, None)).collect();
            let t0 = std::time::Instant::now();
            let s = screen_epoch(
                &mut e,
                &sk,
                &cipher,
                &layout,
                &probe,
                Some(Stage1 {
                    source: &store,
                    groups: &mut groups,
                    revoked: &[],
                }),
                &[],
                t,
                [118; 32],
            )
            .unwrap();
            assert!(!s.duplicate && s.close.is_empty());
            std::println!(
                "320 positions in {g} group(s): {:.2} s for the whole job",
                t0.elapsed().as_secs_f64()
            );
        }
    }

    #[test]
    fn the_two_stage_screen() {
        use super::super::arith::Macs;
        use super::super::malicious::verify_macs;
        use super::super::shuffle::shuffle_block;
        let layout = Layout {
            fingers: 2,
            ..Layout::default()
        };
        let cipher = RecordCipher::RECORDS;
        let mut e = Engine::new([90; 32]);
        let (pk, sk) = super::super::custody::dkg(&mut e, &[91; 32], [92; 32]).unwrap();
        let mut rng = rand::rngs::StdRng::seed_from_u64(95);
        let t = threshold(1_000_000, DEFAULT_FALSE_REFUSAL_EXP);
        let seal = |rng: &mut rand::rngs::StdRng, eyes, id, visit| {
            Record::seal(&pk, &cipher, &template(&layout, eyes, id, visit), rng)
        };
        let keep = |a: &Arith| -> Arith {
            let mut b = a.clone();
            b.parts
                .iter_mut()
                .for_each(|p| p.iter_mut().for_each(|v| *v &= 0xffff));
            b
        };
        // Four enrolled people, their kept shares shuffled for the epoch.
        let enrolled: Vec<Arith> = [80u64, 81, 82, 83]
            .iter()
            .enumerate()
            .map(|(k, &id)| {
                let r = seal(&mut rng, id, id, 0);
                keep(
                    &screen(
                        &mut e,
                        &sk,
                        &cipher,
                        &layout,
                        &r,
                        &[],
                        t,
                        [100 + k as u8; 32],
                    )
                    .unwrap()
                    .new_shares,
                )
            })
            .collect();
        let mut macs = Macs::new(&mut e);
        // The epoch holds irises only.
        // Member k's record commitment, for its tag: [k; 32] here.
        let irises: Vec<Arith> = enrolled
            .iter()
            .enumerate()
            .map(|(k, a)| {
                Arith::concat(&[
                    &a.slice(0, iris_values(&layout)),
                    &tag_values(&[k as u8; 32]),
                ])
            })
            .collect();
        let shuffled: Vec<Arith> = shuffle_block(&mut e, &mut macs, &irises, b"test epoch", 0)
            .iter()
            .map(keep)
            .collect();
        verify_macs(&mut e, &mut macs, [96; 32]).unwrap();

        let again = seal(&mut rng, 80, 80, 1);
        let mut groups: Vec<Engine> = (0..3).map(|g| e.fork(g, None)).collect();
        let s = screen_epoch(
            &mut e,
            &sk,
            &cipher,
            &layout,
            &again,
            Some(Stage1 {
                source: &shuffled,
                groups: &mut groups,
                revoked: &[],
            }),
            &[],
            t,
            [97; 32],
        )
        .unwrap();
        assert!(s.duplicate, "the same person, found through stage 1");
        assert_eq!(s.close.len(), 1, "one close position: {:?}", s.close);
        let one = s.cost;
        let stranger = seal(&mut rng, 84, 84, 1);
        let s = screen_epoch(
            &mut e,
            &sk,
            &cipher,
            &layout,
            &stranger,
            Some(Stage1 {
                source: &shuffled,
                groups: &mut groups,
                revoked: &[],
            }),
            &[],
            t,
            [98; 32],
        )
        .unwrap();
        assert!(
            !s.duplicate && s.close.is_empty(),
            "a stranger: nothing close ({:?})",
            s.close
        );
        let none = s.cost;
        // Enrolled since the shuffle: compared in full as recent.
        let others: Vec<Arith> = shuffled
            .iter()
            .filter(|a| !a.parts.is_empty())
            .cloned()
            .collect();
        let without: Vec<Arith> = others
            .into_iter()
            .enumerate()
            .filter(|(k, _)| *k != 0)
            .map(|(_, a)| a)
            .collect();
        let s = screen_epoch(
            &mut e,
            &sk,
            &cipher,
            &layout,
            &again,
            Some(Stage1 {
                source: &without,
                groups: &mut groups,
                revoked: &[],
            }),
            &[Candidate::Shares(&enrolled[0])],
            t,
            [99; 32],
        )
        .unwrap();
        assert!(s.duplicate, "found among the recent");
        // Person 80 (member 0) revoked since the shuffle: masked by tag, so
        // their return finds nothing close, and a stranger is unaffected.
        let s = screen_epoch(
            &mut e,
            &sk,
            &cipher,
            &layout,
            &again,
            Some(Stage1 {
                source: &shuffled,
                groups: &mut groups,
                revoked: &[[0; 32]],
            }),
            &[],
            t,
            [103; 32],
        )
        .unwrap();
        assert!(
            !s.duplicate && s.close.is_empty(),
            "a revoked member no longer counts ({:?})",
            s.close
        );
        let s = screen_epoch(
            &mut e,
            &sk,
            &cipher,
            &layout,
            &again,
            Some(Stage1 {
                source: &shuffled,
                groups: &mut groups,
                revoked: &[[1; 32], [9; 32]],
            }),
            &[],
            t,
            [104; 32],
        )
        .unwrap();
        assert!(
            s.duplicate && s.close.len() == 1,
            "other revocations leave person 80 in place"
        );
        // Behind patterned lenses: stage 1 can't see the irises, so only the
        // full screen (the flagged path) catches it.
        let lenses = seal(&mut rng, 95, 80, 1);
        let s = screen_epoch(
            &mut e,
            &sk,
            &cipher,
            &layout,
            &lenses,
            Some(Stage1 {
                source: &shuffled,
                groups: &mut groups,
                revoked: &[],
            }),
            &[],
            t,
            [101; 32],
        )
        .unwrap();
        assert!(
            !s.duplicate && s.close.is_empty(),
            "lenses pass the two-stage screen: the residual risk"
        );
        let all: Vec<Candidate> = enrolled.iter().map(Candidate::Shares).collect();
        assert!(
            screen(&mut e, &sk, &cipher, &layout, &lenses, &all, t, [102; 32])
                .unwrap()
                .duplicate,
            "the flagged path catches it"
        );
        std::println!(
            "two-stage, 4 shuffled positions, 2 fingers: nothing close {} KiB, {} ANDs; one close {} KiB, {} ANDs (all three operators)",
            none.sent_bits / 8 / 1024,
            none.and_gates,
            one.sent_bits / 8 / 1024,
            one.and_gates
        );
    }

    #[test]
    fn a_simulated_committee_matches_records_from_the_chain() {
        let layout = Layout {
            fingers: 2,
            ..Layout::default()
        };
        let cipher = RecordCipher::RECORDS;
        let mut e = Engine::new([70; 32]);
        let (pk, sk) = super::super::custody::dkg(&mut e, &[71; 32], [72; 32]).unwrap();
        let mut rng = rand::rngs::StdRng::seed_from_u64(75);
        let stored = Record::seal(&pk, &cipher, &template(&layout, 80, 80, 0), &mut rng);
        let again = Record::seal(&pk, &cipher, &template(&layout, 80, 80, 1), &mut rng);
        let stranger = Record::seal(&pk, &cipher, &template(&layout, 81, 81, 1), &mut rng);
        assert_eq!(Record::from_bytes(&again.to_bytes()).unwrap(), again);
        // Only a body of the job's layout is taken.
        let lay = Layout::default();
        let fit = Record {
            capsule: vec![0; CIPHERTEXT_BYTES],
            nonce: [0; 12],
            body: vec![0; lay.bytes()],
        };
        assert!(Record::from_bytes_for(&fit.to_bytes(), &lay).is_some());
        for n in [lay.bytes() - 1, lay.bytes() + 1] {
            let off = Record {
                body: vec![0; n],
                ..fit.clone()
            };
            assert!(
                Record::from_bytes(&off.to_bytes()).is_some()
                    && Record::from_bytes_for(&off.to_bytes(), &lay).is_none()
            );
        }
        let three = Layout {
            fingers: 3,
            ..Layout::default()
        };
        assert!(
            Record::from_bytes_for(&fit.to_bytes(), &three).is_none(),
            "a four-finger record in a three-finger registry"
        );
        let t = threshold(1_000_000, DEFAULT_FALSE_REFUSAL_EXP);
        let (dup, cost) =
            match_records(&mut e, &sk, &cipher, &layout, &stored, &again, t, [76; 32]).unwrap();
        assert!(dup, "the same person");
        assert!(cost.and_gates > 0);
        let (dup, _) = match_records(
            &mut e, &sk, &cipher, &layout, &stored, &stranger, t, [77; 32],
        )
        .unwrap();
        assert!(!dup, "a stranger");

        // The same decisions with the sums of products on the ring.
        let (dup, ring) =
            match_records_ring(&mut e, &sk, &cipher, &layout, &stored, &again, t, [78; 32])
                .unwrap();
        assert!(dup, "the same person, on the ring");
        let (dup, _) = match_records_ring(
            &mut e, &sk, &cipher, &layout, &stored, &stranger, t, [79; 32],
        )
        .unwrap();
        assert!(!dup, "a stranger, on the ring");
        // Screening: the first time from records, then from kept shares
        // (truncated to 16 bits as on disk), several candidates at once.
        let keep = |a: &Arith| -> Arith {
            let mut b = a.clone();
            b.parts
                .iter_mut()
                .for_each(|p| p.iter_mut().for_each(|v| *v &= 0xffff));
            b
        };
        let first = screen(&mut e, &sk, &cipher, &layout, &stored, &[], t, [80; 32]).unwrap();
        assert!(!first.duplicate, "no one to match");
        let stored_shares = keep(&first.new_shares);
        let s = screen(
            &mut e,
            &sk,
            &cipher,
            &layout,
            &stranger,
            &[Candidate::Shares(&stored_shares)],
            t,
            [81; 32],
        )
        .unwrap();
        assert!(!s.duplicate, "a stranger against kept shares");
        let stranger_shares = keep(&s.new_shares);
        let s = screen(
            &mut e,
            &sk,
            &cipher,
            &layout,
            &again,
            &[
                Candidate::Shares(&stranger_shares),
                Candidate::Shares(&stored_shares),
            ],
            t,
            [82; 32],
        )
        .unwrap();
        assert!(s.duplicate, "the same person, second of two candidates");
        let kept_cost = s.cost;
        let s = screen(
            &mut e,
            &sk,
            &cipher,
            &layout,
            &again,
            &[
                Candidate::Shares(&stranger_shares),
                Candidate::Record(&stored),
            ],
            t,
            [83; 32],
        )
        .unwrap();
        assert!(s.duplicate, "the same person, from the record");
        assert_eq!(s.converted.len(), 1);
        let s = screen(
            &mut e,
            &sk,
            &cipher,
            &layout,
            &again,
            &[Candidate::Shares(&stranger_shares)],
            t,
            [84; 32],
        )
        .unwrap();
        assert!(!s.duplicate, "only the stranger");
        std::println!(
            "screening 2 kept candidates with 2 fingers: {} ANDs, {} KiB in all",
            kept_cost.and_gates,
            kept_cost.sent_bits / 8 / 1024
        );
        std::println!(
            "2 fingers, both records decrypted and verified: bits {} ANDs, {} KiB; ring {} ANDs, {} KiB",
            cost.and_gates,
            cost.sent_bits / 8 / 1024,
            ring.and_gates,
            ring.sent_bits / 8 / 1024
        );
    }
}

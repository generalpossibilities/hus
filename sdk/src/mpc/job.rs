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

use super::cipher::{decrypt_into_shares as body_into_shares, lowmc_keystream};
use super::custody::{cipher_key, decrypt_into_shares, SharedSecret};
use super::fusion::fuse;
use super::iris::{iris_shift_counts, iris_shift_counts_ring, to_ring_irises, RingIris, SharedIris};
use super::arith::{auth_from_bits, authenticate, Arith, Auth, Macs};
use super::malicious::{verify_macs, verify_then_open, Abort};
use super::mcc::{mcc_match, mcc_match_ring, or_groups, to_ring_fingers, RingFinger, SharedFinger};
use super::rss::{Bits, Engine};
use crate::cipher::lowmc::LowMc;
use crate::fingerprint::mcc::{MccMatchParams, MccParams, MccTemplate};
use crate::iris::{IrisCode, DEFAULT_MAX_SHIFT};
use crate::lattice::saber::{self, Ciphertext, CIPHERTEXT_BYTES};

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
        Layout { iris_rows: 8, iris_row_bits: 256, fingers: 4, mcc: MccParams::default() }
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
pub fn encode_template(layout: &Layout, irises: &[IrisCode; 2], fingers: &[MccTemplate]) -> Vec<u8> {
    assert_eq!(fingers.len(), layout.fingers);
    let mut bits: Vec<bool> = Vec::with_capacity(layout.bits());
    for c in irises {
        let b = c.bits();
        assert_eq!((b.rows(), b.row_bits()), (layout.iris_rows, layout.iris_row_bits));
        let all = |f: &dyn Fn(Option<bool>) -> bool| -> Vec<bool> {
            (0..b.rows()).flat_map(|r| (0..b.row_bits()).map(move |p| (r, p))).map(|(r, p)| f(b.bit(r, p))).collect()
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
    pub fn seal(pk: &saber::PublicKey, cipher: &LowMc, template: &[u8], rng: &mut impl rand::RngCore) -> Self {
        let mut key = [0u8; 32];
        let mut nonce = [0u8; 12];
        let mut coins = [0u8; 32];
        rng.fill_bytes(&mut key);
        rng.fill_bytes(&mut nonce);
        rng.fill_bytes(&mut coins);
        let capsule = saber::encrypt(pk, &key, &coins).to_bytes();
        let body = cipher.ctr(&key[..16].try_into().unwrap(), &nonce, template);
        Record { capsule, nonce, body }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.capsule.clone();
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.body);
        out
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() < CIPHERTEXT_BYTES + 12 {
            return None;
        }
        Some(Record {
            capsule: b[..CIPHERTEXT_BYTES].to_vec(),
            nonce: b[CIPHERTEXT_BYTES..CIPHERTEXT_BYTES + 12].try_into().unwrap(),
            body: b[CIPHERTEXT_BYTES + 12..].to_vec(),
        })
    }
}

/// Decrypt a record into template shares (lane `8·byte + bit`).
pub fn open_record(e: &mut Engine, sk: &SharedSecret, cipher: &LowMc, r: &Record) -> Option<Bits> {
    let ct = Ciphertext::from_bytes(&r.capsule)?;
    let key = decrypt_into_shares(e, sk, &ct);
    let ks = lowmc_keystream(e, cipher, &cipher_key(&key), &r.nonce, r.body.len().div_ceil(16));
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
            SharedFinger { planes: (0..nb).map(|t| bits.gather(&(0..m).map(|c| at + c * nb + t).collect::<Vec<_>>())).collect() }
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
    cipher: &LowMc,
    layout: &Layout,
    stored: &Record,
    new: &Record,
    threshold: u32,
    coin: [u8; 32],
) -> Result<(bool, JobCost), Abort> {
    let (g0, r0, s0) = (e.and_gates, e.rounds, e.sent_bits);
    // HUS_MPC_TRACE=1: time and gates per phase, on stderr.
    let trace = std::env::var_os("HUS_MPC_TRACE").is_some();
    let mut mark = (std::time::Instant::now(), e.and_gates, e.rounds);
    let mut phase = |e: &Engine, name: &str| {
        if trace {
            eprintln!("phase {name:<10} {:>7.2} s {:>11} ANDs {:>4} rounds", mark.0.elapsed().as_secs_f64(), e.and_gates - mark.1, e.rounds - mark.2);
        }
        mark = (std::time::Instant::now(), e.and_gates, e.rounds);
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
    let score = fuse(e, 1, &counts, reference, &fingers, nf.len(), sf.len(), threshold);
    phase(e, "fuse");
    let opened = verify_then_open(e, coin, &score.duplicate)?;
    phase(e, "verify");
    e.log = None;
    Ok((opened[0], JobCost { and_gates: e.and_gates - g0, rounds: e.rounds - r0, sent_bits: e.sent_bits - s0 }))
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
    cipher: &LowMc,
    layout: &Layout,
    stored: &Record,
    new: &Record,
    threshold: u32,
    coin: [u8; 32],
) -> Result<(bool, JobCost), Abort> {
    let (g0, r0, s0) = (e.and_gates, e.rounds, e.sent_bits);
    let trace = std::env::var_os("HUS_MPC_TRACE").is_some();
    let mut mark = (std::time::Instant::now(), e.and_gates, e.sent_bits);
    let mut phase = |e: &Engine, name: &str| {
        if trace {
            eprintln!(
                "phase {name:<10} {:>7.2} s {:>11} ANDs {:>9} KiB",
                mark.0.elapsed().as_secs_f64(),
                e.and_gates - mark.1,
                (e.sent_bits - mark.2) / 8 / 1024
            );
        }
        mark = (std::time::Instant::now(), e.and_gates, e.sent_bits);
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
    let finger_pairs: Vec<(&RingFinger, &RingFinger)> = rnf.iter().flat_map(|a| rsf.iter().map(move |b| (a, b))).collect();
    let counts = iris_shift_counts_ring(e, &mut macs, &iris_pairs, DEFAULT_MAX_SHIFT, 2);
    phase(e, "iris");
    let fingers = mcc_match_ring(e, &mut macs, &finger_pairs, &MccMatchParams::default());
    phase(e, "mcc");
    let reference = 0.85 * layout.iris_bits() as f32;
    let score = fuse(e, 1, &counts, reference, &fingers, nf.len(), sf.len(), threshold);
    phase(e, "fuse");
    verify_macs(e, &mut macs, coin)?;
    phase(e, "macs");
    let opened = verify_then_open(e, coin, &score.duplicate)?;
    phase(e, "verify");
    e.log = None;
    Ok((opened[0], JobCost { and_gates: e.and_gates - g0, rounds: e.rounds - r0, sent_bits: e.sent_bits - s0 }))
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
    let parts: Vec<([SharedIris; 2], Vec<SharedFinger>)> = templates.iter().map(|t| split(layout, t)).collect();
    let codes = Bits::concat(&parts.iter().flat_map(|(i, _)| i.iter().map(|x| &x.code)).collect::<Vec<_>>());
    let masks = Bits::concat(&parts.iter().flat_map(|(i, _)| i.iter().map(|x| &x.mask)).collect::<Vec<_>>());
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
    ring.chunks(per).map(|c| Auth::concat(&c.iter().collect::<Vec<_>>())).collect()
}

/// The irises and fingers of a template's ring values.
fn ring_parts(layout: &Layout, flat: &Auth) -> (Vec<RingIris>, Vec<RingFinger>) {
    let (ib, nb, m) = (layout.iris_bits(), layout.mcc.bits(), layout.mcc.max_cylinders);
    let irises = (0..2)
        .map(|eye| RingIris {
            rows: layout.iris_rows,
            row_bits: layout.iris_row_bits,
            masked: flat.slice(2 * eye * ib, ib),
            mask: flat.slice((2 * eye + 1) * ib, ib),
        })
        .collect();
    let fingers = (0..layout.fingers)
        .map(|f| RingFinger { planes: (0..nb).map(|t| flat.slice(4 * ib + (f * nb + t) * m, m)).collect() })
        .collect();
    (irises, fingers)
}

/// A stored person to compare against: ring shares kept from an earlier
/// job, or the encrypted record when there are none (or they can't be
/// used), to be converted now.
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
    pub cost: JobCost,
}

/// The committee's whole decision for a new record against every stored
/// person at once:
///
/// 1. decrypt the new record and any candidate given as a record into bit
///    shares, and convert them to authenticated ring values;
/// 2. authenticate the stored ring shares under this job's fresh `α`;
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
    cipher: &LowMc,
    layout: &Layout,
    new: &Record,
    candidates: &[Candidate],
    threshold: u32,
    coin: [u8; 32],
) -> Result<Screening, Abort> {
    let (g0, r0, s0) = (e.and_gates, e.rounds, e.sent_bits);
    let trace = std::env::var_os("HUS_MPC_TRACE").is_some();
    let mut mark = (std::time::Instant::now(), e.and_gates, e.sent_bits);
    let mut phase = |e: &Engine, name: &str| {
        if trace {
            eprintln!(
                "phase {name:<12} {:>7.2} s {:>11} ANDs {:>9} KiB",
                mark.0.elapsed().as_secs_f64(),
                e.and_gates - mark.1,
                (e.sent_bits - mark.2) / 8 / 1024
            );
        }
        mark = (std::time::Instant::now(), e.and_gates, e.sent_bits);
    };
    e.log = Some(Vec::new());
    let mut macs = Macs::new(e);

    // 1. The new record: decrypt and convert.
    let nt = open_record(e, sk, cipher, new).ok_or(Abort::Gate)?;
    let new_flat = to_ring(e, &mut macs, layout, &[nt]).pop().unwrap();
    phase(e, "new record");
    let (ni, nf) = ring_parts(layout, &new_flat);

    // 2–3. Candidates in chunks, so memory doesn't grow with the registry.
    let mut converted = Vec::new();
    let mut verdicts = Vec::new();
    for chunk in candidates.chunks(SCREEN_CHUNK) {
        let mut templates = Vec::new();
        for c in chunk {
            if let Candidate::Record(r) = c {
                templates.push(open_record(e, sk, cipher, r).ok_or(Abort::Gate)?);
            }
        }
        let mut fresh = to_ring(e, &mut macs, layout, &templates).into_iter();
        let stored: Vec<&Arith> = chunk.iter().filter_map(|c| if let Candidate::Shares(a) = c { Some(*a) } else { None }).collect();
        let mut authed = Vec::new();
        if !stored.is_empty() {
            let all = authenticate(e, &mut macs, &Arith::concat(&stored));
            let n = ring_values(layout);
            authed = (0..stored.len()).map(|k| all.slice(k * n, n)).collect();
        }
        let mut authed = authed.into_iter();
        let flats: Vec<Auth> = chunk
            .iter()
            .map(|c| match c {
                Candidate::Shares(_) => authed.next().unwrap(),
                Candidate::Record(_) => {
                    let f = fresh.next().unwrap();
                    converted.push(f.v.clone());
                    f
                }
            })
            .collect();
        phase(e, "candidates");
        let parts: Vec<(Vec<RingIris>, Vec<RingFinger>)> = flats.iter().map(|f| ring_parts(layout, f)).collect();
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
        let score = fuse(e, chunk.len(), &counts, reference, &fingers, layout.fingers, layout.fingers, threshold);
        verdicts.push(score.duplicate);
        phase(e, "fuse");
    }
    // 4. One bit: any candidate.
    let n_cand = candidates.len();
    let duplicate =
        if n_cand == 0 { Bits::zero(1) } else { or_groups(e, &Bits::concat(&verdicts.iter().collect::<Vec<_>>()), n_cand) };
    verify_macs(e, &mut macs, coin)?;
    let opened = verify_then_open(e, coin, &duplicate)?;
    phase(e, "verify");
    e.log = None;
    Ok(Screening {
        duplicate: opened[0],
        new_shares: new_flat.v,
        converted,
        cost: JobCost { and_gates: e.and_gates - g0, rounds: e.rounds - r0, sent_bits: e.sent_bits - s0 },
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
        a.parts[p] = b[2 * k * lanes..2 * (k + 1) * lanes].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]]) as u64).collect();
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
            pupil: Circle { x: 300.0, y: 252.0, r: 50.0 },
            iris: Circle { x: 303.0, y: 249.0, r: 112.0 },
            rotation: 0.04,
            noise: 6.0,
            upper_lid: Some(249.0 - 0.65 * 112.0),
            noise_seed: 7 + visit,
            ..Scene::standard()
        }
    };
    let iris = |t: u64| {
        let px = render(&Texture::new(t), &scene);
        iris_code(&GrayImage::new(scene.width, scene.height, &px).unwrap(), &IrisCodeParams::default()).unwrap().0
    };
    let irises = [iris(1000 + 2 * eyes), iris(1001 + 2 * eyes)];
    let fingers: Vec<MccTemplate> = (0..layout.fingers as u64)
        .map(|k| {
            let seed = 9700 + 4 * id + k;
            let press = if visit == 0 {
                Press { seed, ..Press::clean() }
            } else {
                Press { rotation: 0.15, dx: 10.0, dy: -8.0, distortion: 2.0, noise: 9.0, dry: 0.2, seed: 60 + seed }
            };
            let px = impression(&master(seed), &press);
            mcc_template(fingerprint_template(&FingerImage::new(IMP_W, IMP_H, &px).unwrap()).unwrap().minutiae(), &layout.mcc)
        })
        .collect();
    encode_template(layout, &irises, &fingers)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fusion::{threshold, DEFAULT_FALSE_REFUSAL_EXP};
    use rand::SeedableRng;

    use super::demo_template as template;

    #[test]
    fn a_simulated_committee_matches_records_from_the_chain() {
        let layout = Layout { fingers: 2, ..Layout::default() };
        let cipher = LowMc::prototype(25);
        let mut e = Engine::new([70; 32]);
        let (pk, sk) = super::super::custody::dkg(&mut e, &[71; 32], &[[72; 32], [73; 32], [74; 32]]);
        let mut rng = rand::rngs::StdRng::seed_from_u64(75);
        let stored = Record::seal(&pk, &cipher, &template(&layout, 80, 80, 0), &mut rng);
        let again = Record::seal(&pk, &cipher, &template(&layout, 80, 80, 1), &mut rng);
        let stranger = Record::seal(&pk, &cipher, &template(&layout, 81, 81, 1), &mut rng);
        assert_eq!(Record::from_bytes(&again.to_bytes()).unwrap(), again);
        let t = threshold(1_000_000, DEFAULT_FALSE_REFUSAL_EXP);
        let (dup, cost) = match_records(&mut e, &sk, &cipher, &layout, &stored, &again, t, [76; 32]).unwrap();
        assert!(dup, "the same person");
        assert!(cost.and_gates > 0);
        let (dup, _) = match_records(&mut e, &sk, &cipher, &layout, &stored, &stranger, t, [77; 32]).unwrap();
        assert!(!dup, "a stranger");

        // The same decisions with the sums of products on the ring.
        let (dup, ring) = match_records_ring(&mut e, &sk, &cipher, &layout, &stored, &again, t, [78; 32]).unwrap();
        assert!(dup, "the same person, on the ring");
        let (dup, _) = match_records_ring(&mut e, &sk, &cipher, &layout, &stored, &stranger, t, [79; 32]).unwrap();
        assert!(!dup, "a stranger, on the ring");
        // Screening: the first time from records, then from kept shares
        // (truncated to 16 bits as on disk), several candidates at once.
        let keep = |a: &Arith| -> Arith {
            let mut b = a.clone();
            b.parts.iter_mut().for_each(|p| p.iter_mut().for_each(|v| *v &= 0xffff));
            b
        };
        let first = screen(&mut e, &sk, &cipher, &layout, &stored, &[], t, [80; 32]).unwrap();
        assert!(!first.duplicate, "no one to match");
        let stored_shares = keep(&first.new_shares);
        let s = screen(&mut e, &sk, &cipher, &layout, &stranger, &[Candidate::Shares(&stored_shares)], t, [81; 32]).unwrap();
        assert!(!s.duplicate, "a stranger against kept shares");
        let stranger_shares = keep(&s.new_shares);
        let s = screen(&mut e, &sk, &cipher, &layout, &again, &[Candidate::Shares(&stranger_shares), Candidate::Shares(&stored_shares)], t, [82; 32]).unwrap();
        assert!(s.duplicate, "the same person, second of two candidates");
        let kept_cost = s.cost;
        let s = screen(&mut e, &sk, &cipher, &layout, &again, &[Candidate::Shares(&stranger_shares), Candidate::Record(&stored)], t, [83; 32]).unwrap();
        assert!(s.duplicate, "the same person, from the record");
        assert_eq!(s.converted.len(), 1);
        let s = screen(&mut e, &sk, &cipher, &layout, &again, &[Candidate::Shares(&stranger_shares)], t, [84; 32]).unwrap();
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

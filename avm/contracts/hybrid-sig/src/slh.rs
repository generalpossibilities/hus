//! SLH-DSA-SHA2-128s verification (FIPS 205, pure mode, empty context) over
//! a caller-supplied SHA-256, so a contract can hash through the runtime's
//! precompile instead of SHA-256 compiled to WASM.
//!
//! Verification only; it follows FIPS 205's algorithms 4, 5, 8, 11, 13, 17,
//! 20 and 24 step by step, under the same names. The tests check it against
//! RustCrypto's `slh-dsa` on valid and tampered signatures.
//!
//! Every tweakable hash for this parameter set is
//! `SHA-256(PK.seed ‖ 0⁴⁸ ‖ ADRSᶜ ‖ input)[..16]`; `Hasher` keeps the
//! 64-byte prefix in place and writes only the address and the input.

use alloc::vec::Vec;

const N: usize = 16;
const H_PRIME: usize = 9;
const D: usize = 7;
const A: usize = 12;
const K: usize = 14;
const LG_W: usize = 4;
const W: u32 = 16;
const LEN1: usize = 32;
const LEN2: usize = 3;
const LEN: usize = LEN1 + LEN2;
const M: usize = 30;

pub const PK_BYTES: usize = 2 * N;
const FORS_BYTES: usize = K * (A + 1) * N;
const XMSS_BYTES: usize = (LEN + H_PRIME) * N;
pub const SIG_BYTES: usize = N + FORS_BYTES + D * XMSS_BYTES;

// Address types (FIPS 205 table 1).
const WOTS_HASH: u8 = 0;
const WOTS_PK: u8 = 1;
const TREE: u8 = 2;
const FORS_TREE: u8 = 3;
const FORS_ROOTS: u8 = 4;

/// The compressed address ADRSᶜ (22 bytes): layer (1) ‖ tree (8) ‖ type (1)
/// ‖ three words: key pair, chain or tree height, hash or tree index.
#[derive(Clone, Copy)]
struct Adrs([u8; 22]);

impl Adrs {
    fn word(&mut self, i: usize, v: u32) {
        self.0[10 + 4 * i..14 + 4 * i].copy_from_slice(&v.to_be_bytes());
    }
    fn get(&self, i: usize) -> u32 {
        u32::from_be_bytes(self.0[10 + 4 * i..14 + 4 * i].try_into().unwrap())
    }
    fn set_layer(&mut self, l: u8) {
        self.0[0] = l;
    }
    fn set_tree(&mut self, t: u64) {
        self.0[1..9].copy_from_slice(&t.to_be_bytes());
    }
    fn set_type_and_clear(&mut self, t: u8) {
        self.0[9] = t;
        self.0[10..].fill(0);
    }
    fn set_key_pair(&mut self, v: u32) {
        self.word(0, v);
    }
    fn key_pair(&self) -> u32 {
        self.get(0)
    }
    fn set_chain(&mut self, v: u32) {
        self.word(1, v);
    }
    fn set_hash(&mut self, v: u32) {
        self.word(2, v);
    }
    fn set_tree_height(&mut self, v: u32) {
        self.word(1, v);
    }
    fn set_tree_index(&mut self, v: u32) {
        self.word(2, v);
    }
    fn tree_index(&self) -> u32 {
        self.get(2)
    }
}

const PREFIX: usize = 64;
const AT: usize = PREFIX + 22;

struct Hasher<'a, S: Fn(&[u8]) -> [u8; 32]> {
    sha256: &'a S,
    /// PK.seed ‖ 0⁴⁸ ‖ ADRSᶜ ‖ input; long enough for T_len.
    buf: Vec<u8>,
}

impl<S: Fn(&[u8]) -> [u8; 32]> Hasher<'_, S> {
    /// F, H and T_l alike: Trunc_n(SHA-256(PK.seed ‖ 0⁴⁸ ‖ ADRSᶜ ‖ input)).
    fn hash(&mut self, adrs: &Adrs, parts: &[&[u8]]) -> [u8; N] {
        self.buf[PREFIX..AT].copy_from_slice(&adrs.0);
        let mut end = AT;
        for p in parts {
            self.buf[end..end + p.len()].copy_from_slice(p);
            end += p.len();
        }
        (self.sha256)(&self.buf[..end])[..N].try_into().unwrap()
    }

    /// Algorithm 5: `s` steps of the chain from position `i`.
    fn chain(&mut self, x: &[u8], i: u32, s: u32, adrs: &mut Adrs) -> [u8; N] {
        let mut tmp: [u8; N] = x.try_into().unwrap();
        for j in i..i + s {
            adrs.set_hash(j);
            tmp = self.hash(adrs, &[&tmp]);
        }
        tmp
    }

    /// Algorithm 8: a WOTS+ public key from a signature of `msg`.
    fn wots_pk_from_sig(&mut self, sig: &[u8], msg: &[u8; N], adrs: &mut Adrs) -> [u8; N] {
        let mut digits = [0u32; LEN];
        base_2b(msg, LG_W, &mut digits[..LEN1]);
        let mut csum: u32 = digits[..LEN1].iter().map(|&d| W - 1 - d).sum();
        csum <<= (8 - (LEN2 * LG_W) % 8) % 8;
        base_2b(&(csum as u16).to_be_bytes(), LG_W, &mut digits[LEN1..]);
        let mut tmp = [0u8; LEN * N];
        for i in 0..LEN {
            adrs.set_chain(i as u32);
            let c = self.chain(&sig[i * N..(i + 1) * N], digits[i], W - 1 - digits[i], adrs);
            tmp[i * N..(i + 1) * N].copy_from_slice(&c);
        }
        let mut pk_adrs = *adrs;
        pk_adrs.set_type_and_clear(WOTS_PK);
        pk_adrs.set_key_pair(adrs.key_pair());
        self.hash(&pk_adrs, &[&tmp])
    }

    /// Climbs an authentication path from `node` at leaf `idx`; `adrs` has
    /// its type, key pair and starting tree index set (algorithms 11, 17).
    fn climb(
        &mut self,
        mut node: [u8; N],
        idx: u32,
        auth: &[u8],
        height: usize,
        adrs: &mut Adrs,
    ) -> [u8; N] {
        for k in 0..height {
            adrs.set_tree_height(k as u32 + 1);
            let a = &auth[k * N..(k + 1) * N];
            node = if (idx >> k) & 1 == 0 {
                adrs.set_tree_index(adrs.tree_index() / 2);
                self.hash(adrs, &[&node, a])
            } else {
                adrs.set_tree_index((adrs.tree_index() - 1) / 2);
                self.hash(adrs, &[a, &node])
            };
        }
        node
    }

    /// Algorithm 11: an XMSS root from a signature of `msg` at leaf `idx`.
    fn xmss_pk_from_sig(
        &mut self,
        idx: u32,
        sig: &[u8],
        msg: &[u8; N],
        adrs: &mut Adrs,
    ) -> [u8; N] {
        adrs.set_type_and_clear(WOTS_HASH);
        adrs.set_key_pair(idx);
        let node = self.wots_pk_from_sig(&sig[..LEN * N], msg, adrs);
        adrs.set_type_and_clear(TREE);
        adrs.set_tree_index(idx);
        self.climb(node, idx, &sig[LEN * N..], H_PRIME, adrs)
    }

    /// Algorithm 13: the hypertree, from the FORS key up to the root.
    fn ht_verify(
        &mut self,
        msg: &[u8; N],
        sig: &[u8],
        mut idx_tree: u64,
        mut idx_leaf: u32,
        root: &[u8],
    ) -> bool {
        let mut adrs = Adrs([0; 22]);
        adrs.set_tree(idx_tree);
        let mut node = self.xmss_pk_from_sig(idx_leaf, &sig[..XMSS_BYTES], msg, &mut adrs);
        for j in 1..D {
            idx_leaf = (idx_tree & ((1 << H_PRIME) - 1)) as u32;
            idx_tree >>= H_PRIME;
            adrs.set_layer(j as u8);
            adrs.set_tree(idx_tree);
            node = self.xmss_pk_from_sig(
                idx_leaf,
                &sig[j * XMSS_BYTES..(j + 1) * XMSS_BYTES],
                &node,
                &mut adrs,
            );
        }
        node[..] == *root
    }

    /// Algorithm 17: the FORS public key from a signature of `md`.
    fn fors_pk_from_sig(&mut self, sig: &[u8], md: &[u8], adrs: &mut Adrs) -> [u8; N] {
        let mut indices = [0u32; K];
        base_2b(md, A, &mut indices);
        let mut roots = [0u8; K * N];
        for (i, &idx) in indices.iter().enumerate() {
            let at = i * (A + 1) * N;
            adrs.set_tree_height(0);
            adrs.set_tree_index(((i as u32) << A) + idx);
            let leaf = self.hash(adrs, &[&sig[at..at + N]]);
            let root = self.climb(leaf, idx, &sig[at + N..at + (A + 1) * N], A, adrs);
            roots[i * N..(i + 1) * N].copy_from_slice(&root);
        }
        let mut pk_adrs = *adrs;
        pk_adrs.set_type_and_clear(FORS_ROOTS);
        pk_adrs.set_key_pair(adrs.key_pair());
        self.hash(&pk_adrs, &[&roots])
    }
}

/// Algorithm 4: `out.len()` base-2^b digits of `x`, most significant first.
fn base_2b(x: &[u8], b: usize, out: &mut [u32]) {
    let (mut i, mut bits, mut total) = (0usize, 0usize, 0u32);
    for o in out.iter_mut() {
        while bits < b {
            total = (total << 8) | x[i] as u32;
            i += 1;
            bits += 8;
        }
        bits -= b;
        *o = (total >> bits) & ((1 << b) - 1);
    }
}

/// Algorithms 24 and 20: does `sig` sign `msg` (pure mode, empty context)
/// under `pk` = PK.seed ‖ PK.root? `sha256` is any SHA-256.
pub fn verify(
    pk: &[u8; PK_BYTES],
    sig: &[u8],
    msg: &[u8],
    sha256: impl Fn(&[u8]) -> [u8; 32],
) -> bool {
    if sig.len() != SIG_BYTES {
        return false;
    }
    let (seed, root) = pk.split_at(N);
    let r = &sig[..N];
    // H_msg(R, PK.seed, PK.root, M′) with M′ = 0 ‖ |ctx| = 0 ‖ M:
    // MGF1-SHA-256(R ‖ PK.seed ‖ SHA-256(R ‖ PK.seed ‖ PK.root ‖ M′), m).
    let mut pre = Vec::with_capacity(3 * N + 2 + msg.len());
    pre.extend_from_slice(r);
    pre.extend_from_slice(pk);
    pre.extend_from_slice(&[0, 0]);
    pre.extend_from_slice(msg);
    let inner = sha256(&pre);
    let mut mgf = [0u8; N + N + 32 + 4];
    mgf[..N].copy_from_slice(r);
    mgf[N..2 * N].copy_from_slice(seed);
    mgf[2 * N..2 * N + 32].copy_from_slice(&inner);
    // m = 30 bytes: one MGF1 block (counter 0).
    let digest: [u8; 32] = sha256(&mgf);
    let digest = &digest[..M];

    let md = &digest[..(K * A).div_ceil(8)];
    let tree_bytes = &digest[21..28];
    let leaf_bytes = &digest[28..30];
    let idx_tree = tree_bytes.iter().fold(0u64, |t, &b| (t << 8) | b as u64)
        & ((1u64 << (H_PRIME * (D - 1))) - 1);
    let idx_leaf =
        (u16::from_be_bytes([leaf_bytes[0], leaf_bytes[1]]) as u32) & ((1 << H_PRIME) - 1);

    let mut buf = alloc::vec![0u8; AT + LEN * N];
    buf[..N].copy_from_slice(seed);
    let mut h = Hasher {
        sha256: &sha256,
        buf,
    };
    let mut adrs = Adrs([0; 22]);
    adrs.set_tree(idx_tree);
    adrs.set_type_and_clear(FORS_TREE);
    adrs.set_key_pair(idx_leaf);
    let pk_fors = h.fors_pk_from_sig(&sig[N..N + FORS_BYTES], md, &mut adrs);
    h.ht_verify(&pk_fors, &sig[N + FORS_BYTES..], idx_tree, idx_leaf, root)
}

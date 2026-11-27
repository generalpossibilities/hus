//! Membership with a nullifier (the Semaphore / World ID pattern).
//!
//! Public inputs, in order:
//!
//! 0. `root` — the registry's Merkle root of identity commitments;
//! 1. `scope` — what the nullifier is for (an app, or one action in it);
//! 2. `nullifier` = H(TAG_NULLIFIER, secret, scope);
//! 3. `signal` — what the proof is bound to (e.g. a hash of the account key
//!    and the app's challenge), so it can't be reused for another account.
//!
//! Private: the identity `secret` and its Merkle path. The circuit checks
//! that H(TAG_IDENTITY, secret) climbs the path to `root`, and that the
//! nullifier is derived from the same secret.

use halo2_base::gates::circuit::builder::BaseCircuitBuilder;
use halo2_base::gates::{GateChip, GateInstructions};
use halo2_base::halo2_proofs::halo2curves::bn256::Fr;
use halo2_base::poseidon::hasher::PoseidonHasher;

use crate::poseidon::{self, RATE, T};

/// Tree depth: 2^20 ≈ 1 million registrations per registry.
pub const DEPTH: usize = 20;

/// Everything the prover knows.
#[derive(Debug, Clone)]
pub struct Witness {
    pub secret: Fr,
    /// Sibling hashes from the leaf upwards.
    pub siblings: [Fr; DEPTH],
    /// For each level, whether our node is the right child.
    pub is_right: [bool; DEPTH],
    pub scope: Fr,
    pub signal: Fr,
}

/// The public inputs a verifier checks the proof against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Public {
    pub root: Fr,
    pub scope: Fr,
    pub nullifier: Fr,
    pub signal: Fr,
}

impl Public {
    pub fn to_vec(&self) -> Vec<Fr> {
        vec![self.root, self.scope, self.nullifier, self.signal]
    }
}

/// Lay out the circuit in `builder` and expose its public inputs. Returns
/// the public values the witness produces (the same ones a verifier must
/// supply).
pub fn synthesize(builder: &mut BaseCircuitBuilder<Fr>, w: &Witness) -> Public {
    let gate = GateChip::<Fr>::default();
    let ctx = builder.main(0);
    let mut hasher = PoseidonHasher::<Fr, T, RATE>::new(poseidon::spec());
    hasher.initialize_consts(ctx, &gate);

    let secret = ctx.load_witness(w.secret);
    let tag_id = ctx.load_constant(Fr::from(poseidon::TAG_IDENTITY));
    let tag_null = ctx.load_constant(Fr::from(poseidon::TAG_NULLIFIER));

    let mut cur = hasher.hash_fix_len_array(ctx, &gate, &[tag_id, secret]);
    for level in 0..DEPTH {
        let sibling = ctx.load_witness(w.siblings[level]);
        let right = ctx.load_witness(Fr::from(w.is_right[level] as u64));
        gate.assert_bit(ctx, right);
        // right = 1: (sibling, cur); right = 0: (cur, sibling)
        let l = gate.select(ctx, sibling, cur, right);
        let r = gate.select(ctx, cur, sibling, right);
        cur = hasher.hash_fix_len_array(ctx, &gate, &[l, r]);
    }
    let root = cur;

    let scope = ctx.load_witness(w.scope);
    let nullifier = hasher.hash_fix_len_array(ctx, &gate, &[tag_null, secret, scope]);
    let signal = ctx.load_witness(w.signal);

    let public = Public {
        root: *root.value(),
        scope: *scope.value(),
        nullifier: *nullifier.value(),
        signal: *signal.value(),
    };
    builder.assigned_instances[0].extend([root, scope, nullifier, signal]);
    public
}

/// A Merkle tree of identity commitments, as a registry keeps it. Empty
/// leaves are zero; the root is over all 2^DEPTH positions.
#[derive(Debug, Clone, Default)]
pub struct Tree {
    leaves: Vec<Fr>,
}

impl Tree {
    pub fn new() -> Self {
        Tree { leaves: Vec::new() }
    }

    pub fn len(&self) -> usize {
        self.leaves.len()
    }

    pub fn is_empty(&self) -> bool {
        self.leaves.is_empty()
    }

    /// Append a leaf; returns its index.
    pub fn push(&mut self, leaf: Fr) -> usize {
        assert!(self.leaves.len() < 1 << DEPTH, "tree full");
        self.leaves.push(leaf);
        self.leaves.len() - 1
    }

    /// Hashes of all-empty subtrees, by height.
    fn zeros() -> [Fr; DEPTH + 1] {
        let mut z = [Fr::zero(); DEPTH + 1];
        for h in 1..=DEPTH {
            z[h] = poseidon::node(z[h - 1], z[h - 1]);
        }
        z
    }

    /// The root and, for `index`, the path (siblings, is_right).
    fn walk(&self, index: Option<usize>) -> (Fr, [Fr; DEPTH], [bool; DEPTH]) {
        let zeros = Self::zeros();
        let mut level: Vec<Fr> = self.leaves.clone();
        let mut siblings = [Fr::zero(); DEPTH];
        let mut is_right = [false; DEPTH];
        let mut idx = index.unwrap_or(0);
        for h in 0..DEPTH {
            if index.is_some() {
                let sib = idx ^ 1;
                siblings[h] = level.get(sib).copied().unwrap_or(zeros[h]);
                is_right[h] = idx & 1 == 1;
                idx >>= 1;
            }
            let next: Vec<Fr> = level
                .chunks(2)
                .map(|p| poseidon::node(p[0], p.get(1).copied().unwrap_or(zeros[h])))
                .collect();
            level = next;
        }
        (level.first().copied().unwrap_or(zeros[DEPTH]), siblings, is_right)
    }

    pub fn root(&self) -> Fr {
        self.walk(None).0
    }

    /// The path for the leaf at `index`.
    pub fn path(&self, index: usize) -> ([Fr; DEPTH], [bool; DEPTH]) {
        assert!(index < self.leaves.len(), "no such leaf");
        let (_, s, r) = self.walk(Some(index));
        (s, r)
    }
}

/// The public values for a witness, computed natively (what the circuit
/// will expose).
pub fn public_of(w: &Witness) -> Public {
    let mut cur = poseidon::identity_commitment(w.secret);
    for h in 0..DEPTH {
        cur = if w.is_right[h] { poseidon::node(w.siblings[h], cur) } else { poseidon::node(cur, w.siblings[h]) };
    }
    Public { root: cur, scope: w.scope, nullifier: poseidon::nullifier(w.secret, w.scope), signal: w.signal }
}

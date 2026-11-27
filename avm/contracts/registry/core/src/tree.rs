//! The registry's Merkle tree of identity commitments: depth 20, Poseidon
//! nodes, empty leaves zero, exactly as `circuits/src/membership.rs` hashes
//! it. Appends use the frontier (the last left node at each height), so they
//! need no path; replacing a leaf (revocation) takes the leaf's siblings.

use crate::consts::ZEROS;
use crate::field::Fr;
use crate::poseidon::{node, Spec};

pub const DEPTH: usize = 20;
pub const CAPACITY: u32 = 1 << DEPTH;

pub fn zero(h: usize) -> Fr {
    Fr::from_le(&ZEROS[h])
}

/// Append `leaf` at `index` (= the number of leaves so far). Updates the
/// frontier and returns the new root.
pub fn append(sp: &Spec, frontier: &mut [Fr; DEPTH], index: u32, leaf: Fr) -> Fr {
    let mut idx = index;
    let mut cur = leaf;
    for (h, slot) in frontier.iter_mut().enumerate() {
        cur = if idx & 1 == 0 {
            *slot = cur;
            node(sp, &cur, &zero(h))
        } else {
            node(sp, slot, &cur)
        };
        idx >>= 1;
    }
    cur
}

/// The root from `leaf` at `index` with `siblings` (from the leaf upwards),
/// and the node at every height on the way (nodes[0] = leaf).
pub fn climb(sp: &Spec, index: u32, leaf: Fr, siblings: &[Fr; DEPTH]) -> (Fr, [Fr; DEPTH]) {
    let mut nodes = [Fr::ZERO; DEPTH];
    let mut cur = leaf;
    for h in 0..DEPTH {
        nodes[h] = cur;
        cur = if (index >> h) & 1 == 0 { node(sp, &cur, &siblings[h]) } else { node(sp, &siblings[h], &cur) };
    }
    (cur, nodes)
}

/// After the leaf at `index` changed, bring the frontier up to date: where a
/// frontier slot is a node on the changed path, it takes the path's new value.
/// `count` is the number of leaves appended so far (> index).
pub fn patch_frontier(frontier: &mut [Fr; DEPTH], count: u32, index: u32, new_nodes: &[Fr; DEPTH]) {
    let last = count - 1;
    for h in 0..DEPTH {
        // The frontier slot at height h holds node ((last >> h) & !1).
        if index >> h == (last >> h) & !1 {
            frontier[h] = new_nodes[h];
        }
    }
}

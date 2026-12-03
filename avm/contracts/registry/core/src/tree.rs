//! The registry's Merkle tree of identity commitments: depth 20, Poseidon2
//! (KoalaBear) nodes, empty leaves zero, exactly as the membership proof
//! hashes it (`hus-membership`). Appends use the frontier (the last left
//! node at each height), so they need no path; replacing a leaf
//! (revocation) takes the leaf's siblings.

use hus_membership::node;
pub use hus_membership::{path, root_of, zeros, Digest, DEPTH, EMPTY};

pub const CAPACITY: u32 = 1 << DEPTH;

/// Append `leaf` at `index` (= the number of leaves so far). Updates the
/// frontier and returns the new root.
pub fn append(frontier: &mut [Digest; DEPTH], index: u32, leaf: Digest) -> Digest {
    let z = zeros();
    let mut idx = index;
    let mut cur = leaf;
    for (h, slot) in frontier.iter_mut().enumerate() {
        cur = if idx & 1 == 0 {
            *slot = cur;
            node(&cur, &z[h])
        } else {
            node(slot, &cur)
        };
        idx >>= 1;
    }
    cur
}

/// The root from `leaf` at `index` with `siblings` (from the leaf upwards),
/// and the node at every height on the way (nodes[0] = leaf).
pub fn climb(index: u32, leaf: Digest, siblings: &[Digest; DEPTH]) -> (Digest, [Digest; DEPTH]) {
    let mut nodes = [EMPTY; DEPTH];
    let mut cur = leaf;
    for h in 0..DEPTH {
        nodes[h] = cur;
        cur = if (index >> h) & 1 == 0 {
            node(&cur, &siblings[h])
        } else {
            node(&siblings[h], &cur)
        };
    }
    (cur, nodes)
}

/// After the leaf at `index` changed, bring the frontier up to date: where a
/// frontier slot is a node on the changed path, it takes the path's new value.
/// `count` is the number of leaves appended so far (> index).
pub fn patch_frontier(
    frontier: &mut [Digest; DEPTH],
    count: u32,
    index: u32,
    new_nodes: &[Digest; DEPTH],
) {
    let last = count - 1;
    for h in 0..DEPTH {
        // The frontier slot at height h holds node ((last >> h) & !1).
        if index >> h == (last >> h) & !1 {
            frontier[h] = new_nodes[h];
        }
    }
}

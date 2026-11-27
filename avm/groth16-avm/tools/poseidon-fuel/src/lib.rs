//! FUEL cost of HUS's Poseidon in plain WASM (built with
//! `RUSTFLAGS="-C target-cpu=mvp"`, as AVM requires), metered with
//! `tools/fuelmeter/host`. `run(stage)`:
//!
//! - 0: build the constants (Montgomery form) only
//! - 1: + one field multiplication × 1000
//! - 2: + 1 permutation
//! - 3: + 1 hash of two elements (a Merkle node: 2 permutations)
//! - 4: + a depth-20 Merkle path (20 nodes)
//! - 9: returns 1 if the test vectors match the circuits' Poseidon
#![cfg_attr(target_arch = "wasm32", no_std)]

pub mod consts;
pub mod field;
pub mod poseidon;

use field::Fr;
use poseidon::Spec;

#[cfg(target_arch = "wasm32")]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}

#[inline(never)]
fn black_box(x: Fr) -> u32 {
    (x.0[0] ^ x.0[3]) as u32
}

#[no_mangle]
pub extern "C" fn run(stage: u32) -> u32 {
    let sp = Spec::new();
    let a = Fr::from_u64(stage as u64 + 3);
    match stage {
        0 => black_box(a),
        1 => {
            let mut x = a;
            for _ in 0..1000 {
                x = x.mul(&a);
            }
            black_box(x)
        }
        2 => {
            let mut s = [a, a.add(&a), a];
            poseidon::permute(&sp, &mut s);
            black_box(s[1])
        }
        3 => black_box(poseidon::node(&sp, &a, &a.add(&a))),
        4 => {
            let mut cur = a;
            for i in 0..20u64 {
                let sib = Fr::from_u64(1000 + i);
                cur = if i % 2 == 0 { poseidon::node(&sp, &cur, &sib) } else { poseidon::node(&sp, &sib, &cur) };
            }
            black_box(cur)
        }
        9 => vectors_match(&sp) as u32,
        _ => 0,
    }
}

pub fn vectors_match(sp: &Spec) -> bool {
    let n = poseidon::node(sp, &Fr::from_u64(1), &Fr::from_u64(2));
    let id = poseidon::hash(sp, &[Fr::from_u64(consts::TAG_IDENTITY), Fr::from_u64(7)]);
    n.to_le() == consts::VECTOR_NODE_1_2 && id.to_le() == consts::VECTOR_ID_7
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_like_the_circuits() {
        assert!(vectors_match(&Spec::new()));
    }

    #[test]
    fn field_round_trips() {
        let x = Fr::from_u64(123456789);
        assert_eq!(x.to_le()[..8], 123456789u64.to_le_bytes());
        assert_eq!(x.mul(&Fr::from_u64(2)).to_le(), Fr::from_u64(246913578).to_le());
    }
}

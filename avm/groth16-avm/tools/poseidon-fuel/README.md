# poseidon-fuel

HUS's Poseidon (BN254 Fr, T3, rate 2, 8 + 57 rounds, as the Halo2 circuits
use) in plain no_std Rust for WASM. `cargo test` checks it against the
circuits' test vectors (`src/consts.rs` comes from
`circuits/examples/poseidon_consts.rs`). Built with
`RUSTFLAGS="-C target-cpu=mvp" cargo build --release --target wasm32-unknown-unknown`
and metered with `../fuelmeter/host` (one unit per instruction):

| Stage | Local units |
|---|---|
| Constants to Montgomery form | 1.26M |
| One permutation | ~1.9M |
| One Merkle node (2 permutations) | ~3.7M |
| Depth-20 path | ~74M |

The real AVM stand prices instructions differently and measured a depth-20
path at **26–27M FUEL**: see `avm/contracts/examples/poseidon-bench`.

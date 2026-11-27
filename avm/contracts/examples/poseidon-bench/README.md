# poseidon-bench

What HUS's Poseidon Merkle tree costs in an AVM contract. The hash is the
one the Halo2 circuits use (BN254 Fr, width 3, rate 2, 8 + 57 rounds,
pse-poseidon's optimized permutation; a node is two permutations), written in
plain Rust for WASM (`src/field.rs`, `src/poseidon.rs`, copied from
`avm/groth16-avm/tools/poseidon-fuel`, which checks them against the circuits'
test vectors; `bench.nodes(0)` checks the vector again on chain).

`bench.nodes(n)` hashes `n` Merkle nodes. `scripts/stand.py` builds, deploys and
calls it on a fresh local stand; `scripts/measure.py` then finds, for each `n`,
the smallest `fuel_fee_shells` that succeeds (1 SHELL = 1,000,000 FUEL), which
brackets the FUEL used plus the memory payment.

## Results (SDK 0.6.5 local stand, node1, 27 Nov 2026)

| Nodes per message | FUEL used + memory |
|---|---|
| 1 | 1–2M |
| 2 | 3–4M |
| 4 | 5–6M |
| 8 | 11–12M |
| **20 (one insertion into a depth-20 tree)** | **26–27M** |

About 1.25M FUEL per node plus about 1.5M of setup (mostly converting the
constants to Montgomery form, which precomputing them at build time removes).
The message cap is **1,031,871,955 FUEL** since SDK 0.5.1 (it was 10M), so an
insertion uses about 2.6% of it: the registry can keep the Poseidon tree on
chain and compute every new root itself. On the stand's price that is about
27 SHELL per insertion; the mainnet price is not specified.

The local Wasmtime meter (`tools/fuelmeter`, one unit per instruction)
estimated about 75M for the same work: the profile's price schedule
(`operator_cost` in `wasmtime-release-profile.v1`, 1–255 FUEL per instruction)
differs from one unit each, so measure on the stand.

The contract WASM is about 50 KB (opt-level `z`).

```
# on the stand host, as the stand user
cargo +1.99.1 generate-lockfile --offline
python3 scripts/stand.py --sdk ~/.local/share/avm-sdk/current --out run1
python3 scripts/measure.py --sdk ~/.local/share/avm-sdk/current --run run1
```

The folder must sit next to `crates/` (the SDK's crates) under a directory
whose `Cargo.toml` declares the SDK crate's workspace (this repository's
`avm/contracts/Cargo.toml`).

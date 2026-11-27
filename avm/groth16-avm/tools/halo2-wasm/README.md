# halo2-wasm

Compile probe and local meter for the Halo2 verifier HUS's proofs need
(halo2-axiom, KZG on BN254, SHPLONK, Blake2b: what TVM's
`ZKHALO2VERIFYWITHVK` checks) as plain, import-free WASM.

What it takes to build for `wasm32-unknown-unknown` without imports:

- `getrandom` with its `custom` feature and no registered source (a verifier
  never draws randomness, link-time optimization removes the path; the `js`
  feature, or registering a source, would add an import or export AVM refuses);
- halo2-base vendored (`avm/contracts/examples/halo2-verify/vendor/halo2-base`)
  with halo2-axiom's default features off: no `multicore` (rayon threads,
  which wasm32 without atomics can't build) and no `batch`. The arithmetic,
  and so the verifying key, is unchanged.

`data/` comes from `circuits/examples/export_proof.rs` (local test SRS, k = 13).
`run(0)` reads the key, `run(1)` verifies the real proof (1 = valid), `run(2)`
verifies it against a changed signal (0 = rejected). `cargo +1.99.1 test --release`
checks all three natively.

halo2-axiom is vendored too, without halo2curves' `bn256-table` (2.1 MB of
field elements for every 16-bit integer, which only speeds up small-integer
conversion): with it the module was about 3 MB and AVM admission refused it.
Without it: 892 KB, of which 474 KB are debug names (stripped in the contract).

Local meter (`../fuelmeter/host`, one unit per instruction, built without wide
arithmetic since that Wasmtime lacks it): reading the key 153M, verifying 562M.
The real stand prices instructions differently (and uses wide arithmetic):
see `avm/contracts/examples/halo2-verify` for the measured cost.

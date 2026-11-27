# Vendored crates

Copied unchanged except for one dependency line each, so the verifier builds as
import-free, single-threaded WASM for AVM. Same arithmetic, same verifying keys.

| Crate | Source | Licence | Change |
|---|---|---|---|
| `halo2-base` 0.4.1 | `gosh-sh/halo2-lib-zkevm-sha256-and-bls12-381`, branch `bump-halo2-lib-v0.4.1`, commit `026e176` | MIT | `halo2_proofs_axiom` with `default-features = false, features = ["circuit-params"]`: no `multicore` (rayon threads; wasm32 without atomics can't build it) and no `batch` (getrandom). Benches and examples left out. |
| `halo2-axiom` 0.4.5 | `gosh-sh/halo2-axiom`, branch `main`, commit `1f28ded` | MIT OR Apache-2.0 | `halo2curves-axiom` without `bn256-table` (a 2 MB table of field elements for every 16-bit integer that only speeds up small-integer conversion). Benches, examples and tests left out. |

`../Cargo.toml` applies them through `[patch]`.

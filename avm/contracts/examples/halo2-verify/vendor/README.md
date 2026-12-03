# Vendored crates

Copied unchanged except for the changes listed, so the verifier builds as
import-free, single-threaded WASM for AVM and reads its key cheaply. Same
arithmetic, same verifying keys, same proofs.

| Crate | Source | Licence | Change |
|---|---|---|---|
| `halo2-base` 0.4.1 | `gosh-sh/halo2-lib-zkevm-sha256-and-bls12-381`, branch `bump-halo2-lib-v0.4.1`, commit `026e176` | MIT | `halo2_proofs_axiom` with `default-features = false, features = ["circuit-params"]`: no `multicore` (rayon threads; wasm32 without atomics can't build it) and no `batch` (getrandom). Benches and examples left out. |
| `halo2-axiom` 0.4.5 | `gosh-sh/halo2-axiom`, branch `main`, commit `1f28ded` | MIT OR Apache-2.0 | `halo2curves-axiom` without `bn256-table` (a 2 MB table of field elements for every 16-bit integer that only speeds up small-integer conversion). Two additions for verifiers: a `verifier-only` feature that skips building FFT twiddle tables in `EvaluationDomain::new` (`src/poly/domain.rs`; ~80M FUEL per key read on AVM), and `VerifyingKey::read_with_transcript_repr` (`src/plonk.rs`), which takes the key's transcript representation instead of formatting the constraint system as a string and hashing it (~4M). Benches, examples and tests left out. |

`examples/halo2-verify/Cargo.toml` applies them through `[patch]`. (Until 3 Dec 2026 the registry contract used them too; it now verifies a STARK.) They live inside the contract's directory because the AVM builder supplies path packages outside it as path overrides, which conflict with `[patch]`.

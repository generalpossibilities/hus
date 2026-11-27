# halo2-verify

HUS's Halo2 membership proof (`circuits/`, halo2-axiom, KZG on BN254, SHPLONK,
Blake2b: the flavour TVM's `ZKHALO2VERIFYWITHVK` checks) **verified inside an
AVM contract**, in plain WASM, with the real halo2 verifier.

`zk.verify(public ‖ proof)`: `public` = root, scope, nullifier, signal (4 × 32-byte
LE field elements). A valid proof stores the nullifier; an invalid one fails with
`invalid_proof` (2001). The verifying key, its circuit config and the KZG verifier
points are embedded (`data/`, from `circuits/examples/export_proof.rs`, **local test
setup**; production keys must come from the Hermez Powers of Tau).

## Results (SDK 0.6.5 local stand, node1, 27 Nov 2026)

| Call | Result |
|---|---|
| Valid proof | success, nullifier stored |
| Same proof, signal changed | fails with 2001 |
| FUEL of a valid verification (incl. memory payment) | **350–351M**, about 34% of the 1,031,871,955-FUEL message cap |

Contract WASM: 285,666 bytes. That is about 351 SHELL per verification at the
stand's price (1 SHELL = 1M FUEL); the mainnet price is not specified.

Each call re-reads the verifying key with full curve checks and rebuilds the
evaluation domain (about a quarter of the cost by the local meter); a key embedded
in the code is trusted, so reading it unchecked or caching derived data can cut
that.

## What it took

- `getrandom` with `features = ["custom"]` and **no** registered source: a
  registered source adds an export (`__getrandom_custom`) that admission refuses,
  and the verifier never draws randomness, so link-time optimization removes it.
- `vendor/` (see its README): halo2 without threads and without halo2curves'
  2 MB `bn256-table`. With the table the module was ~3 MB and admission failed with
  `LimitExceeded`.
- `arena_bytes` at least the size of the deploy envelope: `init` receives the whole
  envelope, code included, through the arena (at 128 KiB init failed with
  `VM_WASM_MEMORY_LIMIT`).

## Run

```
# on the stand host, as the stand user, next to the SDK's crates/ (see ../poseidon-bench)
cargo +1.99.1 generate-lockfile
python3 scripts/stand.py --sdk ~/.local/share/avm-sdk/current --out run1
```

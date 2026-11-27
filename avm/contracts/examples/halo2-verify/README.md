# halo2-verify

HUS's Halo2 membership proof (`circuits/`, halo2-axiom, KZG on BN254, SHPLONK,
Blake2b: the flavour TVM's `ZKHALO2VERIFYWITHVK` checks) **verified inside an
AVM contract**, in plain WASM, with the real halo2 verifier.

`zk.verify(public ‖ proof)`: `public` = root, scope, nullifier, signal (4 × 32-byte
LE field elements), verified against the k = 13 key. A valid proof stores the nullifier; an invalid one fails with
`invalid_proof` (2001). The verifying key, its circuit config and the KZG verifier
points are embedded (`data/` for k = 13, `data15/` for k = 15, from
`circuits/examples/export_proof.rs`, **local test setup**; production keys must
come from the Hermez Powers of Tau). `zk.bench(set ‖ stage ‖ …)` prices parts of
verification; `scripts/bench.py` runs it.

## Results (SDK 0.6.5 local stand, node1, 27 Nov 2026)

| Call | Result |
|---|---|
| Valid proof | success, nullifier stored |
| Same proof, signal changed | fails with 2001 |

FUEL of one valid verification (incl. memory payment; message cap 1,031,871,955):

| Version | k = 13 (13 advice columns) | k = 15 (4 advice columns) |
|---|---|---|
| First version | 350–351M | |
| Key read without FFT tables, with stored transcript representation | **265–266M** | **191–192M** |

Where it goes (`zk.bench`, k = 13):

| Part | FUEL |
|---|---|
| Reading the key: before / after (`vendor/README.md`) | 85–86M / 1–2M |
| One pairing check (2 pairs) | 95–96M |
| A 50-point multi-scalar multiplication (incl. making the points) | 105–106M |
| 50 point decompressions (a square root each) | 50–51M |
| 1,000 field multiplications | < 1M |

What is left is curve arithmetic in halo2curves: the pairing check, the
multi-scalar multiplication over the proof's commitments and the decompression
of its points. Fewer columns mean fewer commitments, at the cost of proving time
on the phone (laptop, release: k 13 4.9 s, k 14 6.3 s, k 15 10.3 s, k 16 17.9 s).
Going further needs a WASM-tuned pairing and MSM, or uncompressed proof points
(which would change the proof format TVM verifies).

Contract WASM: about 290 KB. At the stand's price (1 SHELL = 1M FUEL) a k = 13
verification is about 266 SHELL; the mainnet price is not specified.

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
python3 scripts/bench.py --sdk ~/.local/share/avm-sdk/current --run run1
```

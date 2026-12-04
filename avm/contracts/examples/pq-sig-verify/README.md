# pq-sig-verify

Post-quantum signature verification measured inside an AVM contract, to
choose the scheme for HUS committee signatures (the result is
`../../hybrid-sig`).

The contract embeds one fixed-seed signature per scheme over the same
154-byte message (`data/fixtures.bin`, made by `gen/`), because the local
stand's CLI takes call arguments inline.

## Methods

- `pq.verify(scheme u8 ‖ offset u32 ‖ mask u8)`: verifies the embedded
  signature of `scheme` with byte `offset` XORed with `mask` (mask 0: the
  signature as made). Schemes: 0 Ed25519 (precompile), 1 ML-DSA-44,
  2 ML-DSA-65, 3 SLH-DSA-SHA2-128s, 4 SLH-DSA-SHAKE-128s, 5 SLH-DSA-SHA2-128f;
  6 and 7 verify entry 3 with `hus-hybrid-sig`'s own verifier, over the
  SHA-256 precompile (6) or SHA-256 in WASM (7).
- `pq.sha256(n u32)` and `pq.sha256_wasm(n u32)`: n chained SHA-256 calls,
  through the runtime's precompile or the `sha2` crate.
- `pq.noop(bytes)`: prices a large message on its own.

## Results (SDK 0.6.8 local stand, node1, 4 Dec 2026)

| Scheme | FUEL | Native verify (laptop) |
|---|---|---|
| Ed25519 (precompile) | under 1M | |
| ML-DSA-44 | 42–43M | 0.165 ms |
| ML-DSA-65 | 69–70M | 0.257 ms |
| SLH-DSA-SHA2-128s | 31–32M | 1.1 ms |
| SLH-DSA-SHAKE-128s | 384–385M | 2.1 ms |
| SLH-DSA-SHA2-128f | 88–89M | 3.35 ms |
| SLH-DSA-SHA2-128s, `hus-hybrid-sig` over the SHA-256 precompile (6) | **8–9M** | |
| SLH-DSA-SHA2-128s, `hus-hybrid-sig` over SHA-256 in WASM (7) | 86–87M | |

- every valid signature verifies; with one byte changed (first, middle,
  last) each fails with `invalid_signature` (2001);
- SHA-256: about 2.8k FUEL per precompile call against about 39k in WASM;
- a 17 KB message costs under 1M FUEL.

FUEL brackets come from the smallest `fuel_fee_shells` that succeeds (1
SHELL = 1M FUEL on the stand). The stand's receipts show the whole reserve
the script attaches plus storage rent at the stand's development price;
neither is the cost of the verification.

```bash
(cd gen && cargo run --release)          # fixtures and native timings
python3 scripts/stand.py --sdk ~/.local/share/avm-sdk/current --out run1
python3 scripts/stand.py --sdk ~/.local/share/avm-sdk/current --out run2 --schemes 3 6 7
```

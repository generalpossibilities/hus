# hus-hybrid-sig

HUS committee signatures: **Ed25519 and SLH-DSA-SHA2-128s side by side**,
valid only if both verify. A forger has to break both schemes, so the
signatures stay safe from a quantum computer that breaks Ed25519, and from
a flaw in the much younger SLH-DSA code while Ed25519 holds.

| | Bytes | Layout |
|---|---|---|
| Key | 64 | Ed25519 public key ‖ SLH-DSA public key |
| Signature | 7,920 | Ed25519 signature (64) ‖ SLH-DSA signature (7,856) |

- `verify(key, sig, msg, ed25519_verify)` checks both halves. The caller
  passes the Ed25519 check, so a contract can use the runtime's precompile
  and a native program `ed25519-dalek`. `verify_pq` checks the SLH-DSA half
  alone (RustCrypto `slh-dsa` 0.2, `no_std`).
- `Signer::from_secret(&[u8; 32])` (feature `sign`) derives both keys from
  an operator's existing 32-byte Ed25519 secret, so key files don't change.
  The Ed25519 half is that secret's key. The SLH-DSA seeds are
  SHA-256("HUS-SLH-DSA-v1" ‖ i ‖ secret)[..16] for i = 0, 1, 2. Signing is
  deterministic.

The registry, the record store and the node registry check committee and
node signatures with it; the node signs with it (`node/src/main.rs`).

## Why SLH-DSA-SHA2-128s

Measured on AVM (`../examples/pq-sig-verify`, SDK 0.6.8 stand, one
verification of a 154-byte message):

| Scheme | FUEL | Key | Signature | Signing (laptop) |
|---|---|---|---|---|
| Ed25519 (precompile) | under 1M | 32 | 64 | |
| ML-DSA-44 | 42–43M | 1,312 | 2,420 | fast |
| ML-DSA-65 | 69–70M | 1,952 | 3,309 | fast |
| **SLH-DSA-SHA2-128s** | **31–32M** | **32** | **7,856** | **about 1.1 s** |
| SLH-DSA-SHAKE-128s | 384–385M | 32 | 7,856 | |
| SLH-DSA-SHA2-128f | 88–89M | 32 | 17,088 | fast |

- SLH-DSA rests only on the hash function: the most conservative choice,
  and no exposure to new attacks on structured lattices.
- On AVM it is also the cheapest to verify, and its keys are the smallest,
  which matters because registries keep committee keys in state.
- The costs are large signatures and slow signing. Operators sign a few
  messages per enrolment, so a second per signature is acceptable.
- SHA-256 in WASM is most of the cost. The runtime's SHA-256 precompile is
  about 14× cheaper per call (2.8k FUEL against 39k), so a verifier built on
  it could bring a verification to roughly 8–10M FUEL. Not written yet.

```bash
cargo test --release --features sign
```

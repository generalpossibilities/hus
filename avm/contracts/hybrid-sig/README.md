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
  and a native program `ed25519-dalek`.
- `verify_pq_with(key, sig, msg, sha256)` checks the SLH-DSA half with any
  SHA-256; `verify_pq` uses software SHA-256. The verifier is this crate's
  own (`src/slh.rs`, FIPS 205 algorithms 4–24 step by step, `no_std`), so a
  contract can pass the runtime's SHA-256 precompile.
- `Signer::from_secret(&[u8; 32])` (feature `sign`) derives both keys from
  an operator's existing 32-byte Ed25519 secret, so key files don't change.
  The Ed25519 half is that secret's key. The SLH-DSA seeds are
  SHA-256("HUS-SLH-DSA-v1" ‖ i ‖ secret)[..16] for i = 0, 1, 2. Signing is
  deterministic.

The registry, the record store and the node registry check committee and
node signatures with it, hashing through the precompile; the node signs and
checks with it (`node/src/main.rs`). Contracts no longer link `slh-dsa`.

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
- SHA-256 in WASM is most of the cost, and the runtime's SHA-256 precompile
  is about 14× cheaper per call (2,048 FUEL + 4 per byte). So `slh.rs`
  verifies over any SHA-256, and the contracts pass the precompile.

## The precompile verifier

Measured in the same probe (scheme 6 and 7, 4 Dec 2026):

| SLH-DSA-SHA2-128s verifier | FUEL |
|---|---|
| RustCrypto `slh-dsa`, SHA-256 in WASM | 31–32M |
| **`slh.rs`, SHA-256 precompile** | **8–9M** |
| `slh.rs`, SHA-256 in WASM | 86–87M (it rehashes the fixed first block every call; RustCrypto caches it) |

A verification makes about 2,100 SHA-256 calls of about 100 bytes, so the
precompile's price is about 5M of the 8–9M. Through the contracts, a 2-of-3
enrolment went from 63–65M FUEL to 20–22M.

`slh.rs` is new code on the security path. The tests check it against
RustCrypto's `slh-dsa` (which passes NIST's test vectors): valid signatures
over three messages, about 220 single-byte changes per signature across R,
every FORS tree and every hypertree layer, changed keys and messages, and a
short signature. Both must agree, and every change must be refused.

```bash
cargo test --release --features sign
```

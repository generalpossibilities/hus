# HUS circuits

Zero-knowledge circuits for HUS, in Halo2 on the stack Acki Nacki's TVM
opcode `ZKHALO2VERIFYWITHVK` verifies:

- `halo2-base` (axiom halo2-lib v0.4.1, gosh fork
  `gosh-sh/halo2-lib-zkevm-sha256-and-bls12-381`, branch `bump-halo2-lib-v0.4.1`);
- KZG on BN254, SHPLONK multi-open, Blake2b transcript;
- the verifying key travels as a `VkBlob` (`src/vkblob.rs`), read as a
  `BaseCircuitBuilder` with `SerdeFormat::RawBytes`;
- public inputs as N × 32-byte little-endian field elements.

AVM has no pairing or BN254 precompile (SDK 0.6.6), so these proofs are
verified off-chain or on TVM, not in an AVM contract.

## Membership with a nullifier (`src/membership.rs`)

After the matching nodes accept a person as new, the registry adds their
identity commitment `H(TAG_IDENTITY, secret)` to a Merkle tree (depth 20,
about a million people). The secret stays on the person's phone.

To open an account in an app, the phone proves, without revealing which
registration is theirs:

| Public input | Meaning |
|---|---|
| `root` | the registry's Merkle root |
| `scope` | the app, or one action in it |
| `nullifier` | `H(TAG_NULLIFIER, secret, scope)` |
| `signal` | what the proof is bound to: a hash of the account key and the app's challenge |

The app refuses a nullifier it has seen, so one person gets one account per
scope, and a person's nullifiers in different scopes can't be linked.

Poseidon: BN254, width 3, rate 2, 8 full + 57 partial rounds; native side
`pse-poseidon` (`src/poseidon.rs`), in-circuit `halo2_base::poseidon`.

Measured (laptop, release, local test SRS): k = 13, 13 advice columns,
proof 5,088 bytes in about 9 s; `VkBlob` 2,022 bytes.

## Use

```
cargo test --release
```

`Cargo.lock` is committed on purpose: the verifying key depends on the exact
halo2 code, so builds must be reproducible. Production keys must come from
the Hermez Perpetual Powers of Tau (as `gosh-zk-snark-halo2-utils` does),
never from a locally generated SRS like the tests use.

# avm/ — Acki Nacki AVM / RUNWASM review artifacts

This directory holds the artifacts submitted to the Acki Nacki team for the
on-chain WASM execution (RUNWASM / AVM) review request
(see [`shellnet-runwasm-request.md`](./shellnet-runwasm-request.md)).

## Contents

| Path | Description |
|---|---|
| `contracts/` | Rust AVM contracts: `hus-registry` (per-app uniqueness registry), `hus-zk` (BN254/Groth16 library + host-function spec), `bn254-ops`, and local-stand scripts. Laid out like `gosh-sh/avm-sdk`; formerly the separate `~/hus-avm` repo (published as branch `avm-sdk`). See [`contracts/README.md`](./contracts/README.md) |
| `groth16-avm/` | Pure-WASM Groth16 cost measurements and FUEL optimisation tools |
| `runwasm-smoke/` | Shellnet smoke-test contract `runWasmSmoke_pubkey.sol` (+ abi/code/tvc, deploy tvcs, `runWasmSmoke.sol`, `hellowasm.sol`) and the wired interface `add.wit` |
| `wasm-smoke-harness/` | Local Rust harness reproducing the RUNWASM matrix offline (tvm-sdk v3.0.4.an, `wasm_external` + `wasmtime` features). Path deps expect a tvm-sdk checkout at `/tmp/opencode/tvm-sdk-3.0.4` |
| `wasm-smoke-harness/config/wasm/66fddc0a…` | The wasm binary submitted to the Shellnet node, sha256-named |

## Wasm sha256 table

| File | sha256 |
|---|---|
| `wasm-smoke-harness/config/wasm/66fddc0a71151e975d5f2105cb5ba1db191bf19e5841d09907733525b571c48e` | `66fddc0a71151e975d5f2105cb5ba1db191bf19e5841d09907733525b571c48e` |

The `docs:adder/add@0.1.0` component (`add([0x01,0x02]) → [3]`), 15,080 bytes,
byte-identical to the file requested at the node's `config/wasm/` path.
Source interface: `runwasm-smoke/add.wit`; the binary is built locally via
`wasm-tools component` (the `add.wasm` build artifact is untracked).

## Shellnet status

- `gosh.vergrth16` on-chain proof path: blocked (hardcoded ZkLogin VKs; custom
  Poseidon circuit unsupported; ZKHALO2VERIFY targets Halo2/KZG, not Groth16).
- `gosh.runwasm` path: validated end-to-end in the local harness; operator
  request open — see [shellnet-runwasm-request.md](./shellnet-runwasm-request.md).
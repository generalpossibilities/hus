# Human Uniqueness System (HUS)

> Decentralized biometric middleware for Sybil resistance — verifies a user is a unique human without ever learning *which* human they are.

[![CI](https://github.com/generalpossibilities/hus/actions/workflows/ci.yml/badge.svg)](https://github.com/generalpossibilities/hus/actions/workflows/ci.yml)
![rustc](https://img.shields.io/badge/rustc-stable-lightgrey)
![wasm](https://img.shields.io/badge/target-wasm32--unknown--unknown-purple)

---

## HUS in Simple Terms

On the internet, anyone can create 10, 100, or 10,000 accounts. For DAOs, online games, or any system that needs one-person-one-vote, this is a problem.

HUS solves it by asking: **"Has this person already signed up?"** — without storing their iris or fingerprint images, or knowing who they are.

Here is how it works (full protocol: [docs/enrollment.md](docs/enrollment.md)):

1. **Get scanned on your own phone.** Plug approved USB scanners (a near-infrared iris camera and a fingerprint scanner) into your phone, on your own or, where an app requires it, with an enrolment agent watching. The scanners sign every capture in hardware, and a pupil light-reflex check catches prints, lenses and videos. The HUS app computes iris and fingerprint codes on the phone and discards the images. People missing a finger or an eye can still enrol, with an agent confirming. Iris and fingerprint are the only modalities HUS uses: they are the ones proven to tell apart everyone in a whole population.

2. **Your codes are split into secret shares.** A committee of three independent matching operators holds them, each with two of three parts. One operator alone learns nothing about your codes. Any two together could reconstruct them, so the operators must be truly independent: see [docs/security.md](docs/security.md) §3.2.

3. **The operators check, in secret, whether you are already registered.** Using multi-party computation they compare your shares with everyone's. They learn "match" or "no match", and how many stored records were close on the fast path (never which ones). If you are new, they jointly sign your enrolment.

4. **The app's registry on the blockchain adds your credential.** It stores only a commitment to a secret that stays on your phone, never any biometric data. To open an account, your phone proves in zero knowledge that you are in the registry and gives a value unique to you and that app (a nullifier): a second account in the same app is refused, and apps can't link your accounts to each other.

**The result:** Apps get Sybil resistance. Users keep their privacy: raw images never leave your phone, your codes leave only as secret shares, and the chain holds only commitments.

---

## Overview

HUS is a decentralized biometric middleware. It follows the **ISO/IEC 24745** standard for cancelable biometrics: irreversible, unlinkable, and renewable templates.

| Principle | Mechanism |
|-----------|-----------|
| **No identity ownership** | HUS is an algorithmic evaluator — unlink it and apps lose access. |
| **Cross-app unlinkability** | Per-app matrix projection guarantees different apps see different vectors for the same user. |
| **Anonymous dedup** | Poseidon commitment + Groth16 proof + on-chain L2 distance detect duplicates without revealing identity. |
| **Immutable contracts** | HusApp has no owner after deploy. Timelocked upgrades via HusRegistry (7-day delay). |

**Architecture:** `Phone → Off-chain verify → Acki Nacki chain` (on-chain Groth16 via `gosh.vergrth16` is blocked — built-in ZkLogin VKs, not custom circuit VKs. Off-chain proof verification + on-chain commitment storage is the current working path. On-node WASM execution via `gosh.runwasm` is validated end-to-end in a local executor harness and pending a live Shellnet run — see [avm/shellnet-runwasm-request.md](avm/shellnet-runwasm-request.md).)


## Integrate in any language

HUS exposes a **REST API** so any app — Python, JavaScript, Go, Rust, C, Java, Swift — can integrate without blockchain dependencies.

```
curl -X POST http://localhost:3000/api/v1/check \
  -H 'Content-Type: application/json' \
  -d '{"app_address":"0x...","commitment_hash":"0x..."}'
# → {"duplicate":false}
```

See [SETUP.md](SETUP.md) for Python, JS, Go, Rust, and C examples. Full API reference at [docs/api-gateway.md](docs/api-gateway.md).

### Quick Start (Rust developer)

```bash
cargo build --release
cargo test
```

Run the gateway:

```bash
cargo run -p hus-gateway -- \
  --network <graphql-endpoint> \
  --registry <registry-address> \
  --public-key <hex> \
  --secret-key <hex> \
  --attest-policy attest/policy.example.json   # your app's policy; see docs/attestation.md
```

### Deploy HusRegistry on Shellnet

```bash
./scripts/deploy.sh https://shellnet.ackinacki.org/graphql /path/to/wallet.keys.json
```

---

## Repository Structure

```
hus/
├── Cargo.toml                        # Workspace root (sdk, onchain, gateway)
├── rust-toolchain.toml               # Stable Rust + WASM target
├── contracts/onchain/                # GOSH Solidity contracts (v2.5.0)
│   ├── HusApp.sol                    #   Per-app immutable contract
│   ├── HusRegistry.sol               #   Factory contract (timelocked upgrades)
│   └── build/                        #   Compiled .tvc, .abi.json, .code
├── sdk/                              # Core SDK (Rust → WASM / C FFI / staticlib)
│   ├── src/
│   │   ├── lib.rs                    #   HusClient, Modality, quality gate
│   │   ├── projection.rs             #   BioHashing: derive_matrix + project
│   │   ├── prover.rs                 #   Groth16 prove + verify (arkworks)
│   │   ├── crypto.rs                 #   Poseidon hash
│   │   ├── circuit/                  #   R1CS circuit + Poseidon constraints
│   │   ├── capture.rs                #   Scanner image capture + validation
│   │   ├── extract.rs               #   Feature extractors (ONNX)
│   │   ├── iris/                    #   Iris code: segmentation, rubber sheet, Gabor phase bits, Hamming match
│   │   ├── fingerprint/             #   Minutiae: Gabor enhancement, thinning, crossing number, aligned matching
│   │   ├── enroll.rs                 #   Embedding → project → prove → attestation challenge
│   │   ├── liveness.rs              #   Signal-presence checks (not liveness)
│   │   ├── quality.rs               #   Per-modality quality checks
│   │   ├── quality_gate.rs          #   Multi-modality quality fusion
│   │   ├── key.rs                    #   Key derivation hierarchy
│   │   ├── onnx.rs                   #   ONNX model inference (tract-onnx)
│   │   ├── wasm.rs                   #   WASM bindings
│   │   └── ffi.rs                    #   C FFI (Python/Go/Java bindings)
│   ├── examples/
│   │   └── keygen.rs                #   Generate Groth16 PK/VK
│   └── js/                           #   @hus-js-sdk/sdk npm package
├── onchain/                          # Rust wrappers for TVM SDK
│   ├── src/
│   │   ├── hus_app.rs               #   HusApp client (submit, query)
│   │   ├── hus_registry.rs          #   HusRegistry client (register, set VK/PK)
│   │   └── lib.rs                   #   Re-exports
│   ├── abi/                          #   Contract ABIs
│   └── examples/
│       ├── verify_and_submit.rs     #   E2E: prove off-chain, submit on-chain
│       ├── set_pk.rs                #   Upload proving key in chunks
│       └── check_pk.rs              #   Verify uploaded PK integrity
├── gateway/                          # REST API gateway (axum)
├── circuits/                         # Halo2 circuits for TVM (earlier path; AVM registries use avm/contracts/membership); own workspace
├── avm/contracts/                    # Rust AVM contracts (registry); own workspace
│   └── src/main.rs                  #   11 endpoints, auth, CORS
├── scripts/
│   ├── deploy.sh                    #   Full deploy: compile → fund → deploy
│   ├── download_models.sh           #   Fetch ONNX models from Hugging Face
│   └── android-build.sh / ios-build.sh
├── docs/
│   ├── whitepaper.md                #   Technical whitepaper
│   ├── codebase-overview.md         #   Full codebase walkthrough
│   ├── api.md, api-gateway.md       #   API references
│   ├── architecture.md              #   4-layer architecture
│   ├── deployment.md                #   Deployment runbook
│   ├── integration.md               #   Third-party integration guide
│   ├── design-rationale.md          #   20 design decisions
│   ├── security.md                  #   Threat model & mitigations
│   └── proving-architecture.md      #   On-device proving details
└── keep/                            # Dev notes, audit, RUNWASM smoke harness + tvc-utils
```

---

## API Overview

### REST Gateway (recommended for most integrators)

See [docs/api-gateway.md](docs/api-gateway.md) for full reference.

| Endpoint | Description |
|----------|-------------|
| `GET /api/v1/status` | Health check |
| `POST /api/v1/register-app` | Deploy a new HusApp (takes appName + modalityIds) |
| `POST /api/v1/app-info` | Query app info |
| `POST /api/v1/project` | BioHashing projection |
| `POST /api/v1/prove` | Generate Groth16 proof |
| `POST /api/v1/verify` | Off-chain proof verification |
| `POST /api/v1/submit` | Submit commitment + V_obf (legacy, no proof) |
| `POST /api/v1/submit-with-proof` | Submit with Groth16 proof (blocked on Shellnet) |
| `POST /api/v1/check` | Check duplicate by commitment hash |
| `POST /api/v1/deposit` | Fund HusApp gas pool |

### On-Chain Contracts

#### HusRegistry (factory)

| Method | Description |
|--------|-------------|
| `registerApp(appName, modalityIds)` | Deploy a new immutable HusApp (anyone can call) |
| `setProvingKey(pk)` | Set proving key (owner only) |
| `setVk(vk)` | Set verifying key (owner only) |
| `setProvingKeyChunk(index, chunk)` | Upload PK in 32KB chunks (owner only) |
| `proposeAppUpgrade(appId, newCode, newVk)` | Queue a timelocked upgrade (owner, 7-day delay) |
| `executeAppUpgrade(appId)` | Execute after delay expires (anyone) |
| `cancelAppUpgrade(appId)` | Cancel pending upgrade (owner only) |
| `getAppAddress(appId)` | Lookup deployed app |
| `getProvingKeyChunk(index)` / `getProvingKeyChunkCount()` | Fetch PK chunks |
| `getProvingKeyHash()` | SHA-256 integrity hash |
| `getVk()` / `getProvingKey()` | Get current VK / PK |
| `getVersion()` | Returns "2.4.2" |

#### HusApp (per-app, immutable)

| Method | Description |
|--------|-------------|
| `submitWithProof(vObf, proof, commitment, modalityId)` | Submit with Groth16 proof (blocked — opcode uses ZkLogin VKs) |
| `submitCommitment(commitmentHash, vObf, modalityId)` | Off-chain-verified submission (working path) |
| `deposit(paymentId)` | Convert SHELL to VMSHELL for gas |
| `getAppInfo()` | Return vk, appVersion, seedHash, registrationCount |
| `getRegistrationCount()` | Total registrations |
| `getRegistration(index)` | Registration details |
| `getModalityConfigs()` | Modality configs (projDim=128, minScore=80) |
| `getVerificationFee()` | Return 0.3 VMSHELL gas estimate per submission |
| `getBalance()` | Contract balance |
| `getVersion()` | Returns "2.5.0" |

---

## Benchmarks

| Operation | Time | Notes |
|-----------|------|-------|
| Matrix projection (128×512) | ~15 µs | Stack-allocated |
| Euclidean distance (128-dim) | ~0.5 µs | Stack-allocated |
| Poseidon commitment (64 inputs) | ~3 µs | |
| Groth16 proof generation (~2k constraints) | 1–5 s | Native; 3–10 s WASM |
| Groth16 proof verification (off-chain) | ~2 ms | arkworks BN254 pairing |
| Key generation (128-dim circuit) | ~20 min | One-time per deployment |

---

## Security

- **Privacy:** Raw iris and fingerprint images never leave the user's phone. The codes leave only as secret shares, one per independent operator; no single operator can read them. The chain stores only commitments.
- **Unlinkability:** An app sees a nullifier for its own scope; nullifiers of different apps can't be linked to each other or to a registration.
- **Sybil resistance:** Duplicate detection on both irises and four fingers by the operators (multi-party computation), enrolment only with t-of-n operator signatures, and one nullifier per person per app enforced on chain with a verified zero-knowledge proof.
- **Bindings:** Scanner signatures tie each capture to the session. The phone's hardware attestation (and the agent's signature, when there is one) covers the registry, a session nonce, the credential commitment and the commitment to the shares, so the scanned person, the compared codes and the registered credential can't be swapped. Fake scanners, fake body parts, farms and sold credentials: [docs/anti-fraud.md](docs/anti-fraud.md).
- **Open:** who runs the operators, recovery that keeps nullifiers stable, calibration on real scanner images. See [docs/enrollment.md](docs/enrollment.md#open-problems).

The sections above about the Solidity contracts, BioHashing, Groth16 and the gateway describe the earlier design, still running on Shellnet until HUS on AVM is live.

See [docs/security.md](docs/security.md) for the full threat model.

---

## Roadmap

| Phase | Status |
|-------|--------|
| SDK: capture, extract, project, prove, verify | ✅ Complete |
| Groth16 circuit (Poseidon + R1CS) | ✅ Complete |
| Smart contracts (Registry + per-app HusApp) v2.5.0 | ✅ Deployed on Shellnet |
| On-chain E2E: off-chain verify + submitCommitment | ✅ Working |
| REST gateway + JS SDK | ✅ Complete |
| C FFI for Python/Go/Java/iOS | ✅ Complete |
| Face, voice, typing, touch and gait modalities | ❌ Removed (2026-11-27): they can't tell apart a whole population; Shellnet still runs the face build until HUS on AVM is live |
| Iris + fingerprint via USB scanners (self-scan or agent-supervised) | 🚧 In progress |
| HUS on AVM (Rust registry in `avm/contracts`) | 🚧 In progress |
| Timelocked upgrade mechanism | ✅ Implemented |
| Chunked proving key upload (17MB) | ✅ Implemented |
| Production audit | 📅 Planned |



## License

MIT License. See [`LICENSE.md`](LICENSE.md).

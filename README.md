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

## How apps use HUS

Every verification goes through the **HUS app** (Android, later iOS). There is no HUS API, no HUS server and no HUS code inside other apps, so there is nothing an integrating app can change or fake.

1. **The app opens the HUS app** with a link or QR code naming its registry and a value for the user's account (the *signal*).
2. **The user scans and signs up inside the HUS app.** Scanning, the user's secret and the zero-knowledge proof never leave the HUS app. The proof is tied to the signal, so nobody can move the sign-up to another account.
3. **The app reads its own registry on chain.** The sign-up log lists each nullifier with its signal: the account is verified, and the same person can't verify a second account in that app. Reading needs no HUS server and changes nothing.

Each app has its own registry. Registries have no owner: their owner key is zero and the network refuses outside calls. Enrolments need the operators' committee signatures and sign-ups need a valid proof, both checked by the contract itself. No single person, including the HUS developers, can change a registry. The committee can replace a registry's code, but only after the exact code has been public on chain for 30 days, and it can give that up for good ([how upgrades work](avm/contracts/registry/README.md#upgrades)).

A coin or any other contract can use HUS too, through any number of apps: its registry tells the contract directly who was verified, so no app can skip it ([docs/contracts.md](docs/contracts.md)).

The link format and the HUS app itself are being built; see the roadmap.

---

## Repository Structure

```
hus/
├── app/                  # The HUS app (Flutter, Android first): identity seed, sign-up proofs
│                         # for other apps; see app/README.md
├── sdk/                  # Core library: iris and fingerprint codes, liveness, records,
│                         # evidence fusion, MPC engine, membership proof; C FFI for the app
├── attest/               # Checks that submissions come from the genuine HUS app on a genuine device
├── node/                 # njd-node: the matching operator (DKG, sealed records, MPC matching,
│                         # committee signatures, hand-overs); Shellnet scripts and results
├── avm/contracts/        # AVM contracts (own workspace)
│   ├── registry/         #   per-app registry: enrol, revoke, rotate, sign up (STARK proof)
│   ├── membership/       #   zero-knowledge STARK membership proof (Poseidon2 tree)
│   ├── hybrid-sig/       #   Ed25519 + SLH-DSA committee signatures
│   ├── node-registry/    #   operators, stakes and epochs
│   ├── record-store/     #   encrypted enrolment records
│   └── examples/         #   cost measurements (STARK, SLH-DSA, earlier Halo2/BN254 trials)
├── avm/                  # earlier AVM/RUNWASM review material and Groth16 measurements
├── models/               # model files
├── scripts/              # Android/iOS library builds, model download
└── docs/                 # protocol and design documents (below)
```

## Documents

| Document | What it covers |
|---|---|
| [docs/enrollment.md](docs/enrollment.md) | The enrolment protocol and open problems |
| [docs/anti-fraud.md](docs/anti-fraud.md) | Fake scanners, fake body parts, farms, sold credentials |
| [docs/mpc-matching.md](docs/mpc-matching.md) | Matching on secret shares |
| [docs/decentralised-custody.md](docs/decentralised-custody.md) | Records on chain, threshold keys, rotating committees |
| [docs/attestation.md](docs/attestation.md) | Genuine-app and device attestation |
| [docs/recovery.md](docs/recovery.md) | Recovery (design, not built) |
| [docs/security.md](docs/security.md) | Threat model |
| [node/README.md](node/README.md) | The operator node and every Shellnet result |
| [avm/contracts/README.md](avm/contracts/README.md) | The contracts and what we learned about AVM |

`docs/whitepaper.md`, `docs/architecture.md`, `docs/design-rationale.md` and `docs/codebase-overview.md` describe the earlier design (face and other modalities, Groth16, the REST gateway) and are due to be rewritten.

---

## Security

- **Privacy:** Raw iris and fingerprint images never leave the user's phone. The codes leave only as secret shares, one per independent operator; no single operator can read them. The chain stores only commitments.
- **Unlinkability:** An app sees a nullifier for its own scope; nullifiers of different apps can't be linked to each other or to a registration.
- **Sybil resistance:** Duplicate detection on both irises and four fingers by the operators (multi-party computation), enrolment only with t-of-n operator signatures, and one nullifier per person per app enforced on chain with a verified zero-knowledge proof.
- **Bindings:** Scanner signatures tie each capture to the session. The phone's hardware attestation (and the agent's signature, when there is one) covers the registry, a session nonce, the credential commitment and the commitment to the shares, so the scanned person, the compared codes and the registered credential can't be swapped. Fake scanners, fake body parts, farms and sold credentials: [docs/anti-fraud.md](docs/anti-fraud.md).
- **Open:** who runs the operators, recovery that keeps nullifiers stable, calibration on real scanner images. See [docs/enrollment.md](docs/enrollment.md#open-problems).

See [docs/security.md](docs/security.md) for the full threat model.

---

## Roadmap

| Phase | Status |
|-------|--------|
| Iris and fingerprint codes, liveness, evidence fusion | ✅ Built (synthetic data; calibration on real scanners pending) |
| Matching on secret shares by three operators (MPC) | ✅ Built, run across machines |
| Ownerless per-app registries on AVM, STARK sign-up proofs | ✅ Live on Shellnet |
| Post-quantum: links, records, STARK proof, hybrid committee signatures | ✅ Built |
| Committee hand-over between epochs | ✅ Run on Shellnet |
| HUS app (Android): USB scanners → enrol → sign up | 🚧 Next |
| NotJustDex as the first app (link to the HUS app, read the registry) | 🚧 Next |
| Real scanner hardware and calibrated models | 📅 Waiting on hardware |
| iOS app, mainnet, who pays for sign-ups on mainnet | 📅 Later |
| Production audit | 📅 Planned |

## License

MIT License. See [`LICENSE.md`](LICENSE.md).

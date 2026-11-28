# HUS Security Model

> **Note.** Sections 3 and 5.2 describe the current design ([enrollment.md](enrollment.md)); the rest of this threat model was written for the earlier design and is being revised.

## 1. Threat Model

HUS operates under the following trust assumptions:

- **User device is trusted by the user.** The SDK runs on the user's device and the user controls their own biometric data.
- **The Acki Nacki blockchain is trust-but-verify.** Consensus is assumed honest-majority. Smart contract execution is verifiable.
- **The network is untrusted.** All communication occurs over TLS. Validator nodes may be Byzantine.
- **Third-party apps are untrusted.** Apps should not be able to extract information about users beyond the uniqueness result.

---

## 2. Adversary Capabilities

| Adversary | Capabilities | Cannot Do |
|-----------|-------------|-----------|
| Network observer | Read encrypted traffic metadata | Decrypt TLS payloads |
| Malicious validator | Reorder/withhold transactions | Forge ZK proofs |
| Compromised app | Submit any data to HUS contract | Extract raw biometrics from HUS |
| External attacker | MITM, replay requests | Generate valid proof without biometric |
| Sybil attacker | Create many accounts | Bypass biometric uniqueness check |

---

## 3. Privacy Guarantees

These hold for the current design ([enrollment.md](enrollment.md)). The earlier
design's guarantees (BioHashing projections stored on chain) did not hold: a
projection with a public seed can be undone, and a similarity-preserving vector on
chain is itself sensitive.

### 3.1 Raw images stay on the user's phone

The scanners plug into the user's own phone; codes are computed there and the
images discarded. Nothing else ever receives an image.

### 3.2 Codes leave only as secret shares

The template (both irises, four fingers) is XOR-shared among k independent
operators. One operator, or any k − 1 together, learn nothing about it. Matching by
multi-party computation reveals only match / no match. This relies on the operators
not all colluding.

### 3.3 Only commitments on chain

The registry stores identity commitments (to a secret on the phone) and record
commitments (to the shares). No biometric code is stored on chain in any form.

### 3.4 Unlinkable accounts

A sign-up reveals a Halo2 membership proof and the nullifier for that app's scope.
The proof doesn't reveal which registration is the person's; nullifiers of
different apps can't be linked.

## 4. Cryptographic Guarantees

### 4.1 Commitment Binding

Poseidon is computationally binding. Given a commitment $C$, it is infeasible to find a different preimage $(V_{obf}', \text{nonce}')$ such that Poseidon$(V_{obf}' \| \text{nonce}') = C$.

### 4.2 Commitment Hiding

Poseidon is preimage-resistant. Given $C$, it is infeasible to recover $V_{obf}$ or the nonce.

### 4.3 Proof Soundness

With Groth16 on BN254 (Powers of Tau trusted setup), a malicious prover cannot forge a valid proof for a false statement assuming the hardness of the discrete log problem in the random oracle model.

---

## 5. Attack Vectors and Mitigations

### 5.1 Replay Attack

**Threat:** An attacker captures a valid submission (commitment + proof) and resubmits it.  
**Mitigation:** The smart contract checks `registry.biometric_hashes.contains(&commitment)` before accepting. Duplicate commitments are rejected.

### 5.2 Biometric Spoofing

**Threat:** An attacker presents a fake biometric (photo, silicone finger, deepfake video).  
**Mitigation:** 
- Hardware attestation (see [attestation.md](attestation.md)): every verification and registration must come from the integrator's unmodified app on a genuine, locked device, for exactly that request. This stops scripts, emulators, rooted phones and repackaged apps from feeding in made-up vectors. It does not stop a fake iris or finger presented to a real scanner.
- Capture only through dedicated USB scanners (near-infrared iris camera, 500 ppi fingerprint scanner) plugged into the user's own phone, alone or with an enrolment agent watching, not phone cameras or sensors. Scanners sign each capture in hardware; see [anti-fraud.md](anti-fraud.md).
- Still open: presentation-attack detection for printed irises, patterned contact lenses and silicone or gelatin fingers (scanner PAD plus checks in the capture session).

### 5.3 Statistical Linkage

**Threat:** An attacker with access to multiple app registries attempts to link identities across apps.  
**Mitigation:** Different seeds → different matrices → different projected vectors. Without the projection seed, the commitment reveals nothing about the underlying biometric. The ZK proof reveals even less.

### 5.4 Front-Running

**Threat:** A validator observes a pending uniqueness proof and submits a conflicting proof.  
**Mitigation:** Acki Nacki's parallel execution model includes transaction ordering guarantees. The `user_account` field in the submission prevents account-level replay.

### 5.5 Sybil Attack

**Threat:** An attacker creates many accounts for the same human to gain disproportionate influence.  
**Mitigation:** The uniqueness score threshold (≥ 80) rejects re-registrations of the same biometric. The ZK proof ensures the rejecter cannot determine which account triggered the match.

---

## 6. Production Hardening Checklist

| Item | Priority | Status |
|------|----------|--------|
| Groth16 off-chain verify + verifier-signed submitVerified E2E | Critical | Not re-run after the change |
| Chunked proving key upload (17MB) | High | ✅ Done |
| Timelocked upgrade mechanism | High | ✅ Implemented |
| Third-party security audit | Critical | 📅 |
| Bug bounty program | Medium | 📅 |
| Formal verification of scoring logic | Medium | 📅 |
| On-chain Groth16 verification (future gosh.vergroth16 opcode) | Medium | 📅 Blocked |

---

## 7. Responsible Disclosure

If you discover a security vulnerability in HUS, please report it privately to `security@hus-protocol.io`. Please do not disclose vulnerabilities publicly until they have been addressed.

---

## 8. Known Limitations

- **No formal verification.** Smart contract logic has been manually reviewed.
- **Proving time.** Groth16 proof generation (~2000 constraints) takes 1–5s (native), 3–10s (WASM).
- **No on-chain Groth16 verification.** The `gosh.vergrth16` opcode uses hardcoded ZkLogin VKs, not custom circuit VKs. Proof verification is off-chain.

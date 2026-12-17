# HUS Security Model

> **Note.** Sections 3, 4.3 and 5.2 describe the current design ([enrollment.md](enrollment.md)); the rest of this threat model was written for the earlier design and is being revised.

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

### 3.2 Codes leave only as secret shares: who can reconstruct

The template (both irises, four fingers) is sealed on the phone under a key that
only the matching committee's threshold key can open, and only into shares. The
committee is **three operators using replicated secret sharing**: the secret is
split into three parts, and each operator holds two of them.

- **One operator alone learns nothing** about a template or the registry key.
- **Any two operators together can reconstruct everything**: the registry key,
  so every sealed record, and every kept share. The guarantee is one
  honest-but-curious or faulty operator out of three, not "all but one".

So the privacy of every enrolled person rests on no two committee operators
colluding, being compromised together, or sharing an administrator, a cloud
account or a backup. Operators must be run by independent parties. Each one's
administration, hosting and backups must be separate, and a backup must never
hold another operator's shares. A hand-over re-shares to the next committee,
which defends against old shares being combined later only if the leaving
operators really delete theirs.

### 3.2.1 What matching reveals to the operators

A match outputs one opened bit, "already registered or not", but the screening
path reveals more than that:

- **The fast path** compares the new record's irises with the epoch's shuffled
  store. It opens **which shuffled positions were close**. The operators learn
  how many stored records were close. Within one epoch, they also learn whether
  two attempts were close to the same position. They never learn which registry
  entry a position is. The shuffle is redone each epoch, so positions don't
  link across epochs.
- **Records enrolled since the last shuffle**, and every close position, get the
  full comparison (irises and fingers fused). Only the final bit is opened.
- **Flagged captures** (a missing finger, hidden irises) and a random 1-in-20
  audit go through the full comparison against everyone. The operators see
  that a full comparison ran.
- The operators see the time, the size and the outcome of every job.

### 3.2.2 What is kept after removal

Removing a slot never deletes the person's record or its shares: the slot is
still compared against, so a removed person can't enrol again (an app may still
hold their earlier pass). Removal stops the slot's membership proofs and nothing
more. Records and shares stay with the operators for the registry's lifetime.

### 3.2.3 Links between operators

The operators' links use a hybrid key exchange, X25519 and ML-KEM-768, with
traffic keys derived from both. A recording of the traffic, which carries
shares during a hand-over, can't be opened later by a quantum computer that
breaks X25519 alone. The handshake's Ed25519 signatures are not
post-quantum, but a recording doesn't help forge them.

### 3.2.4 Records and the quantum future

Records are kept for good, so a recording made today must stay closed
after a quantum computer exists. Each record's key is split into two
random halves: one encrypted under Saber (a structured lattice), one
under Frodo (plain LWE, no structure). Reading the key needs both, so it
stays secret while either scheme holds. The body is AES-256, which keeps
128-bit strength against a quantum search. Both capsules are CPA
encryption (no re-encryption check), as before.

### 3.3 Only commitments on chain

The registry stores identity commitments (to a secret on the phone) and record
commitments (to the shares). No biometric code is stored on chain in any form.

### 3.4 Unlinkable accounts

A sign-up reveals a zero-knowledge membership proof and the nullifier for
that app's scope. The proof doesn't reveal which registration is the
person's; nullifiers of different apps can't be linked.

Only the app a registry is bound to (its Android package and signing
certificate, fixed at init) can get a sign-up from the HUS app. Another
app gets one generic refusal, so it can't collect a person's nullifiers
from other apps' registries, can't learn whether the person is enrolled
in them, and can't take their one sign-up for an account it controls. The
scope is derived from the registry's address, so a copied registry (same
enrolments, bound to another app) can't produce proofs the original
accepts.

**One secret per registry.** The phone keeps one seed and derives a separate
identity secret for each registry from the seed and the registry's address
(`membership::secret_for`). So:
- a person's commitments in two registries are unrelated, and the chain
  doesn't show that one person is enrolled in both;
- an app can't probe a phone. It could deploy a registry bound to itself and
  enrol commitments it saw in other registries, but the phone has another
  commitment for that registry's address, which only it can compute. The
  app gets the same answer as for a stranger.

This doesn't depend on which code the registry runs or who its committee is.
Checking those wouldn't have been enough: an app could deploy the published
code with its own committee, enrol what it likes, then rotate to the
operators' public keys.

Every app still learns, for its own registry, whether the person is enrolled
there and has signed up. That is what it asks HUS for.

**A contract's registry** (a coin used through many apps,
[contracts.md](contracts.md)) takes requests from any app, so the check is the
person's own approval:
- HUS shows the account the app named and what approving it does. Until the
  person approves, the app gets `cancelled` whatever the reason, so it can't
  learn who is enrolled.
- The proof is bound to that account and to the link's number, so it can't be
  used for another account or replayed after a later one.
- After approval the app, like everyone reading the chain, knows the person's
  id **in that registry**. It is unrelated to their ids elsewhere.
- What remains: a person can be talked into approving someone else's account.
  They can move their place back; they can't undo what that account received
  meanwhile.

**Open:** an app that chooses its own registry's committee holds that
registry's record key, so that committee could open the records enrolled
there. Before real enrolments, the phone or station must seal records only
for a registry whose key the node registry's committee generated.

### 3.5 Who can change a registry's code

The committee, with its usual threshold of signatures, can propose new code
for a registry. The proposal is written on chain with the code's exact hash
and can run only 30 days later. Anyone can then send the call that runs it.
The address stays, so apps, enrolments and ids stay.

- **What this adds to the committee's power.** It could already enrol people
  who don't exist. New code could also change the rules: accept false proofs,
  or undo sign-ups. The 30 days are there so that people can compare the hash
  with the published source and leave if it doesn't match. The delay is in
  the code, not in the state, so one registry can't have a shorter one.
- **Locking** gives the power up for good. It is meant for after an audit.
- **The package key.** The network accepts an upgrade only to a version
  published in the same code package, and only the key that first published
  the package can add versions. That key can't change a registry: the
  committee names the exact hash. But whoever holds it can refuse to publish,
  and if it is lost no registry of that package can ever be upgraded. One
  person must not hold it. **Open**, to settle before any deployment:
  - best, a package with no owner that still takes new versions, if the
    network allows one. The record format has room for "no owner", but the
    AVM SDK's docs and published sources (0.7.4) don't say who may then
    publish. A question for the AVM team;
  - otherwise a threshold Ed25519 key the operators generate together, so
    that no one ever holds it whole. Not built.
- **Networks.** On the local stand the whole upgrade works. The SDK's network
  commands (0.7.4) can publish a new package but not a new version of an
  existing one, so an upgrade on Shellnet can't be tried with them yet.
- **Publish first.** The first to publish a given build on a network owns its
  package, and this source is public. Before deploying a registry, operators
  must check that the package owner is their key.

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
| Timelocked upgrade mechanism | High | ✅ Registry version 4: committee approval, 30 days public; tested on the local stand, not deployed |
| Threshold key for publishing registry code (3.5) | High | 📅 Before any deployment |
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

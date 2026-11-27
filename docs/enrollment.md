# Enrolment and sign-up (current design)

How a person becomes registered in an app's HUS registry, and how they then open
exactly one account in that app without revealing which registration is theirs.
This replaces the earlier design described in `whitepaper.md`,
`design-rationale.md` and `architecture.md` (face and typing vectors, projected
with a public seed and stored on chain), which is kept only for history.

## What leaves the phone, and what doesn't

- **Raw images never leave the user's phone.** The agent's USB scanners plug into
  the user's own Android phone; iris and fingerprint codes are computed there
  (`sdk/src/iris`, `sdk/src/fingerprint`) and the images are discarded.
- **The codes do leave, but only as secret shares**, one per independent matching
  operator (`sdk/src/record.rs`). One operator, or any group missing one share,
  learns nothing about them. Matching uses multi-party computation, which reveals
  only match / no match.
- **The chain stores only commitments**: the person's identity commitment and a
  commitment to their record shares. No biometric code, transformed or not, is
  ever stored on chain.
- **Apps see only a membership proof and an app-specific nullifier.**

## Enrolment

```text
phone (user's own, attested app)     agent            operators 1..k (committee)        registry (AVM)
  capture via scanners, liveness
  codes → template (both irises, 4 fingers)
  secret credential s → identity commitment id = H(TAG_ID, s)
  shares of template, c_i, record commitment rc
  challenge = H(registry ‖ session nonce ‖ id ‖ rc)
  hardware attestation over challenge ─────► co-signs challenge
  bundle_i (share_i, salt_i, c_1..c_k, rc) ───────────────► check attestation and agent signature
                                                            check share_i opens c_i, c's give rc
                                                            lock; MPC compare with all stored
                                                            no match → store share_i, unlock
                                                            t-of-n sign enroll(id, rc, next index) ──► append id to the tree
```

Bindings: the attestation and the agent's signature cover `challenge`, which names
the registry, a nonce the committee issued for this session, the identity
commitment and the record commitment. The record commitment covers every share
commitment, and each operator checks that its own share opens its commitment. So
the capture that passed liveness, the template that was compared and the credential
that enters the registry can't be mixed and matched.

Formats (`sdk/src/record.rs`):

| Value | Definition |
|---|---|
| template | version ‖ left iris ‖ right iris ‖ left thumb ‖ right thumb ‖ left index ‖ right index (each code length-prefixed, in its own byte format) |
| share_i | XOR secret sharing of the template into k shares |
| c_i | SHA-256("HUS-RECORD-SHARE-v1" ‖ i ‖ salt_i ‖ len ‖ share_i) |
| record commitment | SHA-256("HUS-RECORD-v1" ‖ k ‖ c_1 ‖ … ‖ c_k) |
| challenge | SHA-256("HUS-ENROL-CHALLENGE-v1" ‖ registry address ‖ session nonce ‖ identity commitment ‖ record commitment) |

The registry (`avm/contracts/registry`) accepts an enrolment only with t-of-n
committee signatures over (its own address, the next tree index, identity
commitment, record commitment), refuses duplicate identity commitments and
computes the new Poseidon root itself. Because each signature names the next index,
enrolments are ordered on chain and a signature can't be used twice.

## Sign-up in an app

The phone proves in zero knowledge (Halo2, `circuits/src/membership.rs`) that its
identity commitment is in the registry's tree, and gives the nullifier
`H(TAG_NULLIFIER, s, scope)` for the app's scope, bound to the new account by the
`signal` input. The registry verifies the proof on chain, checks the root is
current or recent and refuses a nullifier it has already seen. Nullifiers of
different apps can't be linked to each other or to a registration.

## Open problems

- **Operators.** At least 3 independent operators are needed; none are chosen yet.
  Threshold authorization trusts that enough of them behave correctly.
- **Ordering on the operators' side.** Two simultaneous enrolments of one person
  could both pass the comparison before either is stored. Operators must lock,
  compare and insert as one step; on chain the next-index binding already orders
  enrolments.
- **Recovery.** A new secret would mean new nullifiers, letting a person sign up
  again in an app. Design in [recovery.md](recovery.md): no escrow and nothing
  restored; a re-scan finds the person's existing slot in the app's registry and
  gives it a new key, the old credential dies, apps count only accounts that can
  still prove membership, and one-time actions only accept credentials issued
  before they opened.
- **Production keys** for the membership circuit must come from the Hermez Powers
  of Tau; the current ones are from a local test setup.
- **Thresholds** for iris and fingerprint matching are calibrated on synthetic data
  only; they need real scanner images.

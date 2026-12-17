# Enrolment and sign-up (current design)

How a person becomes registered in an app's HUS registry, and how they then open
exactly one account in that app without revealing which registration is theirs.
This replaces the earlier design described in `whitepaper.md`,
`design-rationale.md` and `architecture.md` (face and typing vectors, projected
with a public seed and stored on chain), which is kept only for history.

## What leaves the phone, and what doesn't

- **Raw images never leave the user's phone.** Approved USB scanners plug into
  the user's own phone, and they sign every capture in hardware. Iris and
  fingerprint codes are computed there (`sdk/src/iris`, `sdk/src/fingerprint`)
  and the images are discarded. The phone keeps only its owner's template,
  encrypted, for holder checks.
- **The codes do leave, but only as secret shares**, one per independent matching
  operator (`sdk/src/record.rs`). The committee is three operators, each holding
  two of three parts: one operator alone learns nothing, but **any two together
  can reconstruct**. Matching uses multi-party computation; it opens one
  match / no-match bit, plus what screening reveals (`docs/security.md` §3.2.1).
- **The chain stores only commitments**: the person's identity commitment and a
  commitment to their record shares. No biometric code, transformed or not, is
  ever stored on chain.
- **Apps see only a membership proof and an app-specific nullifier.**

## Enrolment

## Who is present: self-scan or agent

Each registry's policy (`sdk/src/assurance.rs`) names the lowest level it
accepts:

- **Self-scan** (the default): the person scans themselves with approved
  scanners on their own phone. Nobody else sees the enrolment.
- **Agent-supervised**: a trained agent also watches and signs each
  enrolment slot. High-stakes apps (votes, airdrops) can require it.
  Exception records always need it.

How fake scanners, fake body parts, farms and sold credentials are stopped
is in [anti-fraud.md](anti-fraud.md).

### The station pipeline (built: `sdk/src/station.rs`)

With decentralised custody the phone (or the agent's station) seals one
encrypted record instead of making shares for fixed operators.
`station::seal_enrolment` (C: `hus_station_seal`) takes each eye's
pupil-reflex session and the four finger images:

1. **Liveness:** each pupil must follow the session's light schedule, or
   the capture is refused (re-scan with a fresh nonce).
2. **Iris codes:** per eye, the sampled frame with the most usable bits.
3. **Lens check:** the most constricted frame against the most dilated
   one.
4. **Finger templates:** a finger declared missing is stored empty and
   flagged.
5. **The capture report** (one byte of reasons for the full comparison).
   The template is encrypted to the registry's key, and the record is
   stored as `identity ‖ report ‖ record` with its commitment, which the
   enrolment challenge binds.

Only the sealed record leaves the device. The measurements behind the
report stay on it. On node1, records sealed this way enrolled and were
matched by the committee (`njd-node seal-station`, `node/README.md`).

The diagram below is the earlier fixed-operator flow.

```text
phone (user's own, attested app)        [agent]          operators 1..k (committee)        registry (AVM)
  approved scanners sign each capture (session nonce, slot, counter, image hash)
  pupil light reflex on a random schedule
  codes → template (standard or exception record, fixed length)
  seed + registry address → secret s (one per registry) → identity commitment id = H(TAG_ID, s)
  shares of template, c_i, record commitment rc
  challenge = H(registry ‖ session nonce ‖ id ‖ rc)   (one per app enrolled in)
  8 slots: challenges + random filler
  scanner usage tag for each registry
  fresh attested key per slot ────────► signs each of the 8 slots
  bundle_i (share_i, salt_i, c_1..c_k, rc, attestation, [agent sig], usage tag) ──► check attestation, [agent sig], policy
                                                            refuse a usage tag already seen
                                                            check share_i opens c_i, c's give rc
                                                            lock; MPC compare with all stored
                                                            no match → store share_i, unlock
                                                            t-of-n sign enroll(id, rc, next index) ──► append id to the tree
```

Bindings: each enrolment challenge names the registry, a nonce that
registry's committee issued, the identity commitment and the record
commitment. One scan can enrol the person in up to 8 apps: their challenges
are shuffled among random filler, and the phone attests each slot with a
fresh hardware key, which the agent (if present) also signs separately. The
agent sees 8 random-looking values and learns neither which apps nor how
many. The operators of one app receive signatures over their own challenge
only, so there is no value that also appears in another app's enrolment. The
record commitment covers every share commitment, and each operator checks
that its own share opens its commitment. So the capture that passed
liveness, the template that was compared and the credential that enters the
registry can't be mixed and matched.

Formats (`sdk/src/record.rs`):

| Value | Definition |
|---|---|
| template | version 2 ‖ 12 slots (left iris, right iris, ten fingers), each tag 0 skipped / 1 missing / 2 code (+ length-prefixed code), zero-padded to 9,216 bytes so every record looks the same length |
| share_i | XOR secret sharing of the template into k shares |
| c_i | SHA-256("HUS-RECORD-SHARE-v1" ‖ i ‖ salt_i ‖ len ‖ share_i) |
| record commitment | SHA-256("HUS-RECORD-v1" ‖ k ‖ c_1 ‖ … ‖ c_k) |
| challenge | SHA-256("HUS-ENROL-CHALLENGE-v1" ‖ registry address ‖ session nonce ‖ identity commitment ‖ record commitment) |
| session slots | 8 values: the challenges at random positions, the rest random; each attested with a fresh key, and signed by the agent as SHA-256("HUS-AGENT-SLOT-v1" ‖ slot) |
| scanner capture | Ed25519 over SHA-256("HUS-SCANNER-CAPTURE-v1" ‖ session nonce ‖ slot ‖ counter ‖ SHA-256(image)); checked by the app, never sent to operators |
| usage tag | SHA-256("HUS-SCANNER-USAGE-TAG-v1" ‖ BLS signature over (registry, month, k < quota)); the only thing operators learn about the scanner |

The registry (`avm/contracts/registry`) accepts an enrolment only with t-of-n
committee signatures over (its own address, the next tree index, identity
commitment, record commitment), refuses duplicate identity commitments and
computes the new Poseidon root itself. Because each signature names the next index,
enrolments are ordered on chain and a signature can't be used twice.

## Privacy between apps

HUS must not reveal which apps a person uses. Two places could:

**The operators.** Operators serving several apps could try to compare one person's
records across registries and learn that the same person is in app A and app B.

- Each registry names its own committee (the registry contract's init data), and
  apps that want full separation use disjoint operator sets. Linking a person
  across two apps then needs the operators of both apps to collude.
- Operators keep one store per registry and compare a new record only with the
  store of the registry its challenge names. A comparison across registries isn't
  part of the protocol. It needs two of a registry's three operators, so two
  honest operators refusing block it.
- Every enrolment is shared afresh, so a person's shares in two registries never
  resemble each other.
- What remains: if two operators of each app's committee collude, they can link
  the person. That is the same collusion that would expose the biometric codes
  themselves.

**One scan, several apps.** Nothing signed in one app's enrolment appears in
another's: each slot is attested with its own fresh key and signed on its own.
Usage tags of one scanner differ in every registry and every month.

**The agent**, when there is one, learns neither which apps the person enrols in
nor how many: it signs 8 random-looking slots. It does know that someone was
scanned. With self-scans nobody does.

**The scanner** is never identified to operators: a person's own scanner would
otherwise act as an identifier across apps.

## People who can't give both irises and four fingers

A missing finger or eye, an eye condition, or prints worn smooth must not shut
anyone out. Such a person gives an **exception record** (`sdk/src/person.rs`):
every part they have (both irises if present, all ten fingers) and the rest
declared missing. Rules:

- an agent must confirm the missing parts, because otherwise one person could
  enrol twice, once "without" the parts they gave the first time;
- every present part is required, so a second record shares with the first
  every part that wasn't falsely declared missing;
- at least both irises, or four parts in all. With less, the person can't be
  told apart reliably and needs another way to prove uniqueness (still open);
- templates are fixed-length, so operators can't tell from the shares who
  has an exception record or which parts they lack.

## Holder checks

Before an action an app marks as important, the phone asks its owner to
re-scan one iris or two fingers, chosen at random from the app's nonce, and
compares them with the template it keeps (`sdk/src/holder.rs`). Only then does
it make the membership proof. A sold or rented credential fails this check.

## Sign-up in an app

The phone proves in zero knowledge that its identity commitment is in the
registry's tree, and gives the nullifier for the app's scope, bound to the
new account by the `signal` input. The proof is a STARK with no trusted
setup (`avm/contracts/membership`, made by `sdk/src/membership.rs` in about
0.3 s, about 59 KB). The identity commitment is `P(s ‖ 2 ‖ 0⁷)` and the
nullifier `P(s ‖ 1 ‖ scope)`, with Poseidon2 over KoalaBear. `s` is derived
from the phone's seed and the registry's address, so a person's commitments
in two registries can't be linked. The registry verifies the proof on chain, checks the root is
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
- **Thresholds** for iris and fingerprint matching, the pupil reflex and the
  scanner quota are calibrated on synthetic data only; they need real scanner
  images.
- **Scanners** that sign captures and usage tags in hardware: models still to
  be chosen, or our own scanner board.
- **Fingerprint decisions on shares**: the fixed-length code misses some
  fingers of a returning person. A minutiae comparison (MCC) on shares is
  built and matches the plain result exactly; screening, oblivious candidate
  selection and evidence fusion around it are still to build
  ([mpc-matching.md](mpc-matching.md)).

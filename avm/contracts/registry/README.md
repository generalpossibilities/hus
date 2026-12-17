# HUS registry (AVM)

One registry per app, or per contract. It answers "is this account a registered person who
hasn't signed up here before?" without ever holding biometric data.

- **`core/`** (`hus-registry-core`): the state machine, independent of the AVM
  SDK, tested natively with real hybrid signatures (`cargo test --release`).
- **`contract/`** (`hus-registry`): the AVM contract. Committee signatures
  are hybrid (`../hybrid-sig`): Ed25519 through the runtime's precompile and
  SLH-DSA-SHA2-128s hashing through the SHA-256 precompile, both required; membership proofs through the zero-knowledge STARK
  verifier (`../membership`, no trusted setup), state written as patches when
  the runtime asks.
- **`scripts/stand.py`**: end-to-end test and FUEL per operation on a local stand.
- **`core/examples/fixtures.rs`**: test committee (fixed seeds, **never for real
  use**), init data, signed call bodies and a fresh membership proof.

The tree is Poseidon2 over KoalaBear, the same hash the proof uses (see
`../membership/README.md`). A digest is 32 bytes: 8 × u32 LE, each below
the KoalaBear modulus. State version 4. Version 3 had no contract-bound
registries and no upgrades (and can't be upgraded). Version 2 stored a scope chosen
at init and had no app binding. Version 1 was Poseidon over BN254 with
Halo2 proofs from a test setup and Ed25519-only committee keys.

## Bound to one app, scoped by its own address

An app-bound registry names the one app that may ask the HUS app for
sign-ups to it. The binding is set at init and has no method that changes
it. The contract only stores it. The HUS app checks the
asking app against it before it reads or reveals anything about the
person, and gives every other app one generic refusal.

- **The binding** is `app_id` = SHA-256(`HUS-APP-v1` ‖ platform ‖ name
  length ‖ name ‖ certificate SHA-256). Platform 1 is Android: the package
  name, and the SHA-256 of a signing certificate. Any certificate in the
  app's signing lineage matches, so key rotation keeps working.
- **The nullifier scope** is not stored: it is `scope_of(address)` =
  SHA-256(`HUS-SCOPE-v1` ‖ dapp id ‖ account id), and `signup` refuses any
  other.
  - Without that, anyone could deploy a copy of a registry with the same
    scope, bind it to their own app, and enrol the same public identity
    commitments in the same order. The copy would reach the same root,
    and a proof made for it would pass at the original.
  - With it, the copy's proofs name the copy's address.
  - Phones add a second barrier: they derive a separate secret for each
    registry address (`sdk/src/membership.rs`), so a person enrolled in
    the original isn't enrolled in the copy.
  - AVM derives an address from the init data, so the scope can't be
    written at init; `signup` derives it from the address it runs at.

## Bound to a contract

For a coin, or any contract used through many apps
([docs/contracts.md](../../../docs/contracts.md) is the guide, and
[`examples/hus-consumer`](../examples/hus-consumer/core/src/lib.rs) a working
one). Init data starts with the byte 2 instead of an app.

- **The consumer** is named once by the committee (`bind_consumer`), because
  its own address may depend on this registry's. Nobody can sign up before.
- **A sign-up names an account.** The proof's signal is
  `link_signal(account, sequence)` = SHA-256(`HUS-LINK-v1` ‖ account ‖
  sequence), so it works for that account only, and once.
- **The registry tells the consumer**, by a message to `hus.verified` from
  its own address. The call that causes the message pays for it: it must
  bring at least 10 SHELL, so nobody can drain the registry's rent.
- **One link per person.** A later proof with the next sequence renews it or
  moves it to another account. The log entry is rewritten in place, so moving
  can't fill the registry.
- **`announce`** repeats what the log says, with the original time, if the
  first message failed.

## Upgrades

The committee can replace the code of a registry at the same address:

1. An operator publishes the new build as a version of this contract's
   package. Everyone can rebuild it from source and compare the hash.
2. The committee signs `propose_upgrade` (code id ‖ code hash). The block
   time is recorded on chain.
3. After `UPGRADE_DELAY`, 30 days, anyone can send the upgrade call
   (`CODE_UPGRADE_METHOD_ID`, code id ‖ hash). The network refuses code with
   any other hash. Until then the committee can cancel; a new proposal starts
   the 30 days again.
4. The new code must read the old state, and convert it if the format
   changed. Try it on the stand on a copy of the real state first: code that
   can't read its state leaves the registry stuck.

`lock` ends upgrades for good. A proposal outlives a committee rotation,
since committees can change more often than every 30 days, and the new
committee can cancel it.

`registry.signup` and its one opaque `bytes` argument are what apps depend
on: no version may rename or split them. The HUS app must be able to read the
new state before an upgrade runs, which is the other reason for the 30 days.

Who can publish versions, and what that key can and can't do:
[docs/security.md, 3.5](../../../docs/security.md).

With the node: `njd-node approve <key> <chain.json> propose-upgrade <code>`
at each operator, then `submit`.

## Committee signatures

Each committee key is 64 bytes: an Ed25519 key ‖ an SLH-DSA-SHA2-128s key
(FIPS 205, hashes only). A signature is 7,920 bytes, the two signatures
side by side, and counts only if **both** verify: it stays unforgeable while
either scheme holds, so a quantum computer that breaks Ed25519 doesn't let
anyone enrol, revoke or rotate. An operator derives its SLH-DSA key from its
existing 32-byte Ed25519 secret, so key files don't change. See
`../hybrid-sig/README.md` for the choice of scheme.

## No owner

The registry has **no owner**. `init` writes an all-zero owner key whatever
the deploy names, and nothing writes the slot afterwards, so the network
refuses every external call to it (`AccountKeyNotAllowed`, before any
charge). It is reached only by internal messages, from the operators' and
users' own wallets, which pay their own fees.

- **Every change is authorised inside:** the committee's signatures
  (`enroll`, `revoke`, `rotate`, `bind_consumer` and the upgrade steps) or a
  membership proof (`signup`). Who sends the message doesn't matter.
- **The code can't be replaced on anyone's say-so:** only by the committee's
  proposal, 30 days old ([Upgrades](#upgrades)).
- **`wallet.receive`:** value-only messages (rent) are accepted from anyone
  and change nothing; the faucet's and wallets' standard method id.

Anyone can check the first 32 bytes of the registry's state: all zero.

## Distinct committee keys

`init` and `rotate` refuse a committee in which either half of a key appears
twice, or is all zero. Otherwise one private key listed at two indices (even
beside two different keys of the other kind) would count as two signers. Signature checks also count distinct keys, not only distinct
indices. The record store applies the same rule.

## How it works

The matching committee (t-of-n hybrid keys) compares a new person's iris and
fingerprint codes with everyone registered, off chain and in secret, and signs
what may enter. On chain the registry keeps:

- a **Poseidon Merkle tree of identity commitments** (depth 20), computed by the
  contract itself, and the last 32 roots;
- an append-only **log**: enrolments (identity commitment ‖ record commitment),
  revocations, sign-ups (nullifier ‖ signal). The record commitment commits to the
  secret shares of the person's codes the operators hold, and the phone's
  attestation binds it to the capture: see `sdk/src/record.rs` and
  [docs/enrollment.md](../../../docs/enrollment.md).

| Method | Body | Authorised by | Effect |
|---|---|---|---|
| `registry.enroll` | identity ‖ record ‖ sigs | t-of-n over (registry address, **next index**, identity, record) | refuses duplicates; appends to the tree (frontier: no path needed) |
| `registry.revoke` | index ‖ 20 siblings ‖ sigs | t-of-n over (address, operation counter, index) | checks the path against the root, zeroes the leaf, **forgets older roots** |
| `registry.rotate` | t ‖ n ‖ keys ‖ sigs | t-of-n of the current committee, over the counter | replaces the committee |
| `registry.signup` | root ‖ scope ‖ nullifier ‖ signal ‖ proof | a zero-knowledge STARK membership proof (about 59 KB), verified on chain | root must be current or recent, scope this registry's (`scope_of` its address), nullifier unused; records it |
| `registry.signup`, bound to a contract | root ‖ scope ‖ nullifier ‖ signal ‖ account (64) ‖ sequence (u32) ‖ proof | the same proof | sets or moves the person's link and tells the consumer |
| `registry.announce` | nullifier ‖ account ‖ sequence | nobody: it must match the log | tells the consumer again |
| `registry.bind_consumer` | address ‖ sigs | t-of-n over the counter, once | names the consumer |
| `registry.propose_upgrade` | code id ‖ code hash ‖ sigs | t-of-n over the counter | starts the 30 days |
| `registry.cancel_upgrade`, `registry.lock` | sigs | t-of-n over the counter | drops the proposal; ends upgrades for good |
| the network's upgrade method | code id ‖ code hash | nobody: the proposal, 30 days old | switches to that code |
| `wallet.receive` | none | anyone (value only) | nothing: funds the registry's rent |

Every method is called by internal message (`caller = "internal"`).

Signatures name the registry's address and a value that moves after every use
(the next index, or the counter), so they can't be replayed here or used on
another registry. Every listed signature must be valid and from a distinct
member.

`init` data: the byte 2 for a contract-bound registry, or an app binding (platform (1, Android = 1) ‖ package name length
(1) ‖ package name ‖ signing certificate SHA-256 (32)) ‖ t ‖ n ‖ n ×
hybrid key (64). t is at most 8: more signatures don't fit a message.

Signatures in a body: count (u8) ‖ count × (key index (u8) ‖ hybrid signature (7,920)).

State: a 2,942-byte header (owner key slot, always zero; configuration, committee, root, root
history, tree frontier, kind, consumer, proposed upgrade) and 65-byte log entries.
Capacity: about 32,000 people per registry under the 4 MiB account data
limit; splitting a registry across accounts comes later.

## Status

- **Version 4** (2026-12-17, SDK 0.7.4 stand, node1): all 64 checks and 6
  measurements of `scripts/stand.py` pass. Beyond the list below:
  - an upgrade needs two signatures and 30 full days; a cancelled one and one
    with another hash are refused (the second by the network); the real one
    then runs, sent by an ordinary wallet, and the address, enrolments and
    sign-ups stay. After `lock` nothing can be proposed;
  - the example coin pays only a wallet this registry named. A forged notice,
    a proof sent with another wallet, a second claim the same day from the
    person's second wallet, and a verification older than 90 days are refused.

  FUEL: enroll 22–24M, sign-up 67–68M, revoke 21–22M, rotate 18–19M, propose
  an upgrade 17–18M. The WASM is 234 KB.
- Version 2, `scripts/stand.py` (2026-12-04, SDK 0.6.8 stand, node1, precompile verifier) sends every call
  from an operator's wallet and checks its status and its effect on the
  registry's state. All 20 checks and 5 measurements pass:
  - the owner slot is zero, and an external call is refused even from the
    deployer;
  - enrolments and the Merkle root, and the refusals (one signature, a
    replayed index, a duplicate);
  - a sign-up with a fresh STARK proof verified on chain, while a changed
    signal and a reused nullifier are refused;
  - a revocation, then an enrolment, after which the root is exact;
  - rotation: refused to a committee listing a key twice; to a new
    committee, after which the old committee is refused and the new one
    enrols.

  FUEL forwarded by the wallet:

  | | Halo2 + BN254 Poseidon, Ed25519 (version 1) | STARK + Poseidon2, Ed25519 (3 Dec) | hybrid, SLH-DSA in WASM | **hybrid, SLH-DSA over the precompile (version 2)** |
  |---|---|---|---|---|
  | enroll | 27–28M | 4–5M | 63–65M | **20–22M** |
  | signup | 265–266M | 67–68M | 67–68M | **67–68M** |
  | revoke | 53–54M | 4–5M | 63–64M | **20–21M** |
  | rotate | under 1M | under 1M | 57–58M | **16–17M** |
  | contract WASM | about 290 KB | 216 KB | 235 KB | 220 KB |

  The sign-up's 59 KB proof travels in the wallet's internal message. Every
  committee action verifies two SLH-DSA signatures at about 8–9M FUEL each
  (`../hybrid-sig`'s verifier over the SHA-256 precompile; RustCrypto's in
  WASM took 31M). At the stand's 1M FUEL per SHELL that's about 21 SHELL an
  enrolment, against 5 before the hybrid.
- Who runs the committee is not decided yet (it needs at least 3 independent
  operators).

## Run

```
cd core && cargo test --release            # native, any machine

# on the stand host, as the stand user, next to the SDK's crates/, under a
# Cargo.toml declaring the SDK crate's workspace
cd contract && cargo +1.99.1 generate-lockfile && cd ../core && cargo +1.99.1 generate-lockfile && cd ..
python3 scripts/stand.py --sdk ~/.local/share/avm-sdk/current --out run1
```

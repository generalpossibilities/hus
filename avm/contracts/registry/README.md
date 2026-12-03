# HUS registry (AVM)

One registry per app. It answers "is this account a registered person who
hasn't signed up here before?" without ever holding biometric data.

- **`core/`** (`hus-registry-core`): the state machine, independent of the AVM
  SDK, tested natively with real Ed25519 signatures (`cargo test --release`).
- **`contract/`** (`hus-registry`): the AVM contract. Ed25519 through the
  runtime's precompile, membership proofs through the halo2 verifier (vendored,
  see `contract/vendor/README.md`), state written as patches when the runtime asks.
- **`scripts/stand.py`**: end-to-end test and FUEL per operation on a local stand.
- **`core/examples/fixtures.rs`**: test committee (fixed seeds, **never for real
  use**), init data and signed call bodies.

## No owner

The registry has **no owner**. `init` writes an all-zero owner key whatever
the deploy names, and nothing writes the slot afterwards, so the network
refuses every external call to it (`AccountKeyNotAllowed`, before any
charge). It is reached only by internal messages, from the operators' and
users' own wallets, which pay their own fees.

- **Every change is authorised inside:** the committee's signatures
  (`enroll`, `revoke`, `rotate`) or a membership proof (`signup`). Who
  sends the message doesn't matter.
- **The code can't be replaced:** an AVM upgrade needs the contract to
  answer the upgrade method, and the registry refuses it like any unknown
  method.
- **`wallet.receive`:** value-only messages (rent) are accepted from anyone
  and change nothing; the faucet's and wallets' standard method id.

Anyone can check the first 32 bytes of the registry's state: all zero.

## Distinct committee keys

`init` and `rotate` refuse a committee that lists any key twice or holds an
all-zero key. Otherwise one private key listed at two indices would count as
two signers. Signature checks also count distinct keys, not only distinct
indices. The record store applies the same rule.

## How it works

The matching committee (t-of-n Ed25519 keys) compares a new person's iris and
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
| `registry.signup` | root ‖ scope ‖ nullifier ‖ signal ‖ proof | a Halo2 membership proof, verified on chain | root must be current or recent, scope this registry's, nullifier unused; records it |
| `wallet.receive` | none | anyone (value only) | nothing: funds the registry's rent |

Every method is called by internal message (`caller = "internal"`).

Signatures name the registry's address and a value that moves after every use
(the next index, or the counter), so they can't be replayed here or used on
another registry. Every listed signature must be valid and from a distinct
member.

`init` data: scope (32 bytes, the app's nullifier scope) ‖ t ‖ n ‖ n × Ed25519 key.

State: a 2,296-byte header (owner key slot, always zero; configuration, committee, root, root
history, tree frontier) and 65-byte log entries. Capacity: about 16,000 people
per registry under SDK 0.6.5's 1 MiB account data limit (4× under 0.6.6);
splitting a registry across accounts comes later.

## Status

- `scripts/stand.py` (2026-12-03, SDK 0.6.8 stand) sends every call from an
  operator's wallet and checks its status and its effect on the registry's
  state. All 23 checks pass:
  - the owner slot is zero, and an external call is refused even from the
    deployer;
  - enrolments, the Merkle root, the refusals (one signature, a replayed
    index, a duplicate), a sign-up with the Halo2 proof verified on chain
    (a forged signal and a reused nullifier refused), and a revocation;
  - rotation: refused to a committee listing a key twice; to a new
    committee, after which the old committee is refused and the new one
    enrols.

  FUEL forwarded by the wallet: enroll 27–28M, signup 265–266M, revoke
  53–54M, rotate under 1M. These are the same as the earlier external-call
  measurements on SDK 0.6.5 and 0.6.6 (message cap 1,031,871,955).

- The embedded verifying key is the k = 13 membership circuit from a **local test
  setup with a public seed**: anyone could forge a proof against it, so it is fit
  for test data only. Production parameters must come from an authenticated
  ceremony, with published circuit, parameter and artifact digests. The registry
  can't be upgraded, so that means deploying a new registry.
- The alternative with no setup at all, measured 2026-12-03
  (`../examples/stark-verify`): a zero-knowledge STARK (Plonky3, hiding FRI,
  Keccak) verifies on AVM for 88–89 M FUEL against Halo2's 265–266 M, with
  an 86 KB proof made in under 0.3 s. It is hash-based, so plausibly
  post-quantum. Using it means a Poseidon2 (KoalaBear) tree in the contract
  and a new membership circuit.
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

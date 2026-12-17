# Recovery (design, not built yet)

## Principle

HUS is decentralised and never identifies anyone. It knows one thing: whether this
person already holds a place in this app's registry. Recovery must not change that.
So it must not:

- let anyone but the user hold the user's secret (no escrow with operators);
- let anyone, including all the operators together, compute a person's nullifiers
  or link their accounts across apps;
- turn a biometric match into "you are the same person as before, here is your old
  life back".

An earlier draft escrowed the person's secret with the operators; colluding
operators could then have linked that person's accounts in every app. It is
withdrawn.

## The problem recovery has to solve

A person's phone holds a secret `s`. The registry's tree holds their leaf, made from
`s`; for each app the phone derives a nullifier `H(s, scope)`, and the app refuses
a nullifier it has seen. A person who loses their phone loses `s`. If they were
given a new secret, their nullifiers would be new, and an app could accept a second
account from them.

## Same slot, new key

Registries are per app, and the biometric comparison already allows each person
**at most one slot** in an app's registry. That slot, not the secret, is what makes
a person "already registered here". Recovery keeps the slot and replaces the key:

1. The person, on a new phone, is scanned again as at enrolment (signed
   scanner captures, attested app, and an agent if the registry requires one).
2. The operators' comparison finds that this person already holds slot `i` in this
   registry. At enrolment that means "refuse"; for a recovery request it means
   "replace slot `i`'s key". The operators learn nothing they didn't already know:
   that this body holds slot `i`.
3. The new phone makes a fresh secret `s′`. The committee signs a registry
   **replace** of leaf `i` with the new leaf. The old leaf leaves the tree.

Nobody restores `s`. Nobody holds `s′` but the new phone.

## Why this still allows only one account per app

**One active account.** The old credential can no longer prove membership, because
its leaf is gone. An app counts an account as active only while its owner can prove
membership against a recent root: at sign-up, and again for anything that matters
(posting, voting, claiming) or at intervals. After a recovery the old account goes
inactive, and the person may open one new account. At any moment a person has at
most one active account per app.

**No double use of one-time actions.** For a vote, an airdrop or anything else that
must happen once per person, the leaf records when it was issued:

```text
leaf      = H(TAG_IDENTITY, s, issued_at)
nullifier = H(TAG_NULLIFIER, s, scope)
```

The membership proof also shows that `issued_at` is no later than the action's
opening time (a public input). A credential issued by a recovery after a poll
opened can't vote in that poll, so a person can't vote once with the old
credential and again with the new one.

## Stolen phone, forced scans, wrong matches

- **Stolen phone:** the same as a lost one. The person re-scans; the replacement
  kills the stolen credential, and any account the thief opened goes inactive.
- **Forced scan or a wrong match:** a waiting period (for example 72 hours) before
  the replacement takes effect, during which it can be cancelled by the current
  credential **together with a fresh scan of the same body**. A credential alone
  can't cancel, so someone who bought a credential can't block its seller from
  taking the slot back.
- **Sold or rented credentials:** worthless to the buyer. The seller can reclaim
  the slot at any time with a re-scan, and holder checks
  ([anti-fraud.md](anti-fraud.md)) ask for the enrolled body before important
  actions.

## Optional: a backup the user keeps

A user may derive `s` from their own wallet phrase,
`seed = KDF(phrase, "HUS")`, then `s` from the seed and the registry's
address as today (`membership::secret_for`), so restoring the phrase restores the
credential without an agent visit. The phrase stays with the user; HUS never sees
it. Losing the phrase falls back to the re-scan above. A stolen phrase is handled
like a stolen phone.

## What it costs, honestly

After a re-scan recovery the person starts afresh in each app: a new account and
new nullifiers, with no link to the old ones. Whether an app lets them carry data
over is the app's own business. HUS deliberately can't prove that the old account
and the new one belong to the same person, because that proof is exactly the link
HUS must never be able to make.

## Changes this needs

| Where | Change |
|---|---|
| `avm/contracts/membership` | leaf `H(TAG_IDENTITY, s, issued_at)`; public input `opened_at`, with `issued_at ≤ opened_at` checked in the STARK statement |
| `avm/contracts/registry` | `replace(index, path, new leaf, issued_at)` signed by the committee, `issued_at` checked against the block time; enrolments sign `issued_at` too; sign-ups pass `opened_at` |
| operators | recovery requests (match means replace, not refuse), the waiting period, cancellation by the current credential plus a matching fresh scan |
| apps | count an account as active only with a recent membership proof; give one-time actions an opening time |
| NotJustDex | optional phrase-derived secret; recovery screens |

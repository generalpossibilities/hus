# Using HUS from a coin or any other contract

For a contract that must treat each person as one person, whatever app they
come through: a coin people mine, a vote, an airdrop, a faucet. The
interface is the same for every contract, and any app can use it without
being listed anywhere. What a contract does need is a registry whose
operators enrol its people (below).

An app that only wants one account per person in itself doesn't need this
page: see [app/README.md](../app/README.md).

## How it works

1. The contract gets **one HUS registry of its own** (a contract-bound
   registry, [avm/contracts/registry](../avm/contracts/registry/README.md)).
2. **Any app** asks the HUS app to put the person on an account. HUS shows
   the person the account and waits for them to approve it.
3. The app sends the proof to the registry. The registry checks it and then
   **tells the contract itself**, by a message from the registry's own
   address.
4. The contract pays, mints or counts only for accounts it was told about.

The rule is enforced between two contracts, so an app can't skip it, fake it
or forget it. Holding or sending a coin needs no HUS.

## What the contract implements

One method, `hus.verified` (method id `0xe0be2257d1b707c5`), with an ABI
`bytes` argument of 105 bytes:

| Bytes | Field |
|---|---|
| 1 | version, 1. Refuse any other |
| 32 | **nullifier**: the person's anonymous id for this contract, the same for ever |
| 64 | **account**: the address the person chose (dapp id ‖ account id) |
| 4 | **sequence** (u32 LE): grows with every renewal or move |
| 4 | **time** (u32 LE): the block time of the person's proof |

[`examples/hus-consumer`](../avm/contracts/examples/hus-consumer/core/src/lib.rs)
is a small working coin. Its four rules matter for every contract:

1. **Accept the method only from your registry's address**, fixed when your
   contract is deployed.
2. **Count by nullifier, never by account.** Limits, totals and cooldowns
   belong to the person. If they move to another account, their limit moves
   with them.
3. **Keep the highest sequence and ignore the rest.** Messages can arrive
   twice or out of order.
4. **Let a verification expire** (the example uses 90 days) and have people
   renew. Someone the operators removed from the registry can't renew, so
   they drop out. The registry never says who was removed.

Decide also whether two people may share an account. The example refuses.

## What an app does

```kotlin
val i = Intent("org.hus.action.SIGNUP")
    .putExtra("registry", "$dappId:$accountId")  // the contract's registry
    .putExtra("account", "$dappId:$accountId")   // the account to put the person on
startActivityForResult(i, REQUEST_HUS)
```

The app sends the returned `body`, unread, to the registry's
`registry.signup` from any wallet, **with SHELL attached**: at least 10. The
registry keeps 5 for the message's fees and gives the rest to the contract as
FUEL. With a bigger contract, attach more.

The same request renews, or moves the person to another account. If the
contract ran out of FUEL, the link still stands in the registry: anyone can
send `registry.announce` (nullifier ‖ account ‖ sequence) with more SHELL,
and the contract is told again, with the original time.

## Setting it up

1. Deploy a registry whose init data starts with the byte `2` instead of an
   app's name and certificate, followed by the operators' committee.
2. Deploy your contract with the registry's address in it.
3. The committee approves your contract's address once
   (`njd-node approve … bind-consumer <address>`, then `submit`). It can't be
   changed afterwards. Until then nobody can sign up.

Anyone can check the pair: the registry's state names the contract, and the
contract's state names the registry.

## Limits to know about

- **HUS proves one person per id, not that a person is tapping.** It limits
  how many allowances exist, not how they are used.
- **A dishonest app can ask for its own account.** HUS shows the account and
  warns, but a person can still approve the wrong one. They can move back at
  any time, and they keep their id and history. What the account already
  received is gone.
- **The id is public within your contract.** The chain shows which accounts
  one person used there over time. It doesn't show who they are, or connect
  them to any other registry.
- **Enrolment is per registry.** A person is scanned and enrolled for each
  registry.
- **Size:** one registry holds about 32,000 people (4 MiB of state, 65 bytes
  for the enrolment and 65 for the link). A contract for more people needs
  the registry split over several accounts under one address for identity.
  That isn't built. It can arrive as an upgrade, at the same address.
- **A lost phone** means a new id today, which would give that person a new
  allowance. Recovery ([recovery.md](recovery.md)) isn't built; a contract
  needs a rule for it before real value depends on this.
- **The operators admit people.** A dishonest majority of the committee could
  enrol people who don't exist.

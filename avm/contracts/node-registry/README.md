# NotJustDex node registry (AVM)

Stakes, epochs, committee selection, rewards and slashing for the HUS custody
duty of NotJustDex nodes. This is step 4 of
[decentralised custody](../../../docs/decentralised-custody.md).

- **`core/`** (`njd-node-registry-core`): the state machine, independent of
  the AVM SDK, tested natively (`cargo test --release`).
- **`contract/`** (`njd-node-registry`): the AVM contract.
- **`scripts/stand.py`**: end-to-end test on a local stand. Five nodes and an
  app are SDK example wallets that act through internal messages carrying
  value, as they would on the network.
- **`core/examples/fixtures.rs`**: test node keys (fixed seeds, **never for
  real use**), init data and call bodies.

## Methods

Nodes and apps call through their own AVM accounts (wallets). The node
registry has **no owner**: `init` writes an all-zero owner key, so the
network refuses every external call to it, and `advance` and `slash` are
open to any wallet. The stand test checks both.

| Method | Caller | Body / value | Effect |
|---|---|---|---|
| `node.join` | internal | hybrid signing key (64: Ed25519 ‖ SLH-DSA) ‖ transport key; stake | a new active node (one per account; neither signing half nor zero nor another node's) |
| `node.top_up` | internal | value | more stake |
| `node.leave` | internal | none | unbonding until `epoch + unbonding_epochs` |
| `node.withdraw` | internal | receiving method id (u64) | pays rewards, and the stake once unbonded, by internal message |
| `node.commit` | internal | 32-byte commitment | in the commit window |
| `node.reveal` | internal | the 32-byte value | in the reveal window; must open the commitment |
| `node.pay_fee` | internal | value | into the epoch's fee pool (apps' registry fees) |
| `node.advance` | anyone | none | after the epoch: see below |
| `node.slash` | anyone | node ‖ registry ‖ slot ‖ two enrolments with hybrid signatures (both halves checked) | two different enrolments for one HUS registry slot, both signed by the node: stake half to the pool, half burned; out of the committee at once |

**What `advance` does:**
1. The new seed is SHA-256 of the old seed, `block_rand` and every reveal.
2. A node that committed but didn't reveal loses `nonreveal_penalty`, which
   goes into the next epoch's pool.
3. The fee pool is split equally among this epoch's committee.
4. The next committee is drawn from active nodes, weighted by stake, without
   replacement. If fewer active nodes are eligible than the committee size,
   nothing is drawn and the committee that holds the shares stays. The
   `shortfall` reading says how many members it lacks. A committee never
   shrinks below its size by a draw, and the threshold never drops. A member
   that leaves stays bonded while it is still in the committee, and it can
   withdraw its stake only after a full committee without it is drawn. Nodes
   refuse jobs and hand-overs while there is a shortfall.

**Init data:** stake currency (u32) ‖ min stake (u128) ‖ non-reveal penalty
(u128) ‖ epoch, commit and reveal seconds (u32 each) ‖ committee size ‖
threshold ‖ unbonding epochs ‖ genesis seed (32).

**Errors** run from 3300 to 3313, listed in `contract/avm-contract.toml`.

## Randomness, honestly

AVM gives contracts no randomness source except `ExecutionContext::block_rand`,
which isn't documented. On TVM-style chains the block producer sets this kind
of value, so others can't predict it, but the producer can bias it. The
commit–reveal among staked nodes adds entropy no single party controls, but
the last revealer can still withhold, at the cost of the penalty. The planned
upgrade is a threshold BLS beacon signed by the committee itself: it can't be
biased, and AVM can verify a pairing within the FUEL cap.

## Results (SDK 0.6.6 stand)

35 of 35 checks pass:

- **Joining:** a stake below the minimum, the same account twice and an
  external caller are each refused.
- **Commit and reveal:** a reveal during the commit window, a mismatched
  reveal and an advance before the epoch ends are each refused.
- **Penalty:** a withheld reveal costs 100.
- **Selection:** a committee of 3 distinct nodes is drawn.
- **Fees:** 3,000 in fees plus the deferred 100 penalty are shared 1,033 each,
  with 1 left in the pool.
- **Withdrawal:** rewards are paid back to the node's wallet by internal
  message; withdrawing twice is refused.
- **Slashing:** evidence blamed on the wrong node is refused. Node 1 is
  slashed: its stake goes half to the pool and half is burned, it leaves the
  committee, and a later top-up is refused.

The WASM is 58,187 bytes, and the state with 5 nodes is 1,510 bytes.

**Hybrid signing keys (2026-12-04, SDK 0.6.8 stand):** state version 2
stores a 64-byte signing key per node (Ed25519 ‖ SLH-DSA-SHA2-128s, the
key the HUS registries list), and slashing evidence carries 7,920-byte
hybrid signatures, verified over the SHA-256 precompile. 36 of 36 checks
pass; the WASM is 62,217 bytes and the state with 5 nodes 1,670 bytes.

```bash
python3 scripts/stand.py --sdk ~/.local/share/avm-sdk/current --out run1    # SDK 0.6.6
```

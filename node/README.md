# njd-node

A NotJustDex node's HUS custody duty, as one of three operators of a job.
This is step 6 of [decentralised custody](../docs/decentralised-custody.md).

Each operator is its own process, holding only its own two of the three
shares of every value. The operators talk only over authenticated,
encrypted links:

- **Handshake:** SIGMA-style, with a hybrid post-quantum key exchange (fresh
  X25519 and ML-KEM-768 keys), Ed25519 signatures from the committee list
  (the Ed25519 half of each member's hybrid key),
  and HKDF traffic keys per direction from both secrets.
- **Frames:** ChaCha20-Poly1305.

The MPC is the SDK's engine in operator mode (`Engine::party`). The circuits
are the same ones the simulation runs.

```text
njd-node keygen <key.json>                                   node key (file mode 0600): a 32-byte secret; "public" is the hybrid key
njd-node dkg <committee.json> <me> <key.json> <out>          the registry key, generated on shares
njd-node seal-demo <pk.bin> <out> [fingers]                  synthetic records, as a phone makes them
njd-node match <committee.json> <me> <key.json> <share.bin> <pk.bin> <stored.rec> <new.rec> [fingers]
njd-node seal-store <pk.bin> <chain.json> <out> [fingers]    enrolment records: identity ‖ record
njd-node put <store dir> <chain.json> <record>               file a record (an upload); prints its commitment
njd-node audit <store dir> <chain.json>                      is every enrolled record held and intact?
njd-node revoke <committee.json> <me> <key.json> <chain.json> <store dir> <share dir> <registry index> --request=<request.json> --admission=<policy.json> [--share=<share.bin> --fingers=N]
njd-node removal <chain.json> <remover key.json> <registry index> <fault|fraud|fake> <evidence file> <out request.json>
njd-node reshuffle <committee.json> <me> <key.json> <share.bin> <chain.json> <store dir> <share dir> <epoch dir> [fingers]
njd-node enroll <committee.json> <me> <key.json> <share.bin> <chain.json> <store dir> <share dir> <commitment> [fingers] [--epoch=<dir>] [--full] [--groups=N] [--audit=N]
```

`committee.json` lists the three members:

```json
{"job": "...", "members": [{"index": 0, "addr": "host:port", "key": "<hybrid public key, hex>"}, ...]}
```

In a deployment this list is the node registry's current committee.

A key is **hybrid** (`avm/contracts/hybrid-sig`): the Ed25519 key ‖ an
SLH-DSA-SHA2-128s key derived from the same 32-byte secret, 64 bytes, as the
registries list it. Registry enrolments, revocations and rotations carry
both signatures (7,920 bytes); signing takes about a second, verifying about
a millisecond. The links still authenticate with the Ed25519 half, and agent
and remover consent is still Ed25519 (an admission policy may list either a
32-byte key or a 64-byte `public`; only the Ed25519 half counts).

## What a job does

1. **Connect:** each pair opens one link. The lower index connects; the
   higher accepts and checks the other's signature.
2. **PRF keys:** operator `i` draws key `i` and sends it to operator `i − 1`,
   which in replicated sharing also holds it.
3. **`dkg`:** the Saber and Frodo secrets are drawn jointly inside the
   computation (see "Key generation, verified" and "Post-quantum records").
   Only the public key is opened. Each operator keeps its share file; no file holds the key.
4. **`match`:**
   - a commit–reveal coin toss supplies the verification randomness;
   - both records (capsule ‖ nonce ‖ AES-256 body) are decrypted into shares;
   - iris counts at every shift, MCC strong-cylinder counts and fusion run
     on shares;
   - every AND gate is verified;
   - only then is the "same person" bit opened.
5. **`enroll`:** the committee's job for one new record, named by its
   commitment.
   - Each operator reads the HUS registry itself: the enrolled
     (identity, record commitment) pairs and the next index. The chain
     holds nothing else for HUS; the records live in each node's store.
   - **Sync:** the operators swap bitmaps of the records they lack, and the
     lowest-indexed holder of each sends it. Every record received is
     checked against its commitment
     (`SHA-256("HUS-RECORD-v2" ‖ registry ‖ record)`).
   - **If an enrolled record is on no operator, the job stops.** Skipping
     it would let that person enrol again.
   - **Screening** (`hus_sdk::mpc::job::screen`) compares the new record
     with everyone enrolled in one job, in chunks of 8 sharing their
     rounds. Enrolled people come from ring shares kept in `<share dir>`
     where all three operators hold the same sharing, and from their
     records otherwise (converted again by everyone, then kept). Both
     layers are checked, then **one bit** is opened: already registered or
     not. No one learns which enrolled person matched.
   - Otherwise every operator signs the registry's enrolment message
     (`HUS-REGISTRY-v1/enroll ‖ registry ‖ index ‖ identity ‖ commitment`),
     and the operators exchange and check all three signatures. Operator 0
     submits two of them, and the registry checks them at 2 of 3. The
     signature names the index, so of two concurrent enrolments only one
     can land.

## The record store

`src/store.rs` holds the encrypted records in a directory, one file per
record named by its commitment, written whole and renamed into place. A
record that doesn't match its commitment reads as missing, and a received
one is refused. The records are encrypted to a key no one holds, so the
directory can be backed up anywhere. `audit` checks that every enrolled
record is held and intact.

Uploads come from agent stations or the forwarder, not straight from
phones: a node would otherwise see the phone's IP address and timing. See
section 3 of the custody design.

## Results: three processes on one machine (localhost)

The matching templates have both irises and 2 fingers. Each match counts as
one candidate, with verification included.

| Run | Result, all three operators | Time | AND gates | Rounds | Sent per operator |
|---|---|---|---|---|---|
| `dkg` | same public key | 0.4 s | 89 K | 7 | 15 KB |
| stored vs returning | `same_person: true` | 43 s | 23.5 M | 283 | 9.5 MB |
| stored vs lenses (patterned lenses over the irises) | `same_person: true` | 42 s | 23.5 M | 283 | 9.5 MB |
| stored vs stranger | `same_person: false` | 44 s | 23.5 M | 283 | 9.5 MB |

The time is CPU on one laptop running all three operators. The network part
is small at localhost latency.

## Results: across node1 and node2 (2026-12-01)

Operators 0 and 1 ran on node1 (nice 15, under the miners), operator 2 on
node2. Links went over WireGuard (`10.88.0.1` to `10.88.0.2:9102`, the only
port opened, for node1 only). Each operator generated its key on its own
server; secret shares never left their server.

| Run | Result, all three operators | Time | AND gates | Rounds | Sent per operator |
|---|---|---|---|---|---|
| `dkg` | same public key (`be30ffd4…`) | 2.4 s | 89 K | 7 | 15 KB |
| 2 fingers: returning / lenses / stranger | same / same / not | 32–35 s | 23.5 M | 283 | 9.5 MB |
| 4 fingers: returning / stranger | same / not | 115–121 s | 77.3 M | 286 | 31 MB |

The first cross-server run found a bug: an operator that finished first
exited before its writer thread sent the last message, and operator 2 then
saw the link close. Links now drain their queues before the process exits.

## Results: enrolment with records on the nodes (node1, 2026-12-01)

All three operators ran on node1 (nice 15). Each had its own record store,
and a local AVM stand on SDK 0.6.6 held only the HUS registry (scope 77,
the three keys at threshold 2 of 3). `scripts/enrol_run.sh` runs it all.
Each record was uploaded to operator 0's store only. Templates have both
irises and 4 fingers; records are 8,684 bytes.

| Job | Outcome, all three operators | Received by operators 1 and 2 | Registry count | Time |
|---|---|---|---|---|
| stored | `new: signed`, submitted | 1 record each | 1 | 3.0 s |
| returning (same person) | `refused: already registered` (index 0) | 1 each | 1 | 5.1 s |
| behind patterned lenses | `refused: already registered` (index 0) | 1 each | 1 | 6.4 s |
| stranger | `new: signed`, submitted | 1 each | 2 | 7.9 s |

`audit` then showed every store holding both enrolled records.

**Drills:**

- **Heal:** operator 2's copy of the stored record was deleted, and
  `audit` showed it missing. The next job refused "returning" as before,
  with operator 2 receiving the record from operator 0. `audit` then showed
  2 of 2 held.
- **Loss:** the stored record was deleted from all three stores. The next
  job stopped on every operator with
  `stopped: an enrolled record is lost`, naming the record and its registry
  index. Nothing was signed.

The stand lets one process at a time hold its state, so operators that
share one wait their turn. On a network each operator reads through its own
RPC endpoint.

## The committee from the node registry (2026-12-02)

A job runs only with the epoch's committee. When `chain.json` names a
`node_registry`, `enroll`, `reshuffle` and `revoke` first check that
`committee.json`:

- lists the node registry's committee, in its order;
- lists the HUS registry's committee in the same order, since operator
  index = signature index;
- puts this operator's key in its own slot.

Otherwise the job refuses, naming the mismatch. `committee-from` writes
`committee.json` from the node registry, with addresses from an address
book (`{"<key hex>": "host:port"}`), since the registry holds keys, not
addresses.

The registry draws *who* is on the committee at random, weighted by stake,
and stores the members sorted by join order, so operator indices follow
join order.

`scripts/epoch_run.sh` with `scripts/nodes_setup.py` on node1:

| Step | Result |
|---|---|
| node registry deployed (committee 3, threshold 2); three operators join through wallet accounts with a stake; epoch 1 drawn | committee of 3 |
| `committee-from`, then the HUS registry with those keys, then the DKG | jobs run with `node_epoch: 1`: stored `new: signed`, returning `refused` |
| a `committee.json` in another order | refused on all three: *doesn't match the HUS registry's committee* |
| epoch 2: a fourth node joins, the key2 operator leaves | committee `[key0, key1, key3]` |
| jobs with the epoch-1 committee | refused on all three: *isn't the node registry's committee for epoch 2* |

## On Shellnet, the public AVM test network (since 2026-12-04: no key holders)

`chain.json` may name Shellnet:
`{"shellnet": {"node", "reader", "stand_bin", "profile"}, "registry", "node_registry", "wallet": {"address", "key", "acab"}}`.

- **Reads** go to the Block Manager's `GET /v2/account`. The account
  payload is decoded to its data, the contract's state.
- **Submissions** are `wallet.send` from the operator's own wallet (the
  SDK's example wallet, its code already published on Shellnet), an
  internal message to the registry. Each one waits until the finalized
  state shows its own effect.

`scripts/shellnet.py` deploys everything, and `scripts/shellnet_run.sh`
runs the whole flow on node1 (`~/njd-shellnet-v2`):

1. `nodes`: the node registry (committee 3, threshold 2, 30-second
   epochs, stakes in SHELL, ECC id 2, minimum 1,000); a wallet per
   operator, with its own key, joins with the operator's 64-byte hybrid key
   and a 1,000 SHELL stake; then wallet 0 sends `node.advance` (anyone may).
2. `committee-from`, then `registry`: the HUS registry (bound to a test app) with
   that committee at 2 of 3, and one `op-<k>.json` per operator naming its
   wallet.
3. The DKG, records sealed and vouched, enrolments, and a user's wallet
   signing up with a STARK proof (`njd-node signup`).

Both registries write an all-zero owner key, so the network refuses every
external call to them. The deploy key (`chain/deployer.json`) only signs
the deployments and the test-SHELL minter calls, and the publisher key only
publishes code; neither has any power over a contract. Network key files
(deploy, publisher, wallets) are Ed25519 alone; operators' signing keys
are hybrid.

**Deployed 2026-12-04:**
- node registry `bc83a3b4…2c6c`;
- HUS registry `9c1fb6d6…ecc3` (state version 2, code hash `4729c402…`).

| Step | Result |
|---|---|
| node registry deployed | owner slot zero; an external call refused (`AccountKeyNotAllowed`) |
| three operators join from their own wallets; wallet 0 advances | epoch 1, committee of 3, threshold 2 |
| HUS registry with that committee | version 2, owner slot zero, external call refused, 10¹² test SHELL |
| DKG | 1.4 s, 10 MB per operator |
| a record without evidence | refused on all three: *no agent signature* |
| a record vouched by an agent not on the list | refused on all three |
| stored, vouched | `new: signed`; the hybrid signatures (Ed25519 + SLH-DSA, verified on chain over the SHA-256 precompile) accepted; operator 0 submitted from its wallet, the others saw it land; count 1 |
| returning | `refused: already registered` |
| stranger | `new: signed`, count 2; every store holds both records |
| the user's wallet signs up for "stored" | proof 0.12 s, body 60 KB; the STARK verified on chain; one sign-up entry |
| the same person again (same nullifier) | refused by the registry (`not applied`; still one entry) |
| a person never enrolled | no proof possible (`NotEnrolled`) |
| "stranger" signs up | accepted, a different nullifier |

A hand-over (`scripts/shellnet_handover_run.sh`):

| Step | Result |
|---|---|
| key3 joins through a new wallet, key2's wallet leaves, wallet 0 advances | epoch 2: `[key0, key1, key3]` |
| jobs with the epoch-1 committee | refused on all three: *isn't the node registry's committee for epoch 2* |
| `handover` (four parties) | key and kept shares handed over; the rotation, hybrid-signed, submitted by operator 0 from its wallet (`rotated: ok`) |
| key2 (left) | old key share deleted, no kept shares |
| a newcomer, epoch-2 committee | `new: signed`, `node_epoch: 2`, 2 kept shares used; count 3 |
| person 80 returns | `refused: already registered`, matched through the kept shares (3, two of them handed over) |

**The earlier deployment** (2026-12-02: HUS registry `bbe744b0…`, node
registry `d949857b…`, both state version 1 with owner keys, Ed25519-only
committees and a sign-up proof from a test setup) is abandoned. Its
forwarder service was retired on node1 on 2026-12-04 (stopped, disabled,
unit file kept in `~/njd-hus-forwarder`). The sections below about the
forwarder, admission and the hand-over on Shellnet describe that
deployment.

## The forwarder (2026-12-02; removed 2026-12-03, see "No one holds a key")

On AVM only an account's owner key may send it external messages, so some
process must sign the registry's calls. `njd-node forwarder`
(`src/forwarder.rs`) is the only process holding that key; the operators
hold none (`chain.json` names `"forwarder": url`). It relays a call only if
the registry would accept it now, checked before any fee is spent:

- the method is `enroll`, `revoke` or `rotate`;
- the signed message names the registry's current index or nonce, so
  replays fail;
- at least the threshold of the current committee signed it, with every
  listed signature valid and no member listed twice.

It adds no authority of its own: the committee decides, the forwarder pays
and relays.

**Limits:**
- each client address gets a burst of 5 submissions, then 1 every 6
  seconds, and anything beyond gets HTTP 429;
- four workers answer health checks and refusals while a submission waits
  for finality;
- submissions go one at a time, their checks under the same lock, so two
  valid calls for the same index can't both pass and the second is
  refused before it costs a fee;
- more than 8 queued submissions get 429.

Operators behind one address (all of them on node1 in the demos) share one
bucket.

On node1, seven junk submissions got five refusals (400) and then 429s;
health stayed up; a vouched newcomer then enrolled through it (Shellnet
registry count 7).

**Installed on node1** as `njd-hus-forwarder.service`
(`deploy/njd-hus-forwarder.service`), on loopback port 9320, from
`~/njd-hus-forwarder` (mode 0700). The Shellnet registry's owner key was
**moved** there, not copied, so the forwarder is its only holder; the demo
operators' `chain.json` names the forwarder.

On Shellnet (`scripts/shellnet_forwarder_run.sh`, since removed):

| Step | Result |
|---|---|
| operators' `chain.json` | no owner key, the forwarder named |
| late | `new: signed`, submitted through the forwarder, registry count 4 |
| late again | `refused` |
| a body that isn't hex | refused |
| an enrolment signed by no member | refused |
| a replay of the accepted enrolment | refused (its signatures name an earlier index) |
| another method (`signup`) | refused |
| the registry after the attacks | unchanged: 4 enrolled |

## Three node hardenings (2026-12-02)

- **The operators read the same registry, or the job stops.** Right after
  connecting, `enroll`, `reshuffle` and `revoke` exchange a hash of the
  registry state each operator read. One stale or lying reader can no
  longer make the committee compare against fewer people.
- **The link handshake.**
  - Frames are capped at their real sizes (1,217, 1,185 and 64 bytes since
    the hybrid handshake; 33, 97 and 64 before) before
    the peer has authenticated, so a stated 4 GB length is refused, not
    allocated.
  - Each step has a 20-second deadline.
  - Each incoming handshake runs in its own thread, so a connection that
    misbehaves or stalls delays no one. Tested: a 4 GB claim and a silent
    connection arrive first, and the real operators connect anyway.
- **After a hand-over,** continuing operators delete every kept share the
  hand-over didn't write. Those are of the old sharing, and those records
  are converted again on first use.

The epoch demo on node1 (two epochs, a hand-over, jobs on both sides) ran
with all three.

## Audits that can't be dodged (2026-12-02)

One operator could have skipped the random audits: abort any job whose
audit coin fires (or withhold its own coin reveal after seeing the
others'), and the retry draws a fresh coin. Binding the decision to the
record alone doesn't help, since the uploader controls the commitment and
could reseal until no audit is due.

Now each operator marks an attempt before the audit coin
(`<commitment>.attempt` in its store) and clears it only at a final
outcome. On a retry, any operator's leftover mark makes the job take the
full path (the operators combine theirs by OR). A cheater can force the
full path, which costs time, but never avoid it.

On node1, "lenses-retry" (person 80 behind lenses the station missed),
with an unfinished earlier attempt at one operator: `retry_full: true`,
`full: true`, `refused: already registered`. The same record without the
mark, "lenses-missed", still enrols when no audit is drawn (the accepted
residual). No marks were left after the run.

## Key generation, verified (2026-12-02)

`dkg` now draws the registry's secret **inside** the computation. Each
coefficient is FireSaber's centred binomial (μ = 6) of jointly random
shared bits that no operator knows, converted to ring values with MACs.
The rounding to the public key runs on bit shares with every AND gate
logged; the MACs are checked and the gates proved before the key opens,
with every share checked. A cheating operator only makes it abort: tested
with flipped gates and tampered products from each operator.

Before, each operator drew a part (μ = 2) and sent it to its neighbour:
- a cheater could choose its part after seeing its neighbour's;
- every operator knew two of the three parts, leaving a μ = 2 secret
  against it;
- nothing was verified.

On node1 the full demo gave the same outcomes with the new key. Key
generation sends about 363 KB per operator (15 KB before), once per
registry.

## Admission: only vouched records are matched (2026-12-02)

A record is matched, and so can be enrolled, only if the station vouched
for it (`src/admission.rs`). The evidence carries the record's station
challenge, `SHA-256("HUS-STATION-v1" ‖ registry ‖ record commitment)`
(`hus_sdk::station::station_challenge`, C: `hus_station_challenge`), so it
covers the identity, the capture report and the sealed record. It can be:

- a **device attestation** from the attested HUS app (`hus_attest`:
  Android key attestation, or Apple App Attest);
- the **supervising agent's** Ed25519 signature, with a key on the
  registry's list.

The registry's admission policy (`--admission=<policy.json>`) says which
are required, and at least one always is. **Every operator checks the
evidence itself before matching**, so one corrupt operator can't get an
unvouched record enrolled: the registry needs two signatures.

- **Uploads:** `serve` takes bundles
  (`{"record", "attestation", "agent"}`) and refuses unvouched ones at the
  door.
- **Evidence travels with the record:** `<commitment>.att` in the store,
  shared in the enrolment job.
- **Tools:** `vouch` is the agent's tool for signing a record's challenge,
  and `fetch-revocations` keeps Google's Android revocation list fresh.

This fixes the critical gap found in the internal review: before it,
anyone who could build a well-formed record could enrol made-up people
without limit.

On Shellnet's earlier deployment (2026-12-02, the policy listing one
agent; now part of `scripts/shellnet_run.sh`):

| Record | Outcome on all three operators |
|---|---|
| no evidence | `refused: not admitted (no agent signature)` |
| signed by an agent not on the list | `refused: not admitted (the agent isn't on this registry's list)` |
| a newcomer, vouched | `new: signed`, registry count 6 |
| returning, vouched | admitted, then `refused: already registered` |
| uploads: no evidence / unlisted agent / vouched | refused / refused / filed |

The full stand demo (`scripts/enrol_run.sh`, every record vouched) gave the
same outcomes as before.

## A hand-over on Shellnet's earlier deployment (2026-12-02)

With the forwarder service running (for today's run see "On Shellnet"):

| Step | Result |
|---|---|
| key3 joins the Shellnet node registry through a new wallet; key2's wallet sends `node.leave`; `node.advance` | epoch 2: `[key0, key1, key3]` |
| jobs with the epoch-1 committee | refused on all three: *isn't the node registry's committee for epoch 2* |
| `handover` (four parties) | the key and 4 people's kept shares handed over; the rotation submitted **through the forwarder service** (`forwarded rotate: "ok"`) |
| key2 (left) | old key share deleted, no kept shares |
| a new person (sealed by the station pipeline), epoch-2 committee | `new: signed` through the forwarder, registry count 5; 4 kept shares used, only the new record converted |
| person 80 returns | `refused`, matched through the handed-over shares |

The forwarder checked the rotation against the epoch-1 committee, and the
enrolment after it against the epoch-2 committee.

## AVM SDK 0.7.4 (2026-12-17)

node1 now runs SDK 0.7.4 (`~/.local/share/avm-sdk/current`). The NJD
forwarder, which had no users, is retired; the backup is in
`~/njd-forwarder-068-backup-20261217`. On 0.7.4:

- the three contracts (`registry`, `node-registry`, `record-store`) build to
  the same WASM, byte for byte, as on 0.6.8;
- their stand tests pass: 20, 36 and 9 checks;
- the epoch demo passes on a registry v3 stand: joins, key generation,
  enrolments, the old committee refused, the hand-over.

SDK 0.6.9 and later can't open a stand state made by 0.6.8 or earlier: make
a new stand. The builder also requires a `Cargo.lock`, so each contract's is
in the repo.

## AVM SDK 0.6.8 (2026-12-02)

node1 then ran SDK 0.6.8 (`~/.local/share/avm-sdk/current`; the NJD
forwarder restarted on it and answers; the backup is in
`~/njd-forwarder-066-backup-20261202`). On 0.6.8:

- the node registry's stand test passes 35/35;
- the HUS registry's passes 15/15;
- both contracts rebuild with identical WASM hashes;
- the epoch demo gives the same results.

## The hand-over between committees (2026-12-02; staged since 2026-12-03, see above)

`handover` moves the registry key's shares and every kept template share
from the old committee to the new one, without either secret ever being
in one place (`hus_sdk::mpc::reshare`). It runs one process per party of
either committee, in one mesh.

1. **The old operators agree which records to hand over:** those whose
   kept shares all three hold alike. The rest are converted again from
   their records later.
2. **They deal.** Part *j* is held by old operators *j* and *j − 1*; both
   deal it identically from a seed they share, as three fresh pieces. Each
   new operator receives two pieces of every part from both holders and
   checks the copies agree, so one cheating old operator can only make the
   hand-over abort. The label naming the hand-over travels with the deals.
3. **The new operators write their key share and kept shares.**
4. **The old committee signs `registry.rotate`** to the new keys (2 of 3),
   and operator 0 submits it.
5. **Every old operator deletes its old key share;** a departing operator
   also deletes its kept shares. Everyone drops the epoch store, and the
   new committee reshuffles.

On node1 (`scripts/epoch_run.sh`), with the epoch-2 committee
`[key0, key1, key3]` after key2 left:

| Party | Role | Result |
|---|---|---|
| key0 | old 0 → new 0 | dealt, received 1 record, submitted the rotation |
| key1 | old 1 → new 1 | dealt, received 1 record |
| key2 | old 2, leaving | dealt, then deleted its key share and kept shares |
| key3 | new 2 | received the key share and 1 record's shares |

Then, under the epoch-2 committee (`node_epoch: 2`), a stranger enrolled
and "returning" (person 80) was **refused**, both converting only the new
record. So the key decrypts, and the handed-over kept shares of person 80
match. Each party sent about 0.9–1.4 MB, and the hand-over took about 6 s.

**Found and fixed:** the label naming the hand-over was first derived by
each party from the registry nonce, which the rotation bumps. A new-only
operator that read it late tagged its shares differently, and the next job
converted the record again (correct, but the hand-over's shares went
unused). The label now travels with the deals.

## Operators on different machines (2026-12-02)

- **Chain RPC.** `chain.json` names the stand or `{"rpc": url, "registry"}`.
  `chain-serve` puts node1's stand behind that RPC (loopback only; it
  relays only the registry's `enroll` and `revoke`), standing in for the
  AVM network's API and the forwarder until there is a network.
- **Uploads.** `serve` is the stations' endpoint: `POST /records` takes a
  sealed record (a bundle of at most 256 KiB, checked for layout and report) and files
  it under its commitment; `GET /records/<commitment>` says whether it is
  held.
- **Clean-up.** `gc` deletes records never enrolled within a limit
  (24 hours by default).

`scripts/net_run.sh` (on the laptop) and `scripts/net_side.sh` (on node1)
ran operators 0 and 1 on node1 and operator 2 on the laptop, linked by SSH
tunnels (no firewall changes). Each machine generated its own signing key,
only public keys travelled, and a fresh DKG gave each operator its share
where it runs. The laptop also acted as the station.

| Step | Outcome on both machines | Laptop operator |
|---|---|---|
| DKG | same public key | 7.2 s |
| registry read over the RPC | 0 enrolled | |
| 7 uploads from the laptop; one garbage upload | filed; garbage refused (`not a sealed record`) | |
| stored, stranger, other | `new: signed`; the laptop got each record through the sync | 30–47 s |
| returning | `refused` | 46 s |
| reshuffle | same epoch | 11 s |
| returning (stage 1, 2 groups, 1 close) | `refused` | 50 s |
| lenses, flagged | `refused` on the full path | 47 s |
| revoke index 2 | signed, submitted, pruned | 11 s |
| person 82 again (masked in the epoch) | `new: signed` | 39 s |
| gc | 3 never-enrolled records deleted | |

The node1 operators finished each job in a few seconds; the laptop
operator set the pace (a 2010 CPU, and about 0.7 MB/s upload for its 3–4 MB
per job).

## Records from the station pipeline (2026-12-02)

`seal-station` makes records with the station pipeline itself
(`hus_sdk::station::seal_enrolment`, C: `hus_station_seal`), from
synthetic pupil-reflex sessions (250 frames per eye, 50 ms apart) and
finger presses:

- liveness: the reflex on the session's light schedule;
- iris codes;
- the lens check;
- finger templates;
- the capture report;
- encryption to the registry key.

On node1:

| Record | Report | Path | Outcome |
|---|---|---|---|
| st-stored (person 90) | 0 | iris screen, recent pool | `new: signed` |
| st-returning (person 90, new session and presses) | 0 | recent pool, full comparison | `refused` |
| st-lenses (person 90 behind printed lenses) | 1: lens suspect, from the lens check | full path | `refused` (fingers) |

For all three, the station's commitment equals the one the nodes compute
when filing the record. Sealing took about 27 s per record, almost all of
it rendering the synthetic frames, which a real scanner supplies.

## Post-quantum records (2026-12-03)

Records are kept for good, so they are the part of HUS where a future
quantum computer matters most. Two changes, both in the SDK; the node
picks them up:

**AES-256 bodies.** The capsule already carried a 256-bit key and the
body used half of it (AES-128: 64-bit strength against a quantum search).
Bodies are now AES-256 in counter mode; on shares that is 14 rounds
instead of 10:

| | ANDs per block | Rounds | Per record (1,536 blocks) |
|---|---|---|---|
| AES-128 (before) | 5,461 | 40 | 8.4 M |
| AES-256 | 7,644 | 56 | 11.7 M |

**A hybrid capsule.** The record key is split into two random halves:
one encrypted under Saber (module-LWR, a structured lattice), one under
Frodo (plain LWE, FrodoKEM-1344's sizes, no structure). The key is their
XOR, so it stays secret while either scheme holds. December 2026's quantum
algorithm for module-LWE targets structure; Frodo has none.

| | Saber only | Saber + Frodo |
|---|---|---|
| Capsule | 1,472 bytes | 23,104 bytes |
| Public key (`pk.bin`) | 2,080 bytes | 23,616 bytes |
| Share file | 4,097 bytes | 47,105 bytes |
| Key generation (once per registry) | | 1.34 M ANDs, 59 rounds |
| One capsule into shares | 15,360 ANDs, 6 rounds | 36,480 ANDs, 6 rounds |

On shares:
- `dkg` draws Frodo's secret `S` and error `E` jointly as bits (centred
  binomial η = 4), and opens `A·S + E` only after the MACs and gates are
  checked, as with Saber. The tamper drills now also hit Frodo's lanes;
- both halves of a capsule are rounded in one 16-bit addition, then XORed
  (free);
- `handover` re-splits Frodo's secret with Saber's: the share file is one
  list of coefficients, Saber's then Frodo's.

**Not compatible with earlier keys or records.** A share file from before
is refused ("run a new DKG"), and old records don't parse. Only demo
registries existed; the Shellnet registry will be redeployed with the
new format anyway.

Frodo here is not wire-compatible with FrodoKEM: own SHAKE expansion,
binomial noise (the committee draws its secret as bits, which FrodoKEM's
noise table doesn't allow), and no Fujisaki–Okamoto transform.

## Post-quantum links (2026-12-03)

The operators' links now use a **hybrid key exchange**: X25519 and
ML-KEM-768 (FIPS 203, the RustCrypto `ml-kem` crate). The traffic keys come
from both secrets (HKDF over X25519 ‖ ML-KEM, salted with the transcript),
so they stay secret if either exchange holds. This is the construction
TLS uses as X25519MLKEM768.

**Why first:** a link carries MPC messages and, during a hand-over, fresh
shares. Someone recording the traffic today could open it once a quantum
computer breaks X25519, and HUS keeps records for good. Recorded traffic is
the one part of HUS where waiting doesn't help.

**What changed:**
- the initiator's hello carries an ephemeral ML-KEM-768 encapsulation key
  (1,184 bytes);
- the responder's reply carries the ciphertext (1,088 bytes);
- the transcript the two Ed25519 signatures cover includes hashes of both,
  so a man in the middle can't swap either;
- the domain is `NJD-NODE-LINK-v2`, and a classical-only (v1) hello is
  refused.

**Not post-quantum yet:** the handshake's Ed25519 signatures. They only
authenticate the handshake as it happens, so a recording doesn't help an
attacker; forging one needs a quantum computer at that moment.

**Results:**
- the node suite passes;
- link throughput is unchanged (about 0.03–0.04 s per 2.2 MB exchange; the
  handshake adds about 2.3 KB per link);
- the enrol and epoch demos pass on node1 with hybrid links.

## An external audit's findings, fixed (2026-12-03)

An external audit of `ea21309` raised thirteen findings. These are fixed,
each with a regression test or a drill on node1:

- **The incoming committee is checked before any share moves.** Every party
  to a `handover` checks the new committee file against the node registry's
  election: its keys in drawn order, the epoch it was made for (past the
  outgoing committee's), and a 2-of-3 committee. A hand-over needs
  `node_registry` in `chain.json`. The rotation's threshold comes from the
  election. Drill: a reordered list, a list for another epoch, and a new
  key share aimed at the old one's path are all refused before a link
  opens.
- **The hand-over is staged; custody is never at risk.**
  1. Incoming shares go to `<share dir>.staged` and `<new share>.staged`,
     and are synced to disk.
  2. Each incoming operator confirms durable storage to every outgoing one,
     and the old committee signs the rotation only after every
     confirmation.
  3. Old shares are retired and staging made live only once the exact
     rotation is on chain: these keys in this order, this threshold, and
     the nonce moved on.

  A plan file (`<share dir>.handover.json`) makes this resumable:
  `handover-finish <plan>` reports **done**, **pending** (old shares kept),
  or **abandoned** (the registry moved to another committee: staging
  discarded, old shares kept), and is safe to rerun after a crash at any
  step. Drill:
  - every outgoing operator withholds the rotation: all four parties report
    pending, the 3 old key shares and the 3 staged ones are all kept, and
    `handover-finish` says pending;
  - the hand-over rerun lands: done, no plans or staging left, and jobs
    under the new committee work.
- **A submission counts only its own effect.** `submit_in_turn` and
  `Chain::call` check the call's intent on the registry's state:
  - the enrolment at its index;
  - the slot removed;
  - exactly the new committee, with the nonce moved on.

  Before, any change to the state counted as success, and a failed read
  looked like a change. An enrolment not on chain keeps its attempt marker.
- **One signature per slot, ever.** Before an operator's enrolment signature
  leaves, the slot is bound to that enrolment in the record store
  (`sign-<index>.bound`). The file is written whole, then hard-linked into
  place, so the link is exclusive and atomic. Signing happens only while the
  slot is still the registry's next. The fully signed body is kept
  (`sign-<index>.body`).
  - If any operator has the slot bound to another enrolment, nobody signs,
    and that enrolment's body is submitted instead, which frees the next
    slot.
  - Drill: every operator signs "stalled" (slot 6) and withholds it. A
    different record for slot 6 is signed by no one. Operator 0 submits the
    stalled enrolment, and it lands. The other record then gets slot 7.
- **Self-removal needs a consent for that slot.** The request carries the
  fresh scan, an expiry of at most a day, and the station's attestation or
  an agent's signature over `hus_sdk::station::self_removal_challenge`
  (registry, slot, its record, the scan, the expiry).
  - Drill: refused without a consent (the scan's enrolment evidence doesn't
    count), refused with a consent for another slot, refused with an
    expired consent; with a valid one, removed.
- **Distinct committee keys** (the registry and record-store contracts),
  and **no committee below its size** (the node registry keeps the current
  holders on a shortfall). See the contracts' READMEs.
- **A damaged record is repaired.** `put` skips a record only if the copy
  here is intact; otherwise the verified copy replaces it atomically.
- **Records of another layout are refused** at upload (`serve --fingers=N`)
  and before any MPC: the body must be exactly the layout's template.
- **Transport bounds** (`src/net.rs`):
  - Only the lower-indexed members' hosts may open a handshake: 8 at a time
    per host and 32 in all. Initiators retry until the job's deadline.
  - Authenticated frames are capped at 256 MiB, and a peer's unread queue
    at 1 GiB.
  - A receive waits at most `NJD_RECV_TIMEOUT` (600 s), and writes time out.
  - A closed link or a timeout ends the job as `{"outcome": "aborted: …"}`
    with exit status 2.
- **Builds and CI.** The SDK builds for `wasm32-unknown-unknown` without
  default features again: the MPC job's trace and threads are std-only. CI
  now also runs the node, attestation, contract-core and circuit suites.
  The registry's stand test sends every positive call from a wallet and
  checks its effect on the registry's state.
- **Published guarantees corrected.** Any two of the three operators can
  reconstruct, and the fast path reveals how many stored records were close
  (`docs/security.md` §3.2).

**Still open:**
- the membership verifier's public test setup (a ceremony and a new
  registry are needed);
- scanner provenance at the station (needs the station hardware);
- chunking very large transfers (hand-over deals grow with the registry).

## No one holds a key over the registries (2026-12-03)

HUS registries and the node registry are now deployed with **no owner**.
Their `init` writes an all-zero owner key, which AVM treats as no owner: the
network refuses every external call to them before any charge
(`AccountKeyNotAllowed`). They are reached only by internal messages from
participants' own wallets. Nothing writes the key afterwards, and neither
contract answers AVM's upgrade method, so their code can't be replaced.

- **Operators submit from their own wallets.** `chain.json` names the
  operator's wallet (`"wallet": {"address", "key", "acab"}`; on the stand
  only the address). A committee-signed call goes out as `wallet.send` to
  the registry, and the operator's wallet pays its fee.
- **No single operator can withhold a call.** Every operator holds the
  same signatures, so any of them can build the same body. Operator 0
  submits at once; each next one submits only if the registry still hasn't
  changed after its 60-second turn (`submit_in_turn`). This applies to
  enrolments, removals and the hand-over's rotation.
- **The forwarder is gone.** It held the registry's owner key and was the
  one process every call went through. `njd-node forwarder` and its
  service file are removed.
- **Rent:** anyone can fund a registry with a value-only message on the
  standard `wallet.receive` id.

On node1's stand:
- The node registry's own test passed every check, including that an
  owner-signed call is refused, that the owner slot reads zero, and that
  `advance` and `slash` work from an ordinary wallet.
- The enrolment demo's setup confirmed that the HUS registry's owner slot
  is zero, that an owner-signed call is refused, and that funding from a
  wallet is accepted. Every enrolment and removal was then submitted from
  the wallet, with all outcomes unchanged.

**Shellnet moved on 2026-12-04:** new ownerless registries, operators
submitting from their own wallets, the forwarder service retired (see "On
Shellnet" above).

## Secrets sealed at rest, wiped in memory (2026-12-03)

Set `NJD_PASSPHRASE_FILE` to a file holding the node's passphrase (at
least 12 bytes; under systemd, a credential:
`LoadCredential=passphrase:/etc/njd/passphrase` and
`Environment=NJD_PASSPHRASE_FILE=%d/passphrase`). Every secret the node
then writes is sealed:

- **What's sealed:** the registry key's share, kept template shares and
  the epoch's shuffled shares, and the secret inside each operator key
  file. A key file stays JSON with its `public` key readable, and
  `sealed` in place of `secret`.
- **The format:** `"NJDSEAL1" ‖ salt ‖ nonce ‖ ChaCha20-Poly1305`, with the
  key drawn from the passphrase by scrypt (2¹⁵, 8, 1). A kept-share
  directory uses one salt (`.salt`), so a job derives one key for the
  whole store.
- **Files are created with mode 0600** (written to a temporary file and
  renamed). They were chmodded after writing before.
- **Unsealed files still read.** `njd-node seal-secrets <files or dirs…>`
  converts a node in place. A sealed file without the passphrase, or with
  the wrong one, is an error that says so.

**In memory:** the passphrase, the derived keys, every secret file's bytes,
the signing key and the registry key's share are wiped when dropped
(`zeroize`). Values computed during a job aren't wiped one by one; they
live only for the job.

The forwarder's owner key, which this section left open, no longer exists
(next section above).

On node1 the whole enrolment demo ran with a passphrase, with the same
outcomes. Afterwards the key shares and all kept and epoch share files
were sealed, mode 600. A sealed agent key gave the same signature as the
plain one, and was refused without the passphrase and with a wrong one.

## Removal never frees a person to enrol again (2026-12-02)

This replaces the first revocation design, below, in which a revoked
enrolment stopped being compared and its record was deleted. That let the
person enrol again under another account while an app still held their
earlier pass: two passes for one person.

**Now a removed enrolment stays in the comparison.** Its record and kept
shares stay on the nodes and in the epoch's shuffled store, so the same
person is refused as `already registered`. The registry marks the slot
removed; its leaf leaves the tree, so the old credential can't prove
membership any more. Apps that re-check membership (`docs/recovery.md`)
see the old account go inactive.

**Who may remove a slot.** Every operator checks the request itself before
signing, and the operators first agree they hold the same request:

| Request (`--request=`) | What is checked |
|---|---|
| `{"kind": "self", "scan": <commitment>}` | The person, by a fresh scan, vouched for by a station like any enrolment (admission). The committee matches it against the slot's record and opens one bit. |
| `{"kind": "duplicate", "of": <earlier index>}` | A later slot that is the same person as an earlier one: the committee matches the two records. It needs no one's say-so; the later slot goes. |
| `{"kind": "cause", "reason": "fault" \| "fraud" \| "fake", …}` | A remover key listed in the registry's policy (`"removers"` in the admission policy) signed this reason for this slot and record: `SHA-256("HUS-REMOVE-v1" ‖ registry ‖ index ‖ record ‖ reason ‖ SHA-256(evidence))`. The evidence stays with the remover. `njd-node removal` makes the request. |

There is no bulk removal (for example, every slot a later-revoked scanner
or agent enrolled): each slot needs its own reason. The request is kept
beside the record (`<commitment>.removal`), for audit.

The self-removal can't use the person's secret instead of a scan: proving
it to the committee would link the slot to the person's app accounts.

On node1 (`scripts/enrol_run.sh`):

| Drill | Result |
|---|---|
| person 80's scan asks to remove person 82's slot | refused: the scan isn't the person enrolled in this slot |
| person 82's own fresh scan | removed; record and request kept |
| person 82 again, under another account | **refused: already registered** |
| slot 4, which the lenses got through, as a duplicate of slot 0 | removed (the committee matched them) |
| two different people as a duplicate | refused: the two slots aren't the same person |
| a remover not on the list, "fake" | refused |
| the listed remover, "fake" | removed |

Every other case and drill in the demo gave the same outcome as before.

The oblivious masking of revoked epoch members (below) is no longer used:
removed members stay in the epoch on purpose. The SDK keeps it
(`Stage1::revoked`); the node passes none.

## Revocation, including within an epoch (2026-12-02; superseded above)

A revoked enrolment is no longer enrolled: it isn't compared, its record
and kept shares are deleted from the nodes, and the person may enrol again
(recovery is a *replace*, see `docs/recovery.md`). **Superseded:** this let
a removed person hold two passes.

- **`revoke`:** every operator signs the registry's revoke message (the
  registry nonce makes the signatures single-use). Operator 0 submits two
  of them with the leaf's Merkle path (`chain::revoke_path`, tested against
  the registry's own state machine).
- **The registry reader** (`chain::parse_registry_view`) applies revocation
  entries. Earlier node versions ignored them and kept comparing revoked
  people. Every job deletes the records and shares of revoked enrolments.
- **Within an epoch:** each position carries a 48-bit tag of its member's
  record commitment (`hus_sdk::mpc::job::member_tag`), shuffled with the
  irises. At job time the tags are authenticated (an altered copy fails
  the MAC check), turned into bits, and compared with the tags of members
  revoked since the shuffle. Matching positions' close bits are zeroed, and
  nothing is opened, so no one learns which position was revoked. Past 64
  revocations (`MAX_REVOKED_PER_EPOCH`) the epoch is retired until the next
  reshuffle. The masking costs about 48 AND gates per revoked member per
  position.
- **Deletion is complete at the next reshuffle:** the revoked member's
  shuffled iris shares stay in the epoch store until then, masked.

On node1, "other" (person 82, index 2) was revoked: the registry accepted
it, the nodes deleted its record and shares, and the audit showed 4 active
enrolments, all held. Person 82 then enrolled again (`revoked_in_epoch: 1`,
nothing close, `new: signed`). All earlier cases and drills were unchanged.

## Irises screen, fingers on the full path (2026-12-02)

Every enrolment stores both irises and four fingers. How they are
compared:

- **Normally, irises only.** The epoch shuffles **irises only** (about
  32 KB per person). Stage 1 screens every position by iris, and stage 2
  decides the close ones on **both irises alone** (fusion with no finger
  evidence).
- **The full path:** irises and fingers against everyone, from the kept
  shares in registry order, with one bit opened. An enrolment takes it
  when:
  - **the capture report asks for it.** The attested app at the station
    sets it (`hus_sdk::screening::assess`) for:
    - a lens suspected or inconclusive (`iris::lens`: does the texture
      move with the pupil?);
    - an iris code with under 70% usable bits;
    - a pupil reflex below 0.92 correlation (0.85 passes);
    - a part declared missing;
    - the agent asking for it.

    The report is two bytes stored as `identity ‖ report ‖ record`, so the
    record commitment covers it and no relay can strip it. An unreadable
    report counts as asking.
  - **the committee draws an audit** (`--audit=N`, one in N, 20 by
    default). The draw comes from a joint coin tossed in the job, so no one
    can predict or suppress it. The operators use the most frequent rate
    any of them sets.
  - **the operator forces it** (`--full`).
- **People enrolled since the shuffle** are compared in full ("recent").

On node1 (4 fingers), operator 0's figures:

| Job | Path | Outcome | Sent per operator |
|---|---|---|---|
| reshuffle, 3 people (irises only) | | shuffled | 0.98 MB (6.9 MB with fingers) |
| returning | stage 1, 1 close, both irises | `refused` | 3.3 MB |
| poor capture (report: low iris quality) | full | `refused` | 4.8 MB |
| lenses, flagged (report: lens suspect) | full | `refused` | 4.8 MB |
| lenses, missed by the station, audit drawn | full | `refused` | 4.8 MB |
| late, then late again | recent | `new: signed`, then `refused` | 3.3 / 3.8 MB |
| lenses, missed, no audit | iris screen | `new: signed` (the residual) | 3.8 MB |
| heal and loss drills | | as before | |

**The residual, quantified.** A lens the station misses gets through only
if no audit is drawn: with one in 20, each attempt is caught 5% of the
time. Repeat attempts need fresh sessions under the scanner quota. The
lens check's threshold is synthetic and must be calibrated on the approved
scanners.

## Stage 1 in concurrent groups (2026-12-02)

`enroll --groups=N` splits stage 1's positions into N contiguous groups,
each screened on its own forked engine
(`hus_sdk::mpc::rss::Engine::fork`) and its own channel of the operators'
links (`src/net.rs`). The operators use the smallest N any of them asked
for.

- **Why concurrent sessions, not threads in one engine.** Stage 1 goes a
  batch of 64 positions at a time, about 15 round trips each. Between
  servers 50 ms apart, a million positions in one sequence would wait over
  3 hours on round trips alone. Groups overlap their round trips as well
  as their CPU.
- **Privacy.** The shuffle is global, so a group is a slice of anonymous
  positions. Each group opens only its own close positions, no more than
  the screen as a whole reveals. Each group checks its own MACs (under the
  job's key, which stays secret) and proves its own gates.
- **Channels.** Frames carry a 2-byte channel number, and a reader thread
  per link sorts them into per-channel inboxes. When the main channel
  closes it flushes every writer, without waiting for other channels.
- **Streaming.** The epoch store keeps each position's iris shares in
  their own file (about 32 KB). Stage 1 reads only those, a batch at a
  time per group; full templates are read only for close positions.

Measured on node1 (the SDK measurement, all three operators simulated in
one process, 320 positions):

| Groups | Whole job |
|---|---|
| 1 | 9.2 s |
| 2 | 4.6 s |
| 4 | 4.2 s |

About 2–3 s of every job is fixed (the new record, stage 2), and node1's
miners keep part of its 6 cores busy. The node1 demo with `--groups=3`
gave the same outcomes and drills as above.

## The two-stage screen (2026-12-02)

- **`reshuffle`** starts an epoch. It converts any enrolled record whose
  kept shares the operators don't all agree on, then shuffles everyone's
  shares obliviously (`hus_sdk::mpc::shuffle`, MAC-checked). Each operator
  writes `<epoch dir>`: the positions' shares, plus `epoch.json`, which
  lists the members sorted by commitment (who is in the epoch, not where).
- **`enroll --epoch=<dir>`** uses the epoch only if all three operators
  hold the same one and every member is still enrolled.
  - **Stage 1** screens every shuffled position by iris (raw distance
    below 3/8 at some shift, for some eye pairing) and opens which
    positions are close.
  - **Stage 2** compares the close positions, plus everyone enrolled since
    the shuffle ("recent"), in full, and opens one bit.
- **`--full`** is for captures the agent station flags (odd liveness or
  lens checks). It ignores the epoch and compares with everyone in full.

**What the operators learn:** how many positions are close, and within an
epoch, whether two attempts were close to the same anonymous position.
Never which registry entry. People enrolled since the shuffle are compared
in full with nothing opened, because their positions would be known.

**Accepted residual:** a duplicate behind patterned lenses that the
station doesn't flag isn't close in stage 1, so it enrols. Only `--full`
catches it.

On node1 (4 fingers), operator 0's figures:

| Job | Path | Outcome | Sent per operator |
|---|---|---|---|
| stored, stranger, other | full (no epoch yet) | `new: signed` | 3.3–4.3 MB |
| returning | full | `refused` | 3.8 MB |
| reshuffle, 3 people | | shuffled | 6.9 MB |
| returning | stage 1: 3 positions, 1 close | `refused` | 3.8 MB |
| lenses, flagged | `--full`, 3 people | `refused` | 4.8 MB |
| late (new after the shuffle) | stage 1, nothing close | `new: signed` | 3.3 MB |
| late again | recent pool | `refused` | 3.8 MB |
| lenses, not flagged | stage 1, nothing close | `new: signed` (the residual) | 3.8 MB |
| returning, after the heal drill | stage 1 + recent | `refused` | 4.8 MB |
| returning, record lost everywhere | | stopped | |

**Costs:**

- **Stage 1:** about 4 KB, 15,600 AND gates and 10 ms of CPU per stored
  person per operator (measured over 256 positions on node1).
- **Full comparison:** about 0.5 MB per person.
- **Reshuffle:** about 2.3 MB per stored person per operator per epoch.

A million people would mean about 4 GB and about 3 CPU-hours per operator
per enrolment for stage 1, split across cores and groups. With 6 cores
that's about 30 minutes; with 100 groups on their own committees, under a
minute.

## Kept shares used without MACs (2026-12-02)

Kept shares only ever enter products as the second operand, so they need
no MACs of their own: in `Σ x·y` the MAC `Σ (α·x)·y` comes from the new
record's authenticated `x` (`hus_sdk::mpc::arith::stored`). An operator
that changes its copy of `y` by `δ` shifts its value term by `xᵢ·δ` and
its MAC term by `(αx)ᵢ·δ`. These disagree unless it knows `α`, so the
check aborts (network test: either of the cheater's two shares, changed
by 1). The stored cylinder sizes, a linear function, become dot products
with the authenticated constant 1.

That removes the per-job authentication of every enrolled person
(1.3 MB each). On node1, same run and drills, same outcomes:

| Enrolled | Sent per operator | Before |
|---|---|---|
| 0 | 3.3 MB | 3.3 MB |
| 1 | 3.8 MB | 4.2 MB |
| 2 | 4.3 MB | 5.2 MB |
| 3 | 4.8 MB | 6.1 MB |

**Each enrolled person now costs about 0.5 MB per operator**, plus about
1 s of proof CPU.

## AND gates verified by zero-knowledge proofs (2026-12-02)

The AND gates are now checked with distributed zero-knowledge proofs
(`sdk/src/mpc/dzk.rs`), after Boyle, Gilboa, Ishai and Nof (CCS 2019), in
place of checked triples:

- Each operator proves its own gates to the other two, in GF(2⁶⁴).
- Each proof round halves the claim, and a masked final round keeps it
  zero-knowledge.
- A cheater gets through with probability about 2⁻⁵⁷.
- A proof sends about a kilobyte, whatever the circuit size.
- Results are opened with every share checked by two operators.

The same node1 run (4 fingers, three-person registry, every drill) gave the
same outcomes:

| Job | Outcome | Time | Peak memory | Sent per operator | Before |
|---|---|---|---|---|---|
| stored | `new: signed` | 2.6 s | 120 MB | 3.3 MB | 4.0 MB |
| returning (1 enrolled) | `refused` | 4.2 s | 123 MB | 4.2 MB | 7.5 MB |
| stranger (1 enrolled) | `new: signed` | 3.5 s | 120 MB | 4.2 MB | 7.5 MB |
| other (2 enrolled) | `new: signed` | 5.3 s | 190 MB | 5.2 MB | 11.2 MB |
| returning (3 enrolled) | `refused` | 6.5 s | 204 MB | 6.1 MB | 14.9 MB |

**Each enrolled person now costs about 0.95 MB per operator** (3.7 MB with
triples): authenticating their kept shares, plus the comparison itself.
Verification sends 2 KiB per job.

The price is CPU. The proofs take about 1 s per candidate on node1, at
nice 15 under the miners: about 27 GF(2⁶⁴) multiplications per gate, at
2.4 ns each with carry-less multiply.

**Build setting:** `.cargo/config.toml` enables `pclmulqdq` for x86-64.
node1, node2 and the development laptop have it. The laptop's 2010 CPU
multiplies about 3× slower than the servers' EPYCs, so timings come from
the servers.

## Kept ring shares and one-pass screening (2026-12-01)

Converting a record to ring shares costs 7 elements per bit, so each
operator keeps the shares of every enrolled template
(`<share dir>/<commitment>.sh`, mode 0600, never copied off the node):

- **Kept without MACs.** Each job draws a fresh MAC key and authenticates
  the kept values (1 element per value). A key reused across jobs could be
  probed one bit per aborted job.
- **Low 16 bits only.** Every value that matters lives there, and truncated
  shares still sum to the right low bits. That's 229 KB per record per
  operator with 4 fingers.
- **Tagged.** The tag `SHA-256("NJD-HUS-SHARES-v1" ‖ job coin ‖ commitment)`
  names the sharing. A record is screened from kept shares only if all
  three operators hold the same tag; otherwise it is converted again from
  its record, and everyone keeps the new sharing.
- **A changed copy is caught.** Each kept share is held by two operators,
  so one operator changing its copy makes the job abort (tested over the
  network).

**Dot products in place.** The first run on node1 was killed for memory:
gathering the operands of every cylinder pair took about 1.2 GB per
candidate per process. The circuits now sum each operator's cross terms
straight from the cylinder and iris arrays, and candidates go in chunks of
8.

Results on node1 (4 fingers, operator 0's figures; a fifth demo person,
"other", gives a three-person registry):

| Job | Outcome | From kept shares | Converted | Time | Peak memory | Sent per operator |
|---|---|---|---|---|---|---|
| stored | `new: signed` | 0 | 1 | 1.9 s | 112 MB | 4.0 MB |
| returning | `refused: already registered` | 1 | 1 | 2.5 s | 115 MB | 7.5 MB |
| behind patterned lenses | `refused` | 1 | 1 | 2.1 s | 119 MB | 7.5 MB |
| stranger | `new: signed` | 1 | 1 | 2.3 s | 123 MB | 7.5 MB |
| other | `new: signed` | 2 | 1 | 2.4 s | 114 MB | 11.2 MB |
| returning, after the heal drill | `refused` | 3 | 1 | 2.4 s | 124 MB | 14.9 MB |
| returning, after operator 2 lost a share file | `refused` | 2 | 2 | 2.8 s | 123 MB | 18.2 MB |
| returning, next job | `refused` | 3 | 1 | 2.4 s | 124 MB | 14.9 MB |

The registry ends with 3 people. A job costs about 3.8 MB per operator for
the new record, plus **about 3.7 MB per enrolled person** (31 MB on bits
before). About three quarters of each candidate's cost is verifying its
AND gates (MCC signs and fusion). The next step, verification by
distributed zero-knowledge proofs, goes at that.

## The ring layer with MACs (2026-12-01)

`match` and `enroll` now use `match_records_ring`. The iris counts and the
MCC cylinder scores are dot products on authenticated ring shares
(`sdk/src/mpc/arith.rs`), and only the counts and the scores' signs go back
to bits. Before anything is opened, both layers are checked:

- every ring product's MAC (`verify_macs`);
- every AND gate (`verify`).

The same node1 run as above (4 fingers, records on the nodes, both drills)
gave the same outcomes:

| Job | Outcome | Time | Sent per operator |
|---|---|---|---|
| stored | `new: signed` (nothing to compare) | 3.4 s | |
| returning | `refused: already registered` | 7.2 s | |
| behind patterned lenses | `refused: already registered` | 5.5 s | |
| stranger | `new: signed`, registry count 2 | 5.9 s | 10.8 MB, was 31.4 MB on bits |

Converting both records to the ring is now most of the traffic. Keeping the
converted shares between jobs removes it from every comparison after the
first.

**Fixed:** the coin that drives the AND-gate check used to be tossed before
the match. A cheater who knew it in advance could spoil every triple of one
bucket alike and flip the gate checked against it. The coin is now tossed
inside the check, after the triples exist.

## Speed (2026-12-01)

A profile showed the matching circuit itself took about 1.4 s; checking its
AND gates took 46 s, 97% of the job. Three fixes, with no change to the
protocol or what it proves:

1. **Optimised builds of the dependencies and the node.** The dev profile
   optimised only the SDK. SHA-256 and ChaCha ran unoptimised, and so did
   ChaCha20-Poly1305, which is compiled into the crate that uses it: a link
   moved 2.2 MB in 1.3 s, now in 0.037 s. There's still no LTO, so builds
   stay quick.
2. **Verification works on whole words.**
   - Triples are shuffled as packed lanes (all their shares in one `u16`),
     not by an index permutation followed by nine bit gathers.
   - Each bucket slot is a contiguous run, so there are no strided gathers.
   - Openings and their view hashes use 64-bit words, not one `bool` per
     lane.
3. **A cache-friendly shuffle (Rao–Sandelius).** Each lane goes into one of
   256 random bins, then each bin gets a Fisher–Yates shuffle. It's still a
   uniformly random permutation.

| Comparison | Before | After |
|---|---|---|
| 2 fingers, three operators on a 4-core laptop | 48 s | 6 s (verification 4.8 s) |
| 4 fingers, `enroll` on node1 (nice 15) | 59–60 s | 10–12 s |

Outcomes are unchanged, and the cheating tests (flipped gates, bad triples,
inconsistent openings) still abort. `HUS_MPC_TRACE=1` prints the time and
gates of each phase.

## Not yet

- **Reading from a network:** an RPC backend for `chain.rs`, the committee
  from the node registry rather than `committee.json`, and submission
  through a forwarder, since external calls on AVM must be signed by the
  account's owner. Today it's the local stand only.
- **Matching that scales:** each enrolment costs about 0.5 MB and about
  1 s of proof CPU per enrolled person per operator. Next:
  - groups on separate committees, each holding a slice of the registry
    (then a group *is* a known subset, so results must be combined in
    shares before opening);
  - the agent station's flag for `--full`, and revocation inside an
    epoch;
  - faster proofs: the first round from the bit log, and threads;
  - hand kept shares over to a new committee, and refresh them, with the
    key.
- **Uploads:** an upload endpoint on the agent station or gateway, a time
  limit for records never enrolled. Removed enrolments' records stay. Records
  go straight into a store directory for now.
- **Sync traffic:** a record goes to both peers even when only one lacks
  it.
- **Cheaper verification:** checking the gates with triples needs three
  triples per AND and about 13× the traffic. Distributed zero-knowledge
  proofs (Boneh et al. 2019) check them all with traffic that grows only
  logarithmically.

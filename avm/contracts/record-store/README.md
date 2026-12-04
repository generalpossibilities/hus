# HUS record store (AVM)

Encrypted enrolment records on Acki Nacki, step 2 of
[decentralised custody](../../../docs/decentralised-custody.md). One registry's
records live in a family of record store accounts (**shards**), each holding
up to `capacity` fixed-size records.

> **Status (2026-12-01): the fallback, not the default.** HUS records now
> live encrypted on the NotJustDex nodes (`node/src/store.rs`), and the
> chain keeps only each record's commitment, in the HUS registry's entries.
> At a million people that's 65 MB of registry entries, against 8.7 GB of
> records paying rent here. This contract stays as an on-chain fallback;
> see section 3 of the custody design.

- **`core/`** (`hus-record-store-core`): the state machine, independent of the
  AVM SDK, tested natively with real hybrid signatures (`cargo test --release`).
- **`contract/`** (`hus-record-store`): the AVM contract, using the runtime's
  SHA-256 and Ed25519 precompiles (SLH-DSA hashes through the SHA-256 one),
  and writing state as
  patches when the runtime asks. Committee keys and signatures are hybrid
  Ed25519 + SLH-DSA-SHA2-128s (`../hybrid-sig`), both halves required, as in
  the registry. State version 2 (1 was Ed25519 alone).
- **`scripts/stand.py`**: end-to-end test and charges per operation on a local
  stand.
- **`core/examples/fixtures.rs`**: test committees (fixed seeds, **never for
  real use**), init data, records and signed bodies.

## Methods

| Method | Body | Authorised by | Effect |
|---|---|---|---|
| `store.append` | the record (exactly `record_len` bytes) | anyone | stores it with its commitment `SHA-256("HUS-RECORD-v2" ‖ registry ‖ record)`, computed on chain |
| `store.revoke` | slot (u32) ‖ signatures | t-of-n committee, over (store address, slot) | marks the slot excluded; the bytes stay |
| `store.rotate` | epoch (u64) ‖ t ‖ n ‖ keys ‖ signatures | t-of-n of the current committee | hands over to the next epoch's committee; epochs only increase |

**Init data:** registry address (64) ‖ shard (u32) ‖ record length (u32) ‖
capacity (u32) ‖ t ‖ n ‖ n × hybrid key (64). Different shard numbers give
different addresses, which anyone can derive (`docs/runtime-limits.md` in the
SDK).

**State**, which committees read directly:

- a 1,152-byte header (owner, magic `HUSS`, threshold, registry, shard, record
  length, capacity, count, epoch, keys);
- then `count` slots of `revoked (1) ‖ commitment (32) ‖ record`.

**Errors:**

| Code | Meaning |
|---|---|
| 3200 | invalid input |
| 3201 | bad state |
| 3202 | wrong record length |
| 3203 | shard full |
| 3204 | bad signatures |
| 3205 | no such slot |
| 3206 | already revoked |
| 3207 | unknown method |

## Results

Records are full size: 24,685 bytes, a version-3 template plus a capsule and
nonce (tested before the capsule scheme was chosen; with the 1,472-byte Saber
capsule a record is 26,061 bytes and a 0.6.6 shard holds 160; with the
hybrid Saber + Frodo capsule of 2026-12-03, 23,104 bytes, a record is 47,693
bytes and a shard holds about 87, computed, not measured). All checks pass on both SDKs:

- every append up to capacity, then "full" and "wrong length" refusals;
- every stored record and commitment equals the expected one;
- one signature is too few, and a second revoke of the same slot is refused;
- after rotation the old committee is refused and the new one works;
- exactly the revoked slots are flagged, and the records are intact.

With hybrid committee signatures (2026-12-04, SDK 0.6.8 stand, 41 records):
all 9 checks pass; an append still costs under 1M FUEL, a revoke or a
rotation 16–17M (two SLH-DSA verifications over the SHA-256 precompile;
57–63M with RustCrypto's verifier in WASM); the WASM is 45,530 bytes. The
table below is from before, with Ed25519 alone.

| | SDK 0.6.5 | SDK 0.6.6 |
|---|---|---|
| Records per shard | 41 (1,014,078 bytes; 1 MiB data cap, and the 1 MiB input envelope must also carry the appended record) | 169 (4 MiB data cap; the input cap no longer counts account data) |
| Execution FUEL, every operation | < 1 M (the smallest fee step) | < 1 M |
| Charge on a full shard | about 11 M SHELL per call, almost all **storage rent** at the stand's development price of 1 SHELL per byte-second | about 46 M SHELL per call (4 MB of rent) |
| Contract arena | 5 MiB: the arena holds the live input (the whole account state plus the message) and output, so a 1 MiB arena failed at the 42nd record on 0.6.6 (status 43); it is not reserved memory | |

**Rent decides the design.** Execution is cheap. Storage rent is charged per
byte per second, on every touch, and the mainnet price isn't set yet
(`docs/runtime-limits.md`: "launch values … TBD"). At any real price, a
million people's records (25 GB) cost rent forever, and someone must pay it:
the app, or a subsidy. If that's too expensive, record **bodies** go to NJD
storage nodes and the chain keeps only capsules and commitments (a few hundred
bytes per person). See section 3 of the custody design.

```bash
python3 scripts/stand.py --sdk <0.6.6 release dir> --out run1 --capacity 169   # SDK 0.6.6 (the target)
python3 scripts/stand.py --sdk <0.6.5 release dir> --out run2                    # SDK 0.6.5: 41 per shard
```

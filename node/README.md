# njd-node

A NotJustDex node's HUS custody duty, as one of three operators of a job.
This is step 6 of [decentralised custody](../docs/decentralised-custody.md).

Each operator is its own process, holding only its own two of the three
shares of every value. The operators talk only over authenticated,
encrypted links:

- **Handshake:** SIGMA-style, with fresh X25519 keys, Ed25519 signatures from
  the committee list, and HKDF traffic keys per direction.
- **Frames:** ChaCha20-Poly1305.

The MPC is the SDK's engine in operator mode (`Engine::party`). The circuits
are the same ones the simulation runs.

```text
njd-node keygen <key.json>                                   Ed25519 node key (file mode 0600)
njd-node dkg <committee.json> <me> <key.json> <out>          the registry key, generated on shares
njd-node seal-demo <pk.bin> <out> [fingers]                  synthetic records, as a phone makes them
njd-node match <committee.json> <me> <key.json> <share.bin> <pk.bin> <stored.rec> <new.rec> [fingers]
```

`committee.json` lists the three members:

```json
{"job": "...", "members": [{"index": 0, "addr": "host:port", "key": "<Ed25519 public key, hex>"}, ...]}
```

In a deployment this list is the node registry's current committee.

## What a job does

1. **Connect:** each pair opens one link. The lower index connects; the
   higher accepts and checks the other's signature.
2. **PRF keys:** operator `i` draws key `i` and sends it to operator `i − 1`,
   which in replicated sharing also holds it.
3. **`dkg`:** each operator draws its part of the Saber secret and sends it
   to the previous operator. `Aᵀ s` is rounded on shares, and only the public
   key is opened. Each operator keeps its share file; no file holds the key.
4. **`match`:**
   - a commit–reveal coin toss supplies the verification randomness;
   - both records (capsule ‖ nonce ‖ LowMC body) are decrypted into shares;
   - iris counts at every shift, MCC strong-cylinder counts and fusion run
     on shares;
   - every AND gate is verified;
   - only then is the "same person" bit opened.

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

## Not yet

- **Reading the committee and records from the contracts** (node registry,
  record store). They come from files for now.
- **Stored records' shares kept between jobs**, and screening many
  candidates: today each job decrypts both records.
- **Collecting the threshold signature on an enrolment** and submitting it
  through a forwarder.
- **Speed:** most of the time is CPU in this unoptimised prototype
  (bit-by-bit gathers, bit-sliced work with no SIMD). Worldcoin's iris-mpc
  runs a comparable workload on GPUs.

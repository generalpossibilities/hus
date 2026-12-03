# Decentralised custody, and the NotJustDex node

**Status:** steps 1–5 built, step 6 in progress (section 10). **Date:** 2026-11-28, updated 2026-12-01.

HUS today has three fixed matching operators. Any two of them could rebuild
a template, and each keeps its shares in its own database. This document
replaces that with:

- **Records stored on the NotJustDex nodes**, encrypted, with their
  fingerprints and every decision on Acki Nacki (section 3).
- **A threshold key that no one holds.** Each registry gets a key generated
  jointly by many nodes; it exists only as shares.
- **A large, rotating committee of staked nodes** that anyone can join. It
  matches on secret shares and opens only the final "same person or not" bit.

The nodes are **NotJustDex nodes**: open-source software that anyone can run
next to an Acki Nacki node or on its own. A NotJustDex node has two duties,
and an operator can take on either or both:

1. **HUS custody:** key shares, matching in MPC, enrolment signatures. It
   serves any app that uses HUS, not only NotJustDex.
2. **NJD storage:** encrypted content that NotJustDex users pay to store
   (chats, images, video, profiles).

The governing principle stays the same. HUS is decentralised, never
identifies anyone, and learns only whether this body is already in this
app's registry. Every choice below is tested against it.

## 1. Who does what

| Party | Holds | Does |
|---|---|---|
| Phone (attested HUS app) | the person's secret, their own template | scans, encrypts the record, hands it to the agent station or forwarder for the nodes, proves membership |
| Registry contract (AVM, one per app) | tree of identity commitments, nullifiers, policy | accepts enrolments signed by the committee, verifies sign-up proofs |
| Node record stores (NotJustDex nodes) | encrypted records, filed by commitment | storage, sync between operators, backups (section 3) |
| Node registry contract (AVM, one) | stakes, duties, epochs, committees | admission, committee selection, rewards, slashing |
| HUS custody committee (NotJustDex nodes, per epoch) | key shares; working shares of records | matching in MPC, threshold signatures, key hand-over |
| Apps | their registry's address and policy | pay fees; count accounts that can prove membership |

No party holds a complete key, a template or a link between a person's
apps.

## 2. Keys no one holds

**One key per registry.** Each app's registry has its own encryption key,
so records of different apps can't be decrypted or compared together even
by a committee that serves both.

- **Generation.** The first committee runs a distributed key generation
  (DKG). Each node ends up with a share; the full secret key is never
  computed anywhere. Only the public key is published, in the registry.
- **Use.** Decrypting needs `t` of the `n` shares (for example 2/3). It
  always decrypts *into secret shares* for the MPC, never into plaintext
  (section 4).
- **Hand-over every epoch.** The outgoing committee re-shares the same key
  to the incoming one (proactive secret sharing). Old shares become useless,
  and honest nodes delete them. An attacker has to corrupt `t` nodes of the
  *same* epoch.
- **Rotation.** Periodically, or after a suspected leak, a new key is
  generated. Every record's small encapsulated key is re-encapsulated under
  it, inside the MPC. The bulk ciphertexts stay as they are.
- **Retirement.** When an app shuts its registry down, the last committee
  destroys its shares. The records, on the nodes and in every backup,
  become permanently unreadable (crypto-shredding).
- **Post-quantum from the start: Saber, and since 2026-12-03 Frodo beside
  it** (module learning with rounding, FireSaber parameters;
  `sdk/src/lattice/saber.rs`, `sdk/src/mpc/custody.rs`; the hybrid is below).
  Threshold ElGamal was the first idea, but decrypting an ElGamal capsule
  *into shares* means curve arithmetic inside the MPC: millions of AND gates
  per record. Saber's moduli are powers of two, so on shares:
  - key generation draws each operator's small secret part, computes
    `Aᵀ s` linearly and rounds it on shares; only the public key is opened
    (89 K ANDs, 7 rounds);
  - decrypting a capsule is a linear map each operator applies to its own
    shares, then one 3-way 10-bit addition. It yields the record key as bit
    shares: **15,360 ANDs and 6 rounds per capsule**;
  - hand-over re-splits every part for the next committee. The secret and the
    public key stay the same, and old and new shares don't combine.

  Saber alone made a 1,472-byte capsule. Saber was a NIST finalist (not the
  chosen standard, ML-KEM, whose prime modulus is awkward on bit shares).
  The matrix and noise expansion here is our own SHAKE-128 scheme, not
  wire-compatible with the reference.
- **The hybrid capsule (2026-12-03).** Saber is a *structured* lattice
  (module-LWR). In December 2026 Anthropic published a quantum algorithm
  for module-LWE: impractical ("galactic"), but it lowers long-term
  confidence in structured lattices, and records are kept for good. So the
  record key is now split into two random halves, one encrypted under
  Saber and one under **Frodo** (`sdk/src/lattice/frodo.rs`): plain LWE
  with FrodoKEM-1344's sizes (n = 1344, n̄ = 8, q = 2¹⁶), no ring or module
  structure. The key is their XOR, so it stays secret while either scheme
  holds (`sdk/src/lattice/capsule.rs`). Frodo's modulus is a power of two
  too, so on shares:
  - key generation draws Frodo's secret `S` and error `E` jointly as bits
    (centred binomial, η = 4, σ ≈ 1.41, close to FrodoKEM-1344's σ = 1.4),
    and opens `A·S + E` after the same checks as Saber's key. Both keys
    together: 1.34 M ANDs, 59 rounds, once per registry;
  - a capsule's two halves are rounded in one 16-bit addition and XORed:
    **36,480 ANDs and 6 rounds per capsule**;
  - hand-over re-splits Frodo's secret with Saber's.

  The capsule grows to **23,104 bytes** (Frodo's half is 21,632) and the
  public key file to 23,616 bytes. Frodo here is not wire-compatible with FrodoKEM:
  own SHAKE expansion, binomial noise instead of FrodoKEM's table (the
  committee draws its secret as bits), and no Fujisaki–Okamoto transform.
- **Enclaves, as a second wall.** Each node keeps its key share inside a TEE
  (Intel TDX, AMD SEV-SNP, or a phone-grade secure element for small
  shares). A thief then needs both the threshold and the hardware. Enclaves
  are never the only protection: attacks on them have a history.

## 3. Records on the nodes, fingerprints on chain

The phone builds the record as before. The template is a fixed-length
9,216 bytes, plus about 15 KiB of MCC cylinders in template version 3.

```text
k            ← random 256-bit key
body         = Enc_k(template)                      symmetric, MPC-friendly (section 4)
m₁, m₂       ← random 256-bit halves; k = m₁ ⊕ m₂
capsule      = Saber.Enc(pk₁, m₁) ‖ Frodo.Enc(pk₂, m₂)      23,104 bytes
record       = identity ‖ capsule ‖ nonce ‖ body
commitment   = SHA-256("HUS-RECORD-v2" ‖ registry ‖ record)
```

**What is on chain.** Only what everyone must agree on:

- the HUS registry's entry for each enrolment: the identity commitment and
  the record commitment, 65 bytes;
- the next index, which the committee's signature covers;
- the committee keys and the sign-up nullifiers;
- the node registry: stakes, committees and slashing.

The record commitment is the record's fingerprint. The full 8.7 KB record
is not on chain: at a million people, records would be 8.7 GB of storage
rent (about 5,900 record-store shards). Entries are 65 MB.

**What is on the nodes.** The encrypted records (`node/src/store.rs`), each
filed under its commitment and checked against it whenever it is read or
received:

- **No node can swap a record or make one up.** A record that doesn't
  hash to a registry entry is refused.
- **Holding a record reveals nothing.** It is encrypted to a key no one
  holds, so a node storing it learns no more than a chain validator would.
- **Shares of templates at rest** (for matching on the ring, converted once
  per record) don't lower the bar. Two colluding operators could rebuild a
  template from them, but two operators can already rebuild the key and
  decrypt every record. The template shares get the key's care: refreshed
  at every hand-over and deleted by the outgoing committee.

**The enrolment job** (`njd-node enroll`, section 10 step 6):

1. Each operator reads the registry's entries and next index from the chain
   itself.
2. **Sync.** The operators swap bitmaps of the records they lack. The
   lowest-indexed holder of each missing record sends it, and the receiver
   checks it against its commitment. The new record usually reaches one
   node first and gets to the others this way, and a node that lost
   records gets them back.
3. **The rule: compared against everyone, or not at all.** If an enrolled
   record can't be found on any operator, the job stops. Skipping it would
   let that person enrol again. The committee signs the next index, which
   fixes the set it compared against.
4. Matching on shares, then signatures, as before. Two concurrent
   enrolments can't both pass: each signature names the next index, and
   the registry accepts only the current one. The loser is re-run against
   the new set.

**Uploads don't come straight from phones.** A node that received a phone's
upload would see its IP address and timing next to an app and a commitment.
So uploads come from the agent's enrolment station, which already holds the
USB scanners, or through the forwarder and gateway. Nodes see only those.

**Spam.** Free storage invites junk, but only enrolled records are ever
compared, so junk costs disk, not matching. Nodes drop uploads that aren't
enrolled within a time limit and can require an agent station's signature
on uploads.

**Keeping records safe.** The records are encrypted, so copies are safe
anywhere:

- each node backs up its store (`njd-node audit` checks every enrolled
  record is held and intact);
- every committee member holds every enrolled record;
- an off-site or public copy (IPFS, Arweave) costs nothing in privacy;
- step 7 replaces full copies with erasure coding and storage proofs
  across all nodes.

Losing a record isn't a privacy failure, but it blocks enrolment until it
is restored. That is safer than letting a duplicate through.

**Removal doesn't delete.** When the committee removes an enrolment
(`njd-node revoke`, with a request it checks: the person's own matching
scan, a proven duplicate, or a listed remover's reason), the slot leaves
the registry's tree but its record and shares stay in the comparison.
Deleting them would let the person enrol again under another account while
an app still held their earlier pass. Whole registries can still be
erased by shredding their key.
Copies in backups remain, but they are encrypted to the registry key.
Shredding a registry's key (section 2) still erases a whole registry.

**The on-chain record store** (`avm/contracts/record-store`, step 2) stays
in the repository as the fallback. It was measured at 169 full records
per 4 MiB shard on SDK 0.6.6.

**Keeping the key alive.** Only the registry key's shares are long-lived.
Templates exist as shares only in memory during a job. With three
operators:

- any two together hold all three shares, so when one leaves or goes quiet,
  the other two hand the key over to a fresh committee (`handover`, step 3)
  at once. The node registry should start that on the first missed
  heartbeat;
- each operator keeps an encrypted backup of its own share, under its own
  control. That adds no party who could combine shares;
- shares must not be copied to other operators. Two different shares
  rebuild the key, so every copy adds a way to collude or break in;
- regular hand-overs refresh the shares, so old stolen shares are useless;
- step 8 moves to `t`-of-`n` with a distinct share per node, so both safety
  and survival grow as nodes join.

## 4. Matching: decrypt into shares, never into plaintext

When the committee takes over an epoch, it has working shares of every
record. It gets them from the outgoing committee by re-sharing (cheap, and
linear in the data size), or, if that committee failed, rebuilds them from
the chain (expensive, rare). For each new enrolment:

1. Threshold-decrypt the new record's capsule into shares of `k`.
2. Decrypt the body inside the MPC: compute the counter-mode keystream on
   shares and XOR in the public body, which costs nothing. Measured (step 1,
   below).
3. Screen everyone, select the top K candidates obliviously, then run the
   iris, MCC and fusion stages (already built, `sdk/src/mpc`) and open one
   bit.
4. If the person is new, sign the enrolment with a threshold signature and
   add the record's shares to the working set.

**Rebuilding from the stored records** (disaster recovery) decrypts every record in
the MPC. With AES-256 that is about 11.7 M AND gates per person: about
4.4 TB of committee traffic for a million people (3.1 TB with AES-128,
430 GB with LowMC). Hours, as a rare event; too much
for every epoch, which is why committees hand shares over instead.

### Step 1 result: which cipher

`sdk/src/cipher` (plain) and `sdk/src/mpc/cipher.rs` (on shares). Both
decrypt a body into shares that open to exactly the original; AES matches
FIPS-197. Cost of one version-3 record (24,576 bytes, 1,536 blocks):

| Cipher | ANDs per block | Rounds | Per record | Traffic |
|---|---|---|---|---|
| AES-128, S-box as x²⁵⁴ in GF(2⁸) (the first build) | 41,120 | 40 | 63 M | 22.6 MiB |
| AES-128, Boyar–Peralta S-box: 34 ANDs, AND-depth 4 (in use until 2026-12-03) | 5,461 | 40 | 8.4 M | 3.0 MiB |
| **AES-256, same S-box, 14 rounds (in use since 2026-12-03)** | **7,644** | **56** | **11.7 M** | **4.2 MiB** |
| LowMC-128, 10 S-boxes, 25 rounds (built, measurements only) | 750 | 25 | 1.15 M | 0.41 MiB |

**Choice: AES-128** (switched from LowMC on 2026-12-02). LowMC is about
7× cheaper on shares, but its safety rests on the round count chosen for
this use: about 2¹¹ blocks under each key, a setting where low-data
attacks on LowMC instances with few S-boxes have been published. That
needed a cryptographer's sign-off (security review M2). AES-128 needs
none.

**Then AES-256** (2026-12-03): a quantum search (Grover) halves a key's
strength, so AES-128 would keep 64 bits against it, and records are kept
for decades. The capsule already carried a 256-bit key; only half was
used. AES-256 costs 1.4× on shares.

The cost is paid **once per new record**, when it's decrypted at
enrolment; stored people are compared from their kept shares. At scale
the screen of everyone dominates.

The S-box is Boyar and Peralta's depth-16 circuit ("A depth-16 circuit for
the AES S-box", 2012), checked against the plain S-box on all 256 inputs,
on plain bits and on shares. Each round's ANDs go in one batch: 16 state
S-boxes and the key schedule's 4, 4 rounds per AES round: 40 in all for
AES-128, 56 for AES-256 (whose schedule needs an S-boxed word for every
round key from the third on).

`RecordCipher` (`sdk/src/cipher`) names the cipher; `RecordCipher::RECORDS`
is AES-256 everywhere (AES-128 until 2026-12-03): the station, the SDK's FFI
and the node. Records
sealed with LowMC before the switch can't be opened by `open_record` any
more (their kept shares still work). There were only demo records.


**Alternative to measure:** encrypt the body itself with a lattice scheme
whose threshold decryption outputs shares directly, with no cipher run in
the MPC. That costs ciphertexts about 5–8× larger. The prototype
decides between the two.

## 5. The committee

- **Admission.** A node stakes in the node registry contract for the HUS
  custody duty and publishes its keys: a signing key, a transport key and
  optionally a TEE attestation.
- **Selection.** At each epoch boundary the contract draws `n` nodes from
  the staked set with public randomness. The randomness source on AN is to
  be checked; otherwise commit-reveal among nodes with a VRF. Selection is
  weighted by stake, and nodes run by the same operator are capped.
- **Size.** For example `n` = 24, `t` = 16, re-drawn every 24 hours. Larger
  committees cost more MPC traffic; replicated sharing stops scaling beyond
  a handful of parties, so committees of this size use Shamir sharing.
- **Security level.** The engine (`sdk/src/mpc/rss.rs`) is 3-party
  replicated sharing. With `sdk/src/mpc/malicious.rs` it is secure against
  one cheating operator, with abort. A production committee also needs:
  - Shamir sharing with honest majority, secure against malicious nodes
    (with abort), for example with SPDZ-style MACs or consistency checks;
  - identifiable abort, so a cheating node can be named and slashed.

  The MCC and fusion circuits carry over unchanged; only the gate layer
  changes.
- **Liveness.** If fewer than `t` nodes respond, the epoch's enrolments wait
  and the contract re-draws the missing members. Records stay with the nodes
  and their backups. A new committee fetches them and checks each against
  its commitment on chain.

## 6. Who runs nodes

Nothing runs automatically, and no one needs Acki Nacki's permission:

- **Anyone** can install the NotJustDex node, stake and join. NJD itself,
  partner projects, universities and community members are natural first
  operators.
- **Acki Nacki block keepers** are well placed: they already run servers.
  Those who want to can run the node next to their AN node. They opt in;
  nothing is automatic.
- **Built into Acki Nacki** (every block keeper runs it as part of the
  protocol) would need the AN core team and governance. It's a long-term
  possibility, not a dependency.

During development a simulated committee runs on the existing servers (node1
and node2). It isn't decentralised until enough independent operators hold
shares that no one, NJD included, can reach the threshold.

## 7. Fees, rewards, slashing

- **Fees.** Apps pay per enrolment and per recovery into their registry's
  fee balance (the AN token the node registry uses; amounts to set). Sign-ups
  are verified on chain and need no committee.
- **Rewards.** Each epoch's fees, plus any subsidy, go to the committee
  members who signed that epoch's enrolments and completed the hand-over.
- **Slashing.** Provable faults:
  - signing two different enrolments for the same index;
  - a wrong MPC output, detected by identifiable abort or by a redundant
    committee;
  - missing the hand-over;
  - signing an enrolment whose record commitment doesn't match the stored
    record.

  A secret leak of shares can't be proven on chain. Staking makes it costly
  to be caught, not impossible to do. Committee size and random selection
  do the rest.

## 8. What changes for privacy and trust

| | Today | With this design |
|---|---|---|
| To see templates | 2 of 3 fixed operators collude | `t` of `n` randomly drawn nodes of one epoch collude, and break their enclaves |
| Data lives | operators' databases | encrypted records on the nodes and their backups, fingerprints on Acki Nacki, working shares in the current committee |
| If operators vanish | records lost, registry stalls | next committee fetches the records and checks them against the chain |
| Who may operate | invited parties | anyone who stakes |
| Quantum risk | links: hybrid X25519 + ML-KEM-768 since 2026-12-03 | records: Saber + Frodo hybrid capsule and AES-256 (2026-12-03); post-quantum signatures and proofs still to come |
| Per-person removal | operators can delete | a removed slot leaves the tree, but its record stays compared (no second pass); whole registries can be shredded |
| Network metadata | phone connects to operators | uploads come from agent stations or the forwarder, never straight from phones |

**Still true:** if `t` nodes of one epoch secretly kept their shares and later
colluded, that registry's records from that epoch would be exposed. Large
random committees, enclaves, short epochs and stake make this hard. No
design makes it impossible.

## 9. The NJD storage duty

**What NotJustDex needs.** Users own their content and pay for their own
storage (`packages/decentralized_storage` in the notjustdex repo):

- content is addressed by CID in a `ContentManifest`, whose CID goes on
  chain;
- `StoragePaymentService` pays the `storage.notjustdex` contract;
- `StorageReplicator` spreads content over several providers.

Today the providers are stubs or third parties (IPFS pinning, Filecoin,
Arweave, Storj). The NJD storage duty makes NotJustDex nodes the providers.

**Flows:**

1. **Subscribe.** The user buys a plan in the storage contract: bytes ×
   months, with a replication level. The contract assigns `r` nodes to the
   user's storage account by the same random selection as committees, or
   lets the user pick nodes.
2. **Upload.** The phone encrypts private content (chat backups, private
   media, drafts) with the user's own keys. Public posts can stay
   unencrypted so they can be served. It erasure-codes the content into `m`
   of `r` pieces (Reed–Solomon, so any `m` rebuild it), and sends one piece
   to each assigned node. CIDs stay IPFS-compatible, so `ContentManifest`
   and the feed keep working; the receipts list the nodes.
3. **Prove.** Every epoch the contract challenges each node to return a
   random chunk of a random piece, with a Merkle path to the piece's root.
   The contract checks it with the SHA-256 precompile. Payment streams per
   epoch only to nodes that pass. Repeated failure costs stake and triggers
   repair.
4. **Serve.** Nodes serve their pieces over an HTTP and IPFS gateway; the
   app fetches any `m` and decodes. Bandwidth is either included in the plan
   or paid per GB served (to decide).
5. **Repair.** When a node leaves or fails, the contract assigns a
   replacement. The phone, or any node holding enough pieces, re-encodes the
   missing piece.
6. **Renew or stop.** When a plan lapses, nodes may drop the pieces after a
   grace period. The user's keys and manifests are theirs to move to other
   providers.

**One node, two duties, kept apart:**

- **Separate processes and keys.** The custody duty runs in its own process
  (in an enclave where available), with its own signing and transport keys.
  The storage duty never reads custody state, and the other way round.
- **Separate stake.** Each duty has its own stake and reputation, so a
  storage failure doesn't cost custody stake. Operators may run either duty
  alone.
- **No linking through the node.** HUS records arrive through the chain,
  never from the phone (section 3). A node storing a user's NJD content
  therefore never sees that phone take part in HUS. Storage accounts are
  NJD wallet addresses. Registry slots are identity commitments, which link
  to no wallet. Neither duty sees anything that joins the two.
- **The bodies can share the storage layer.** If on-chain storage proves too
  expensive for HUS record bodies, they can live on the storage duty. The
  chain still holds the capsule and the commitment. Storage nodes hold
  ciphertext they can't read, encrypted under a key the custody committee
  holds as shares.

**Where the code would live:** the node itself (networking, staking client,
duty runner) and the custody duty in the HUS repo; the storage duty and
contract in the notjustdex repo, plugged into the same node.

## 10. Build order

Each step is a measurable prototype on the existing servers.

1. **Cipher in the MPC** (done): LowMC, AES-128 and AES-256 decrypted on
   shares. Records use AES-256 with the Boyar–Peralta S-box, 11.7 M ANDs
   per record (section 4).
2. **Record store contract** (done, `avm/contracts/record-store`): 169
   full-size records per shard on SDK 0.6.6, every operation under 1 M FUEL;
   storage rent, not execution, is the cost to settle.
3. **DKG and threshold decryption into shares** (done): Saber, generated on
   shares, capsules decrypted into shares, hand-over between committees. End
   to end: a capsule and encrypted body on chain become a shared template that
   opens to exactly the original, after a hand-over.
4. **Node registry contract** (done, `avm/contracts/node-registry`): stakes,
   commit–reveal epochs mixed with `block_rand`, stake-weighted committees,
   fee sharing, withdrawal, slashing for double-signed enrolments. 35 of 35
   stand checks pass on SDK 0.6.6. AVM offers contracts only the undocumented
   `block_rand`, which the block producer can bias; a threshold BLS beacon is
   the upgrade.
5. **Security against cheating operators** (done for three operators,
   `sdk/src/mpc/malicious.rs`): every AND gate is recorded and checked with
   cut-and-choose and bucketed triples (Furukawa–Lindell–Nof–Weinstein 2017),
   and the operators compare hashes of everything they open. Any flipped
   gate, bad triple or inconsistent opening aborts before a result is opened.
   It costs about 13× the semi-honest traffic (one MCC pair: 401 KiB to
   5.2 MiB, +13 rounds). Replaced in step 6 by distributed zero-knowledge
   proofs, which send about a kilobyte per proof. Earlier notes:
   - verification by distributed zero-knowledge proofs (Boneh et al. 2019),
     whose overhead becomes negligible for large circuits;
   - Shamir sharing for committees larger than three.

   Identifying the cheater is only partly possible: cheating while making
   triples can be traced, and conflicting signed messages prove fault, but a
   flipped online gate is seen by one honest party only. The node registry
   handles the rest: an aborted committee is replaced, and repeated aborts
   cost reputation and stake.
6. **The NotJustDex node binary** (first version, `node/`): three operator
   processes, each holding only its own shares, over SIGMA-authenticated
   ChaCha20-Poly1305 links. The DKG, and matches of on-chain-format records
   (stored vs returning: same; behind lenses: same; stranger: not), run with
   every AND gate verified. **Across node1 and node2** over WireGuard (each
   key and share on its own server):
   - the DKG took 2.4 s;
   - with 2 fingers, returning / lenses / stranger came out same / same /
     not in about 33 s, with 9.5 MB per operator;
   - with 4 fingers, about 2 minutes, 77 M ANDs and 31 MB per operator.

   **Enrolment on chain** (node1, local stand, 4 fingers): each operator
   reads the registry itself, matches the new record
   against every enrolled one, and only if none matches signs the
   registry's enrolment. The registry accepts it at 2 of 3 committee
   signatures:
   - stored: enrolled;
   - returning: refused;
   - behind lenses: refused;
   - stranger: enrolled, with 2 in the registry.

   **Speed:** verification was 97% of a job. With packed triples, word-level
   openings, a cache-friendly shuffle and optimised crypto builds, a
   4-finger comparison on node1 went from 59–60 s to 10–12 s.

   **Records on the nodes** (section 3): the chain holds only the
   registry. Each operator has its own record store and syncs missing
   records, checked against their commitments. Each record was uploaded to
   one operator; the others received it in the job, and the outcomes were
   the same as above. A node that lost a record got it back in the next
   job. With a record lost from every node, enrolment stopped.

   **Matching on ring shares** (`sdk/src/mpc/arith.rs`): the iris counts
   and the MCC cylinder scores are dot products on shares over Z/2⁶⁴, at
   two ring elements each with their MACs, and only their signs and counts
   go back to bits. Both layers are checked before anything is opened. With
   4 fingers on node1, a comparison job's traffic went from 31.4 MB to
   10.8 MB per operator, with the same outcomes.

   The AND-gate check's coin is now tossed after its triples exist; tossed
   before, it would have let a cheater flip a gate unseen.

   **Kept ring shares, one-pass screening:**
   - each operator keeps its ring shares of every enrolled template (low
     16 bits, 229 KB per record), tagged by the job that made them;
   - each job authenticates them under a fresh MAC key;
   - a new record is screened against everyone in chunks of 8, and one bit
     is opened, so operators no longer learn which person matched;
   - on node1, a job peaks at about 120 MB per operator and costs about
     3.7 MB per enrolled person per operator.

   **AND gates verified by distributed zero-knowledge proofs**
   (`sdk/src/mpc/dzk.rs`, after Boyle, Gilboa, Ishai and Nof 2019), in
   place of checked triples: about a kilobyte per proof, whatever the
   circuit size. On node1 each enrolled person now costs about 0.95 MB per
   operator, down from 3.7 MB, plus about 1 s of proof CPU.

   Kept shares are now used without MACs (they are only second operands
   of products), bringing each enrolled person to about 0.5 MB per
   operator.

   **Built since:**
   - the two-stage screen: iris screen of shuffled positions in
     concurrent groups, the full comparison for flagged captures and
     audits;
   - revocation, including within an epoch;
   - the station pipeline;
   - operators on different machines: node1 and a laptop, over a chain RPC
     (`chain-serve`) and an upload endpoint (`serve`), with the same
     outcomes as on one machine.

   **Since then:**
   - the committee from the node registry;
   - the hand-over of the key and the kept shares, with the registry's
     committee rotation;
   - **Shellnet**, the public AVM test network: the HUS registry is
     deployed there, and nodes read through its Block Manager and submit
     owner-signed calls, with enrolments and refusals as on the stand.

   Since then: the node registry on Shellnet (stakes in SHELL, operators
   joined through their own wallets), and the forwarder
   (`njd-node forwarder`), the only holder of the registry's owner key,
   which relays a call only if the current committee signed it for the
   current state.

   A hand-over has run on Shellnet: an operator left and one joined
   through the node registry, epoch 2 was drawn, the key and the kept
   shares moved to the new committee, the rotation went through the
   forwarder, and enrolment carried on.

   Still to do: the station app shell, calibration on real scanners, and a
   security review of the MPC code before real biometric data.
7. **NJD storage duty**: storage contract, Merkle proofs of storage,
   erasure coding, gateway.
8. **Enclave attestation**, and larger committees: Shamir-style sharing over
   Galois rings for `n` > 3, since Saber's power-of-two modulus has no
   field to share over.

## Open questions

- Acki Nacki storage price per byte and per month, and whether account
  state has rent.
- A source of public randomness on AN for committee selection.
- Committee size and threshold against MPC traffic: measure at `n` = 7, 16
  and 24.
- Fees and token: SHELL, NACKL or the NJD token, and who funds the early
  subsidy.
- Whether apps may choose a smaller or larger committee for their registry.

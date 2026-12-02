# Fake people and how HUS stops them, with USB scanners

Worldcoin answers fake sign-ups with a closed device: the Orb, a
tamper-resistant camera that signs what it sees, with multispectral sensors,
placed at vetted locations with trained operators. HUS lets people plug USB
scanners into their own phones instead. This document goes through the four
attacks that make that hard and what HUS does about each, then lists what
Worldcoin does that HUS adopts or deliberately doesn't.

## 1. Fake scanners and injected images

**Attack.** The person controls the phone and the USB port. Software can
pretend to be a USB iris scanner and feed in AI-generated irises or
synthetic fingerprints, or stolen images and templates.

**HUS.**

- **Every capture is signed inside the scanner** (`sdk/src/assurance.rs`,
  `capture_statement`): the session's fresh nonce, the slot (which eye or
  finger), the scanner's capture counter and the hash of the image, signed
  with an Ed25519 key generated in the scanner's secure element. The app
  accepts only captures from an approved, unrevoked scanner key, signed for
  this session, with counters that only go up (`ApprovedScanners::verify`).
  An emulator has no approved key. A stolen image or template was never
  signed for this session, so buying them is useless.
- **Only an attested HUS app computes templates.** The phone proves with
  hardware-backed key attestation (Android) or App Attest (iOS) that the
  genuine app is running on an unmodified system. That's why enrolment runs
  on phones and not on PCs, which can't prove this reliably.
- **A usage quota per scanner** limits what a scanner whose keys were
  extracted can do. For each enrolment the scanner gives a usage tag: the
  hash of its BLS signature over (registry, month, k), with k below the
  registry's quota. A BLS signature is unique, so a scanner has exactly
  `quota` tags per registry per month, and operators refuse a tag they've
  seen (`UsageLedger`). An extracted key yields at most `quota` fake people
  per app per month, and only until the key is revoked.
- **Scanner identities never reach the operators.** The app checks scanner
  signatures itself. Operators see only usage tags, which can't be linked
  across apps or months. A person who owns their scanner would otherwise
  carry the same key into every app.

Worldcoin signs on the Orb, which also computes the iris code. HUS signs
in the scanner and computes the code in the attested app. The gap is a
compromised phone that passes attestation; the next step is scanners that
compute and sign the codes themselves (a certification tier).

## 2. Prosthetics and presentation attacks

**Attack.** Consumer scanners often use a single sensor that printed eyes,
patterned contact lenses, silicone fingers or screens can fool.

**HUS.**

- **Pupil light reflex** (`sdk/src/iris/reflex.rs`). The app switches a
  visible light on and off on a random schedule drawn from the session nonce
  (light 0.7–1.5 s, dark 1.2–2 s, at least 12 s in total). The pupil must
  constrict 150–400 ms after each light step, dilate after each dark step,
  and follow the schedule closely (correlation ≥ 0.85). A print or a glass
  eye doesn't react. A patterned lens doesn't stop the real pupil's reflex,
  but its printed pattern doesn't move with it. A recorded video follows
  another schedule. The light can be the phone's screen or torch on the
  *other* eye, because light in one eye constricts both pupils, so any
  scanner that streams frames works. On synthetic pupils: 40 of 40 living
  eyes pass, 40 of 40 regularly pulsing videos fail, 37 of 40 recorded
  reactions to another schedule fail. Retrying needs fresh sessions, which
  the usage quota limits.
- **Near-infrared imaging.** Iris scanners image in near-infrared, where a
  phone or monitor screen shows almost nothing of the picture on it.
- **Approved scanners only.** A scanner model is approved only after
  presentation-attack testing to ISO/IEC 30107-3 (for example iBeta level 2).
  For fingers that means sensors that look below the surface (multispectral
  or capacitive with liveness), not plain optical ones.
- **Six fakes, consistently.** A fake person needs two fake irises and four
  fake fingers that pass every check, and a duplicate attempt must defeat
  both modalities at once.
- **Lens check** (`sdk/src/iris/lens.rs`). The reflex session records the
  eye constricted and dilated. A living iris stretches with the pupil and
  normalizes back to the same code; a printed pattern is fixed to the lens
  and doesn't. On synthetic eyes: living 0.00–0.08, lenses 0.34–0.43,
  threshold 0.30 (to calibrate on real scanners). A suspect or
  inconclusive result sends the enrolment to the full comparison, irises
  and fingers against everyone (`sdk/src/screening.rs`), and so do poor
  iris quality, a weak reflex and random audits drawn by the committee.
- **Lens patterns can be used only once per app.** A mass-produced patterned
  lens produces the same iris code for everyone who wears it, so the second
  enrolment with the same lens model matches the first and is refused.
- **Agent supervision** for high-stakes apps (below).

## 3. No one watching: farms and coercion

**Attack.** At home with a private scanner, one person could enrol many
others for money, or coerce them, with no one watching.

**HUS.**

- **The scanner quota** caps one scanner at `quota` enrolments per app per
  month (`Policy::scanner_quota`, 16 by default). A household needs a few. A
  farm needs many approved scanners, each a purchase and each revocable.
- **Two assurance levels** (`Assurance`, `Policy::min_assurance`):
  - *Self-scan*, the default, is easy to use and private, and nobody sees
    the enrolment.
  - *Agent-supervised*: a trained agent watches the scan and signs each
    enrolment slot. An agent's key is public to operators, so their volume
    and patterns can be monitored, rate-limited and revoked, like
    Worldcoin's Orb operators.

  Each app picks the lowest level it accepts. Votes and airdrops can require
  agents; a social app can accept self-scans.
- **Exception records always need an agent.** A person who lacks an eye or
  a finger, or has unreadable prints, enrols with every part they have and
  the rest declared missing. Only an agent can confirm a part is really
  missing; otherwise someone could enrol twice, once with and once
  "without" their eyes.
- **Holder checks** stop selling and renting a credential (`sdk/src/holder.rs`).
  The phone keeps its owner's template encrypted under a hardware key. Before
  an important action, the app asks for a re-scan of parts chosen at random
  (one iris, or two fingers) and compares them on the phone. A buyer would
  need the seller's body every time. This follows Worldcoin's Face Auth,
  which compares the user with the face captured at the Orb.
- **Reclaiming a slot makes a sold credential worthless.** A seller can
  re-scan at any time, replace the slot's key and kill the buyer's
  credential ([recovery.md](recovery.md)). A cancellation during the waiting
  period needs a fresh scan of the same body, so the buyer can't block it.
- **A coerced person can take their slot back** the same way.

## 4. Fingerprint entropy

**The concern.** Fingerprints carry less distinguishing information than
irises. A single finger can't tell billions of people apart without
collisions.

**HUS.**

- **Irises lead.** Both irises are in every standard record. Each carries
  about 249 degrees of freedom; at the 0.32 distance threshold the binomial
  model of iris codes puts a false match between two eyes near 1 in 250
  million. HUS counts it far more conservatively, as about 1 in 3 million.
- **All evidence is fused into one decision** (`sdk/src/fusion.rs`). Each
  part that agrees adds evidence in proportion to how rarely strangers agree
  that closely, and the parts' evidence adds up because they are independent.
  The total must reach a threshold set by the registry's size: 100 decibans
  for a million people, meaning about 1 refused honest newcomer in 10,000
  enrolments. Both irises matching is far above it. Two chance finger
  matches stay below it.
- **Disagreement never subtracts.** Someone hiding their irises behind lenses
  can make them disagree, so a mismatch must not cancel the fingers that do
  agree. Combining modalities therefore makes the decision stronger, never
  easier to dodge.
- **Registries are per app.** Each enrolment is compared with one app's
  members, not the world's. That means millions of comparisons, not
  billions.
- **For comparison:** India's Aadhaar deduplicated over a billion people
  with ten fingers and two irises. Fusing several biometrics works at that
  scale.
- **The quick rule** (`PersonMatch::is_duplicate`: a strong iris, or an iris
  plus one more part, or three fingers) remains for screening with the cheap
  codes. The fused score is the final decision.

**Measured limit.** The fixed-length fingerprint code used for matching on
shares is a candidate filter. On the hard synthetic second visit, a returning
person's four fingers match 3 or 4 times for most people and twice for some,
while strangers never matched a single finger. So fingers alone catch most
people hiding their irises, not all. The minutiae comparison (MCC) closes
this gap: on the same kind of impressions every genuine pair had at least 10
strong cylinders and no impostor pair more than 2. It now runs on shares
([mpc-matching.md](mpc-matching.md)).

## What Worldcoin does, and what HUS takes

| Worldcoin | HUS |
|---|---|
| Orb's secure element signs iris codes | Scanner's secure element signs each capture; the attested app computes codes; usage tags cap each scanner |
| Multispectral and thermal sensors, 3D | Pupil light reflex, near-infrared imaging, scanners approved after ISO 30107-3 testing, both modalities |
| Vetted Orb operators, telemetry, operator suspensions | Optional agent level with public, revocable agent keys; self-scans capped per scanner instead of tracked |
| Iris codes secret-shared across parties, uniqueness by MPC (open-source `iris-mpc`) | The same idea (`sdk/src/record.rs`); their open-source MPC is a reference for our operator service |
| Personal custody: data kept on the phone | The same: raw images never leave the phone; the template stays there encrypted |
| Face Auth: 1:1 check against the Orb-captured face | Holder check: 1:1 re-scan against the template on the phone |
| Dynamic QR codes against replayed sessions | Fresh committee nonces per enrolment and scanner signatures bound to them |
| One global set, one World ID across apps | Per-app registries; nothing links a person across apps, and only "new to this app" is ever learned |

**What HUS deliberately does not copy:** a central device fleet, one
company's operators, telemetry that ties people to locations, and a single
global identity. Each would make it easier to link a person across apps.

## Still open

- Choosing scanner models and getting them to sign captures in hardware
  (vendor firmware, or our own scanner board).
- Real-world calibration of the reflex thresholds, the iris and finger
  thresholds, and the scanner quota.
- Minutiae comparison of candidates inside the MPC.
- In the MPC, revealing one more bit: "exception record without an agent
  signature", which then gets refused, so that operators enforce the agent
  rule even against a broken app without learning which parts anyone lacks.

Sources: [Worldcoin white paper, the Orb](https://worlddao.gitbook.io/worlddao-white-paper/technical-implementation/the-orb),
[Tools for Humanity: Orb](https://www.toolsforhumanity.com/orb),
[Berkeley MPC: Worldcoin uniqueness check](https://mpc.cs.berkeley.edu/posts/Worldcoin-Uniqueness-Check),
[Iris-code MPC paper (IACR 2024/705)](https://eprint.iacr.org/2024/705),
[Least Authority: personal custody audit](https://leastauthority.com/worldcoin-mpc-circuit-final-audit-report),
[The Block: Worldcoin black-market measures](https://www.theblock.co/post/231433/worldcoin-iris-black-market).

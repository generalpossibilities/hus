# HUS app (Flutter, Android first)

Every HUS verification goes through this app: there is no HUS API or SDK for
integrators. An app that wants "one person, one account" asks the HUS app for
a sign-up proof, then submits that proof to its own registry from its own
wallet.

## What it does now (first slice)

- Makes the person's identity seed on first start: 32 random bytes kept in
  Android Keystore-backed storage. Backups and device transfers exclude
  them (`allowBackup=false`, `res/xml/data_extraction_rules.xml`).
- Derives a separate identity for each registry from that seed. When the
  person isn't enrolled for the asking app, it shows them that registry's
  identity commitment, which the operators enrol; the app only gets
  `not_enrolled`.
- Answers sign-up requests from other apps:
  1. it reads the asking app's registry from a Block Manager built into the
     app, never one named in the request (it only reads; it never sends to
     the chain);
  2. it checks that the registry is bound to the asking app (package name
     and signing certificate, as Android reports them). Any other app gets
     one generic refusal and learns nothing about the person;
  3. it checks that the person is enrolled and hasn't signed up yet;
  4. it makes the membership proof (STARK), bound to the app's signal and
     to the registry's address;
  5. it hands the `registry.signup` body back to the asking app.

The proof, the registry decoding and the commitment all run in Rust
(`libhus_sdk`, `sdk/src/app.rs` and `sdk/src/ffi.rs`). The operators' node
uses the same code.

Not built yet:
- scanning and enrolment from the phone (the commitment is enrolled by the
  operators for now);
- iOS.

It also serves **contracts** used through many apps, such as a coin: any app
may ask, and the person approves the account it names. See
[docs/contracts.md](../docs/contracts.md).

## Asking for a sign-up (Android)

```kotlin
val i = Intent("org.hus.action.SIGNUP")
    .putExtra("registry", "$dappId:$accountId")  // 64 hex digits each
    .putExtra("signal", signalHex)               // 64 hex digits
startActivityForResult(i, REQUEST_HUS)           // not startActivity
```

**`RESULT_OK`** returns two extras:
- `body` (bytes): send it to the registry's `signup` method from the app's
  own wallet;
- `nullifier` (hex): the app's handle for this person in this registry.

**`RESULT_CANCELED`** returns the extra `error`, one of:
- `cancelled`
- `bad_request`
- `not_allowed`: the registry isn't bound to the asking app
- `not_enrolled`
- `already_signed_up`
- `failed`

The signal should commit to the account that is signing up, for example
SHA-256 of the account's public key and a fresh challenge. The proof is
bound to the signal, so a proof seen in transit can't be reused for another
account.

## Which app may ask

An app-bound registry (version 4) is bound at deployment to one Android app: its
package name and the SHA-256 of its signing certificate (as `apksigner
verify --print-certs` shows it). The binding never changes. HUS checks the
asking app against it before anything else. This stops two attacks:
- **Theft:** another app taking a person's one sign-up to NotJustDex for an
  account it controls.
- **Linking:** another app collecting a person's nullifiers from several
  registries to link them.

The nullifier scope is derived from the registry's address. A copy of a
registry bound to another app therefore can't produce sign-ups that the
original accepts.

An app also can't deploy a registry of its own to find out where a person is
enrolled. The phone has a different identity commitment for every registry
address, so commitments copied from other registries never match
(docs/security.md, 3.4).

## Placeholders to settle before real users

- `applicationId` `org.hus.placeholder.hus_app` and the action name
  `org.hus.action.SIGNUP`: the real id, and the release key that signs it,
  are not chosen yet. CI builds debug APKs only.
- Android App Links, or an equivalent, so that only the real HUS app is
  offered requests.
- Registries on Shellnet are still version 2, with no binding, and HUS
  refuses them. They need redeploying as version 4, bound to the real
  NotJustDex app id and release certificate.
- The Block Manager sees the phone's IP address when the app reads a
  registry. Mainnet needs a way around that.

## Development

```sh
cargo build -p hus-sdk --lib                        # host library for tests
cd app && flutter pub get && flutter analyze
HUS_SDK_LIB=$PWD/../target/debug/libhus_sdk.so flutter test
```

The native tests run against `test/fixtures/registry_v4*.state`, which the
SDK's tests write and check.

For a device build, run `scripts/android-build.sh`, copy
`target/android-libs/*` into `android/app/src/main/jniLibs/`, then
`flutter build apk`. CI does the same and uploads `hus-app-debug-apk`.

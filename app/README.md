# HUS app (Flutter, Android first)

Every HUS verification goes through this app: there is no HUS API or SDK for
integrators. An app that wants "one person, one account" asks the HUS app for
a sign-up proof, then submits that proof to its own registry from its own
wallet.

## What it does now (first slice)

- Makes the person's identity seed on first start: 32 random bytes kept in
  Android Keystore-backed storage. Backups and device transfers exclude
  them (`allowBackup=false`, `res/xml/data_extraction_rules.xml`).
- Shows the identity commitment, which the operators enrol.
- Answers sign-up requests from other apps:
  1. it reads the asking app's registry from a Block Manager (it only reads;
     it never sends to the chain);
  2. it checks that the person is enrolled and hasn't signed up yet;
  3. it makes the membership proof (STARK) bound to the app's signal;
  4. it hands the `registry.signup` body back to the asking app.

The proof, the registry decoding and the commitment all run in Rust
(`libhus_sdk`, `sdk/src/app.rs` and `sdk/src/ffi.rs`). The operators' node
uses the same code.

Not built yet:
- scanning and enrolment from the phone (the commitment is enrolled by the
  operators for now);
- iOS.

## Asking for a sign-up (Android)

```kotlin
val i = Intent("org.hus.action.SIGNUP")
    .putExtra("registry", "$dappId:$accountId")  // 64 hex digits each
    .putExtra("signal", signalHex)               // 64 hex digits
    // .putExtra("reader", "https://…")          // optional; default Shellnet
startActivityForResult(i, REQUEST_HUS)
```

**`RESULT_OK`** returns two extras:
- `body` (bytes): send it to the registry's `signup` method from the app's
  own wallet;
- `nullifier` (hex): the app's handle for this person in this registry.

**`RESULT_CANCELED`** returns the extra `error`, one of:
- `cancelled`
- `bad_request`
- `not_enrolled`
- `already_signed_up`
- `failed`

The signal should commit to the account that is signing up, for example
SHA-256 of the account's public key and a fresh challenge. The proof is
bound to the signal, so a proof seen in transit can't be reused for another
account. The asking app chooses the signal, though; see the first
placeholder below.

## Placeholders to settle before real users

- **Which app may ask for which registry.** Right now any installed app
  can ask for any registry, with a signal it chooses. That allows two
  attacks:
  - **Theft:** an app can take a person's one sign-up to NotJustDex for an
    account it controls.
  - **Linking:** an app can collect a person's nullifiers from several
    registries and link them.

  The fix is to bind each registry to the app allowed to ask for it, by its
  package name and signing-certificate digest, published where the HUS app
  can read it (for example the registry's init data). HUS then refuses
  every other caller. That is a contract-format decision. Requests must
  already come through `startActivityForResult`, so the caller is known.
- `applicationId` `org.hus.placeholder.hus_app` and the action name
  `org.hus.action.SIGNUP`: the real id, and the release key that signs it,
  are not chosen yet. CI builds debug APKs only.
- Android App Links, so that only the real HUS app can answer requests
  (this stops apps posing as HUS, not the attacks above).
- The Block Manager sees the phone's IP address when the app reads a
  registry. Mainnet needs a way around that.

## Development

```sh
cargo build -p hus-sdk --lib                        # host library for tests
cd app && flutter pub get && flutter analyze
HUS_SDK_LIB=$PWD/../target/debug/libhus_sdk.so flutter test
```

The native tests run against `test/fixtures/shellnet_registry.boc`, a
snapshot of the live Shellnet registry.

For a device build, run `scripts/android-build.sh`, copy
`target/android-libs/*` into `android/app/src/main/jniLibs/`, then
`flutter build apk`. CI does the same and uploads `hus-app-debug-apk`.

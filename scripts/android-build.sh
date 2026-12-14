#!/usr/bin/env bash
# Build libhus_sdk.so (with the model runtime) for Android on this machine,
# the same way CI's "Android library" job does; CI uploads the result as the
# libhus_sdk-android artifact, so a local build is optional.
#
#   scripts/android-build.sh        # → target/android-libs/<abi>/libhus_sdk.so
#
# Needs: rustup targets aarch64-linux-android armv7-linux-androideabi
# x86_64-linux-android, `cargo install cargo-ndk --version 3.5.4 --locked`,
# and ANDROID_NDK_HOME pointing at an Android NDK.
#
# The app loads it with dart:ffi / System.loadLibrary("hus_sdk"); the C API is
# in sdk/src/ffi.rs.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${ANDROID_NDK_HOME:?set ANDROID_NDK_HOME to an Android NDK}"

CARGO_PROFILE_RELEASE_STRIP=true CARGO_PROFILE_RELEASE_LTO=thin \
  cargo ndk --platform 24 -t arm64-v8a -t armeabi-v7a -t x86_64 -o target/android-libs \
  build --release -p hus-sdk --features ml --lib
find target/android-libs -name libhus_sdk.so -exec ls -l {} \;

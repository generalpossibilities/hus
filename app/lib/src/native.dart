// Bindings to libhus_sdk (sdk/src/ffi.rs): the identity commitment, the
// registry reads and the sign-up proof all run in Rust, the same code the
// operators' node uses.
//
// The library's last-error string is per thread, so each call reads it
// straight after the native call fails, on the same thread.
import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

class HusNativeException implements Exception {
  final String message;
  HusNativeException(this.message);
  @override
  String toString() => 'HusNativeException: $message';
}

/// Where a person stands in one registry (`hus_sdk::app::Status`).
class RegistryStatus {
  final Uint8List scope;
  final bool enrolled;
  final Uint8List nullifier;

  /// The signal this person's nullifier signed up with, or null.
  final Uint8List? signedUpWith;

  RegistryStatus({
    required this.scope,
    required this.enrolled,
    required this.nullifier,
    required this.signedUpWith,
  });

  bool get signedUp => signedUpWith != null;
}

enum SignupOutcome { ok, notEnrolled, alreadySignedUp }

class SignupResult {
  final SignupOutcome outcome;

  /// The `registry.signup` body, when [outcome] is [SignupOutcome.ok].
  final Uint8List? body;

  SignupResult(this.outcome, [this.body]);
}

typedef _CommitmentC = Int32 Function(Pointer<Uint8>, Pointer<Uint8>);
typedef _CommitmentD = int Function(Pointer<Uint8>, Pointer<Uint8>);
typedef _AccountDataC = Int32 Function(
    Pointer<Uint8>, Size, Pointer<Pointer<Uint8>>, Pointer<Size>);
typedef _AccountDataD = int Function(
    Pointer<Uint8>, int, Pointer<Pointer<Uint8>>, Pointer<Size>);
typedef _StatusC = Int32 Function(
    Pointer<Uint8>, Pointer<Uint8>, Size, Pointer<Uint8>);
typedef _StatusD = int Function(
    Pointer<Uint8>, Pointer<Uint8>, int, Pointer<Uint8>);
typedef _SignupC = Int32 Function(Pointer<Uint8>, Pointer<Uint8>, Size,
    Pointer<Uint8>, Pointer<Uint8>, Pointer<Pointer<Uint8>>, Pointer<Size>);
typedef _SignupD = int Function(Pointer<Uint8>, Pointer<Uint8>, int,
    Pointer<Uint8>, Pointer<Uint8>, Pointer<Pointer<Uint8>>, Pointer<Size>);
typedef _LandedC = Int32 Function(
    Pointer<Uint8>, Size, Pointer<Uint8>, Pointer<Uint8>);
typedef _LandedD = int Function(
    Pointer<Uint8>, int, Pointer<Uint8>, Pointer<Uint8>);
typedef _FreeC = Void Function(Pointer<Void>);
typedef _FreeD = void Function(Pointer<Void>);
typedef _LastErrorC = Pointer<Utf8> Function();

const int _statusLen = 98;

class HusNative {
  final _CommitmentD _commitment;
  final _AccountDataD _accountData;
  final _StatusD _status;
  final _SignupD _signup;
  final _LandedD _landed;
  final _FreeD _free;
  final Pointer<Utf8> Function() _lastError;

  HusNative(DynamicLibrary lib)
      : _commitment = lib.lookupFunction<_CommitmentC, _CommitmentD>(
            'hus_identity_commitment'),
        _accountData = lib.lookupFunction<_AccountDataC, _AccountDataD>(
            'hus_account_data'),
        _status = lib.lookupFunction<_StatusC, _StatusD>('hus_app_status'),
        _signup = lib.lookupFunction<_SignupC, _SignupD>('hus_app_signup'),
        _landed =
            lib.lookupFunction<_LandedC, _LandedD>('hus_signup_landed'),
        _free = lib.lookupFunction<_FreeC, _FreeD>('hus_free_buffer'),
        _lastError = lib.lookupFunction<_LastErrorC, _LastErrorC>(
            'hus_last_error');

  /// The app's bundled library, or `HUS_SDK_LIB` (tests on a desktop).
  factory HusNative.open() {
    final override = Platform.environment['HUS_SDK_LIB'];
    return HusNative(DynamicLibrary.open(override ?? 'libhus_sdk.so'));
  }

  String _error() => _lastError().toDartString();

  /// The identity commitment the registry enrols for this seed.
  Uint8List identityCommitment(Uint8List seed) {
    _need(seed, 32, 'seed');
    return using((arena) {
      final s = _in(arena, seed);
      final out = arena<Uint8>(32);
      if (_commitment(s, out) != 0) throw HusNativeException(_error());
      return Uint8List.fromList(out.asTypedList(32));
    });
  }

  /// A Block Manager account payload (`boc`, base64-decoded) → the
  /// contract's data.
  Uint8List accountData(Uint8List payload) {
    return using((arena) {
      final p = _in(arena, payload);
      final outData = arena<Pointer<Uint8>>();
      final outLen = arena<Size>();
      if (_accountData(p, payload.length, outData, outLen) != 0) {
        throw HusNativeException(_error());
      }
      return _take(outData.value, outLen.value);
    });
  }

  RegistryStatus status(Uint8List seed, Uint8List state) {
    _need(seed, 32, 'seed');
    return using((arena) {
      final out = arena<Uint8>(_statusLen);
      if (_status(_in(arena, seed), _in(arena, state), state.length, out) !=
          0) {
        throw HusNativeException(_error());
      }
      final b = Uint8List.fromList(out.asTypedList(_statusLen));
      return RegistryStatus(
        scope: b.sublist(0, 32),
        enrolled: b[32] == 1,
        nullifier: b.sublist(33, 65),
        signedUpWith: b[65] == 1 ? b.sublist(66, 98) : null,
      );
    });
  }

  /// The sign-up body binding this person to [signal]. [entropy] is 32
  /// fresh random bytes. Takes about a second on a phone: call it off the
  /// UI isolate.
  SignupResult signup(Uint8List seed, Uint8List state, Uint8List signal,
      Uint8List entropy) {
    _need(seed, 32, 'seed');
    _need(signal, 32, 'signal');
    _need(entropy, 32, 'entropy');
    return using((arena) {
      final outBody = arena<Pointer<Uint8>>();
      final outLen = arena<Size>();
      final r = _signup(_in(arena, seed), _in(arena, state), state.length,
          _in(arena, signal), _in(arena, entropy), outBody, outLen);
      switch (r) {
        case 0:
          return SignupResult(
              SignupOutcome.ok, _take(outBody.value, outLen.value));
        case 1:
          return SignupResult(SignupOutcome.notEnrolled);
        case 2:
          return SignupResult(SignupOutcome.alreadySignedUp);
        default:
          throw HusNativeException(_error());
      }
    });
  }

  /// Whether the registry's log holds the sign-up (nullifier, signal).
  bool landed(Uint8List state, Uint8List nullifier, Uint8List signal) {
    _need(nullifier, 32, 'nullifier');
    _need(signal, 32, 'signal');
    return using((arena) {
      final r = _landed(_in(arena, state), state.length,
          _in(arena, nullifier), _in(arena, signal));
      if (r < 0) throw HusNativeException(_error());
      return r == 1;
    });
  }

  static void _need(Uint8List b, int n, String what) {
    if (b.length != n) {
      throw ArgumentError('$what must be $n bytes, got ${b.length}');
    }
  }

  static Pointer<Uint8> _in(Arena arena, Uint8List b) {
    final p = arena<Uint8>(b.isEmpty ? 1 : b.length);
    p.asTypedList(b.length).setAll(0, b);
    return p;
  }

  /// Copies a library buffer out and frees it.
  Uint8List _take(Pointer<Uint8> p, int len) {
    try {
      return Uint8List.fromList(p.asTypedList(len));
    } finally {
      _free(p.cast());
    }
  }
}

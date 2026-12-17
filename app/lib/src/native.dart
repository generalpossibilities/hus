// Bindings to libhus_sdk (sdk/src/ffi.rs): the identity commitment, the
// registry reads and the sign-up proof all run in Rust, the same code the
// operators' node uses.
//
// The library's last-error string is per thread, so each call reads it
// straight after the native call fails, on the same thread.
import 'dart:convert';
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

/// Whom a registry serves (`hus_sdk::app::Info`).
class RegistryInfo {
  /// The contract the registry is bound to (64 bytes), or null when it is
  /// bound to an app.
  final Uint8List? consumer;

  /// When an approved change of the registry's code can happen, or null.
  final DateTime? upgradeAt;
  RegistryInfo(this.consumer, this.upgradeAt);
}

/// Where a person's one place in a contract-bound registry is.
enum LinkState { none, thisAccount, anotherAccount }

/// A person's standing in a contract-bound registry, for their eyes only.
class LinkStatus {
  final bool enrolled;
  final LinkState link;
  final Uint8List nullifier;
  LinkStatus(this.enrolled, this.link, this.nullifier);
}

enum SignupOutcome { ok, notEnrolled, alreadySignedUp, wrongApp }

class SignupResult {
  final SignupOutcome outcome;

  /// The `registry.signup` body, when [outcome] is [SignupOutcome.ok].
  final Uint8List? body;

  SignupResult(this.outcome, [this.body]);
}

typedef _CommitmentC =
    Int32 Function(Pointer<Uint8>, Pointer<Uint8>, Pointer<Uint8>);
typedef _CommitmentD =
    int Function(Pointer<Uint8>, Pointer<Uint8>, Pointer<Uint8>);
typedef _AccountDataC =
    Int32 Function(
      Pointer<Uint8>,
      Size,
      Pointer<Pointer<Uint8>>,
      Pointer<Size>,
    );
typedef _AccountDataD =
    int Function(Pointer<Uint8>, int, Pointer<Pointer<Uint8>>, Pointer<Size>);
typedef _CallerC =
    Int32 Function(
      Pointer<Uint8>,
      Size,
      Pointer<Uint8>,
      Size,
      Pointer<Uint8>,
      Size,
    );
typedef _CallerD =
    int Function(Pointer<Uint8>, int, Pointer<Uint8>, int, Pointer<Uint8>, int);
typedef _StatusC =
    Int32 Function(
      Pointer<Uint8>,
      Pointer<Uint8>,
      Size,
      Pointer<Uint8>,
      Pointer<Uint8>,
    );
typedef _StatusD =
    int Function(
      Pointer<Uint8>,
      Pointer<Uint8>,
      int,
      Pointer<Uint8>,
      Pointer<Uint8>,
    );
typedef _SignupC =
    Int32 Function(
      Pointer<Uint8>, // seed
      Pointer<Uint8>,
      Size, // state
      Pointer<Uint8>, // registry address
      Pointer<Uint8>,
      Size, // caller package
      Pointer<Uint8>,
      Size, // caller certificate digests
      Pointer<Uint8>, // signal
      Pointer<Uint8>, // entropy
      Pointer<Pointer<Uint8>>,
      Pointer<Size>,
    );
typedef _SignupD =
    int Function(
      Pointer<Uint8>,
      Pointer<Uint8>,
      int,
      Pointer<Uint8>,
      Pointer<Uint8>,
      int,
      Pointer<Uint8>,
      int,
      Pointer<Uint8>,
      Pointer<Uint8>,
      Pointer<Pointer<Uint8>>,
      Pointer<Size>,
    );
typedef _InfoC = Int32 Function(Pointer<Uint8>, Size, Pointer<Uint8>);
typedef _InfoD = int Function(Pointer<Uint8>, int, Pointer<Uint8>);
typedef _LinkStatusC =
    Int32 Function(
      Pointer<Uint8>, // seed
      Pointer<Uint8>,
      Size, // state
      Pointer<Uint8>, // registry address
      Pointer<Uint8>, // account
      Pointer<Uint8>,
    );
typedef _LinkStatusD =
    int Function(
      Pointer<Uint8>,
      Pointer<Uint8>,
      int,
      Pointer<Uint8>,
      Pointer<Uint8>,
      Pointer<Uint8>,
    );
typedef _LinkC =
    Int32 Function(
      Pointer<Uint8>, // seed
      Pointer<Uint8>,
      Size, // state
      Pointer<Uint8>, // registry address
      Pointer<Uint8>, // account
      Pointer<Uint8>, // entropy
      Pointer<Pointer<Uint8>>,
      Pointer<Size>,
    );
typedef _LinkD =
    int Function(
      Pointer<Uint8>,
      Pointer<Uint8>,
      int,
      Pointer<Uint8>,
      Pointer<Uint8>,
      Pointer<Uint8>,
      Pointer<Pointer<Uint8>>,
      Pointer<Size>,
    );
typedef _LandedC =
    Int32 Function(Pointer<Uint8>, Size, Pointer<Uint8>, Pointer<Uint8>);
typedef _LandedD =
    int Function(Pointer<Uint8>, int, Pointer<Uint8>, Pointer<Uint8>);
typedef _FreeC = Void Function(Pointer<Void>);
typedef _FreeD = void Function(Pointer<Void>);
typedef _LastErrorC = Pointer<Utf8> Function();

const int _statusLen = 98;
const int _infoLen = 69;
const int _linkStatusLen = 34;

class HusNative {
  final _CommitmentD _commitment;
  final _AccountDataD _accountData;
  final _CallerD _caller;
  final _StatusD _status;
  final _SignupD _signup;
  final _InfoD _info;
  final _LinkStatusD _linkStatus;
  final _LinkD _link;
  final _LandedD _landed;
  final _FreeD _free;
  final Pointer<Utf8> Function() _lastError;

  HusNative(DynamicLibrary lib)
    : _commitment = lib.lookupFunction<_CommitmentC, _CommitmentD>(
        'hus_identity_commitment',
      ),
      _accountData = lib.lookupFunction<_AccountDataC, _AccountDataD>(
        'hus_account_data',
      ),
      _caller = lib.lookupFunction<_CallerC, _CallerD>(
        'hus_app_caller_allowed',
      ),
      _status = lib.lookupFunction<_StatusC, _StatusD>('hus_app_status'),
      _signup = lib.lookupFunction<_SignupC, _SignupD>('hus_app_signup'),
      _info = lib.lookupFunction<_InfoC, _InfoD>('hus_registry_info'),
      _linkStatus = lib.lookupFunction<_LinkStatusC, _LinkStatusD>(
        'hus_app_link_status',
      ),
      _link = lib.lookupFunction<_LinkC, _LinkD>('hus_app_link'),
      _landed = lib.lookupFunction<_LandedC, _LandedD>('hus_signup_landed'),
      _free = lib.lookupFunction<_FreeC, _FreeD>('hus_free_buffer'),
      _lastError = lib.lookupFunction<_LastErrorC, _LastErrorC>(
        'hus_last_error',
      );

  /// The app's bundled library, or `HUS_SDK_LIB` (tests on a desktop).
  factory HusNative.open() {
    final override = Platform.environment['HUS_SDK_LIB'];
    return HusNative(DynamicLibrary.open(override ?? 'libhus_sdk.so'));
  }

  String _error() => _lastError().toDartString();

  /// The identity commitment this person enrols in the registry at [address]
  /// (dapp id ‖ account id, 64 bytes). It is different in every registry, so
  /// the chain never shows one person in two of them.
  Uint8List identityCommitment(Uint8List seed, Uint8List address) {
    _need(seed, 32, 'seed');
    _need(address, 64, 'address');
    return using((arena) {
      final s = _in(arena, seed);
      final out = arena<Uint8>(32);
      if (_commitment(s, _in(arena, address), out) != 0) {
        throw HusNativeException(_error());
      }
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

  /// Whether the app [package], signed with any of [certs] (SHA-256 of
  /// each certificate), is the app the registry is bound to. Check it
  /// before anything else.
  bool callerAllowed(Uint8List state, String package, List<Uint8List> certs) {
    final name = Uint8List.fromList(utf8.encode(package));
    final flat = _flat(certs);
    return using((arena) {
      final r = _caller(
        _in(arena, state),
        state.length,
        _in(arena, name),
        name.length,
        _in(arena, flat),
        certs.length,
      );
      if (r < 0) throw HusNativeException(_error());
      return r == 1;
    });
  }

  /// Where this person stands in the registry at [address] (dapp id ‖
  /// account id, 64 bytes).
  RegistryStatus status(Uint8List seed, Uint8List state, Uint8List address) {
    _need(seed, 32, 'seed');
    _need(address, 64, 'address');
    return using((arena) {
      final out = arena<Uint8>(_statusLen);
      if (_status(
            _in(arena, seed),
            _in(arena, state),
            state.length,
            _in(arena, address),
            out,
          ) !=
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

  /// The sign-up body binding this person to [signal], for the registry at
  /// [address], if the caller ([package], [certs]) is its app. [entropy] is
  /// 32 fresh random bytes. Takes about a second on a phone: call it off the
  /// UI isolate.
  SignupResult signup(
    Uint8List seed,
    Uint8List state,
    Uint8List address,
    String package,
    List<Uint8List> certs,
    Uint8List signal,
    Uint8List entropy,
  ) {
    _need(seed, 32, 'seed');
    _need(address, 64, 'address');
    _need(signal, 32, 'signal');
    _need(entropy, 32, 'entropy');
    final name = Uint8List.fromList(utf8.encode(package));
    final flat = _flat(certs);
    return using((arena) {
      final outBody = arena<Pointer<Uint8>>();
      final outLen = arena<Size>();
      final r = _signup(
        _in(arena, seed),
        _in(arena, state),
        state.length,
        _in(arena, address),
        _in(arena, name),
        name.length,
        _in(arena, flat),
        certs.length,
        _in(arena, signal),
        _in(arena, entropy),
        outBody,
        outLen,
      );
      return _result(r, outBody, outLen);
    });
  }

  SignupResult _result(
    int r,
    Pointer<Pointer<Uint8>> outBody,
    Pointer<Size> outLen,
  ) {
    switch (r) {
      case 0:
        return SignupResult(
          SignupOutcome.ok,
          _take(outBody.value, outLen.value),
        );
      case 1:
        return SignupResult(SignupOutcome.notEnrolled);
      case 2:
        return SignupResult(SignupOutcome.alreadySignedUp);
      case 3:
        return SignupResult(SignupOutcome.wrongApp);
      default:
        throw HusNativeException(_error());
    }
  }

  /// Whom the registry serves. Throws for a contract-bound registry that has
  /// no contract yet.
  RegistryInfo info(Uint8List state) {
    return using((arena) {
      final out = arena<Uint8>(_infoLen);
      if (_info(_in(arena, state), state.length, out) != 0) {
        throw HusNativeException(_error());
      }
      final b = Uint8List.fromList(out.asTypedList(_infoLen));
      final at = ByteData.sublistView(b).getUint32(65, Endian.little);
      return RegistryInfo(
        b[0] == 1 ? b.sublist(1, 65) : null,
        at == 0 ? null : DateTime.fromMillisecondsSinceEpoch(at * 1000),
      );
    });
  }

  /// Where this person stands in the contract-bound registry at [address],
  /// seen from [account] (64 bytes each).
  LinkStatus linkStatus(
    Uint8List seed,
    Uint8List state,
    Uint8List address,
    Uint8List account,
  ) {
    _need(seed, 32, 'seed');
    _need(address, 64, 'address');
    _need(account, 64, 'account');
    return using((arena) {
      final out = arena<Uint8>(_linkStatusLen);
      if (_linkStatus(
            _in(arena, seed),
            _in(arena, state),
            state.length,
            _in(arena, address),
            _in(arena, account),
            out,
          ) !=
          0) {
        throw HusNativeException(_error());
      }
      final b = Uint8List.fromList(out.asTypedList(_linkStatusLen));
      return LinkStatus(b[0] == 1, LinkState.values[b[1]], b.sublist(2));
    });
  }

  /// The sign-up body that puts this person on [account] in the
  /// contract-bound registry at [address]: their first link, a renewal, or a
  /// move. Only after the person approved the account. As slow as [signup].
  SignupResult link(
    Uint8List seed,
    Uint8List state,
    Uint8List address,
    Uint8List account,
    Uint8List entropy,
  ) {
    _need(seed, 32, 'seed');
    _need(address, 64, 'address');
    _need(account, 64, 'account');
    _need(entropy, 32, 'entropy');
    return using((arena) {
      final outBody = arena<Pointer<Uint8>>();
      final outLen = arena<Size>();
      final r = _link(
        _in(arena, seed),
        _in(arena, state),
        state.length,
        _in(arena, address),
        _in(arena, account),
        _in(arena, entropy),
        outBody,
        outLen,
      );
      return _result(r, outBody, outLen);
    });
  }

  /// Whether the registry's log holds the sign-up (nullifier, signal).
  bool landed(Uint8List state, Uint8List nullifier, Uint8List signal) {
    _need(nullifier, 32, 'nullifier');
    _need(signal, 32, 'signal');
    return using((arena) {
      final r = _landed(
        _in(arena, state),
        state.length,
        _in(arena, nullifier),
        _in(arena, signal),
      );
      if (r < 0) throw HusNativeException(_error());
      return r == 1;
    });
  }

  static void _need(Uint8List b, int n, String what) {
    if (b.length != n) {
      throw ArgumentError('$what must be $n bytes, got ${b.length}');
    }
  }

  static Uint8List _flat(List<Uint8List> certs) {
    final out = Uint8List(32 * certs.length);
    for (var i = 0; i < certs.length; i++) {
      _need(certs[i], 32, 'certificate digest');
      out.setAll(32 * i, certs[i]);
    }
    return out;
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

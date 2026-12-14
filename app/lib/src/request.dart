// A sign-up request from another app.
//
// On Android the app starts the HUS app with startActivityForResult and an
// Intent:
//   action  org.hus.action.SIGNUP   (placeholder namespace, see README)
//   extras  registry  "dapp_id:account_id", 64 hex digits each
//           signal    64 hex digits: what the sign-up is bound to, usually a
//                     hash of the app's account key and its challenge
// and gets back, with RESULT_OK, the extras `body` (the registry.signup
// body, bytes) and `nullifier` (hex); or RESULT_CANCELED with `error`.
//
// The registry must be bound to the asking app (its package and signing
// certificate, as Android reports them); HUS refuses any other app before
// it reads anything about the person. The app submits the body from its own
// wallet.
import 'dart:typed_data';

import 'hex.dart';

const String shellnetReader = 'https://shellnet.ackinacki.org';

/// The Block Manager HUS reads registries from. Fixed at build time, never
/// taken from a request: a reader chosen by the asking app could show HUS a
/// registry bound to that app. (`--dart-define=HUS_READER=...` for a test
/// network.)
const String readerUrl = String.fromEnvironment(
  'HUS_READER',
  defaultValue: shellnetReader,
);

class SignupRequest {
  final String dappId;
  final String accountId;
  final Uint8List signal;

  /// The asking app's package, as Android reports it.
  final String caller;

  /// SHA-256 of each certificate in the asking app's signing lineage, as
  /// Android reports them.
  final List<Uint8List> callerCerts;

  SignupRequest._(
    this.dappId,
    this.accountId,
    this.signal,
    this.caller,
    this.callerCerts,
  );

  String get registry => '$dappId:$accountId';

  /// The registry's address: dapp id ‖ account id (64 bytes).
  Uint8List get address => hexDecode(dappId + accountId);

  /// Validates the request; throws [FormatException] on anything off.
  factory SignupRequest.parse(Map<Object?, Object?> extras) {
    final registry = extras['registry'];
    final signal = extras['signal'];
    if (registry is! String || signal is! String) {
      throw const FormatException('registry and signal are required');
    }
    final parts = registry.toLowerCase().split(':');
    if (parts.length != 2 || !parts.every(_isHex32)) {
      throw const FormatException(
        'registry must be dapp_id:account_id, 64 hex digits each',
      );
    }
    if (!_isHex32(signal.toLowerCase())) {
      throw const FormatException('signal must be 64 hex digits');
    }
    // Android names the caller only for startActivityForResult; without it
    // there is no one to hand the result to, and nothing to check.
    final caller = extras['caller'];
    if (caller is! String || caller.isEmpty) {
      throw const FormatException(
        'start HUS with startActivityForResult, so it knows who is asking',
      );
    }
    final certs = extras['caller_certs'];
    final callerCerts = <Uint8List>[
      if (certs is List)
        for (final c in certs)
          if (c is Uint8List && c.length == 32) c,
    ];
    return SignupRequest._(
      parts[0],
      parts[1],
      hexDecode(signal.toLowerCase()),
      caller,
      callerCerts,
    );
  }

  static bool _isHex32(String s) =>
      s.length == 64 && RegExp(r'^[0-9a-f]+$').hasMatch(s);
}

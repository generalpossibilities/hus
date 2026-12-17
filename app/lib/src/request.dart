// A sign-up request from another app.
//
// On Android the app starts the HUS app with startActivityForResult and an
// Intent:
//   action  org.hus.action.SIGNUP   (placeholder namespace, see README)
//   extras  registry  "dapp_id:account_id", 64 hex digits each
//           and one of:
//           signal    64 hex digits, for a registry bound to the asking app:
//                     what the sign-up is bound to, usually a hash of the
//                     app's account key and its challenge
//           account   "dapp_id:account_id", for a registry bound to a
//                     contract (a coin, say): the account the person will
//                     use with it
// and gets back, with RESULT_OK, the extras `body` (the registry.signup
// body, bytes) and `nullifier` (hex); or RESULT_CANCELED with `error`.
//
// A registry bound to an app serves only that app (its package and signing
// certificate, as Android reports them); HUS refuses any other app before
// it reads anything about the person. A registry bound to a contract serves
// any app: HUS shows the person the account, and until they approve it the
// app learns nothing but `cancelled`. The app submits the body from its own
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

  /// For a registry bound to the asking app; null when [account] is given.
  final Uint8List? signal;

  /// For a registry bound to a contract: "dapp_id:account_id".
  final String? account;

  /// The asking app's package, as Android reports it.
  final String caller;

  /// SHA-256 of each certificate in the asking app's signing lineage, as
  /// Android reports them.
  final List<Uint8List> callerCerts;

  SignupRequest._(
    this.dappId,
    this.accountId,
    this.signal,
    this.account,
    this.caller,
    this.callerCerts,
  );

  String get registry => '$dappId:$accountId';

  /// The registry's address: dapp id ‖ account id (64 bytes).
  Uint8List get address => hexDecode(dappId + accountId);

  /// The account's address, 64 bytes.
  Uint8List? get accountAddress =>
      account == null ? null : hexDecode(account!.replaceFirst(':', ''));

  /// Validates the request; throws [FormatException] on anything off.
  factory SignupRequest.parse(Map<Object?, Object?> extras) {
    final registry = extras['registry'];
    final signal = extras['signal'];
    final account = extras['account'];
    if (registry is! String) {
      throw const FormatException('registry is required');
    }
    // Exactly one: which kind of registry the app thinks it is asking.
    if ((signal == null) == (account == null)) {
      throw const FormatException('give either a signal or an account');
    }
    final parts = _address(registry, 'registry');
    if (signal != null &&
        (signal is! String || !_isHex32(signal.toLowerCase()))) {
      throw const FormatException('signal must be 64 hex digits');
    }
    if (account != null && account is! String) {
      throw const FormatException('account must be text');
    }
    final to = account == null ? null : _address(account as String, 'account');
    if (to != null && to.every((p) => p == '0' * 64)) {
      throw const FormatException('account is empty');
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
      signal == null ? null : hexDecode((signal as String).toLowerCase()),
      to?.join(':'),
      caller,
      callerCerts,
    );
  }

  static List<String> _address(String s, String what) {
    final parts = s.toLowerCase().split(':');
    if (parts.length != 2 || !parts.every(_isHex32)) {
      throw FormatException(
        '$what must be dapp_id:account_id, 64 hex digits each',
      );
    }
    return parts;
  }

  static bool _isHex32(String s) =>
      s.length == 64 && RegExp(r'^[0-9a-f]+$').hasMatch(s);
}

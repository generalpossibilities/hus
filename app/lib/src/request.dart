// A sign-up request from another app.
//
// On Android the app starts the HUS app with an Intent:
//   action  org.hus.action.SIGNUP   (placeholder namespace, see README)
//   extras  registry  "dapp_id:account_id", 64 hex digits each
//           signal    64 hex digits: what the sign-up is bound to, usually a
//                     hash of the app's account key and its challenge
//           reader    optional Block Manager URL (default: Shellnet)
// and gets back, with RESULT_OK, the extras `body` (the registry.signup
// body, bytes) and `nullifier` (hex); or RESULT_CANCELED with `error`.
// The app submits the body from its own wallet; the proof is bound to the
// signal, so the app can't use it for another account.
import 'dart:typed_data';

import 'hex.dart';

const String shellnetReader = 'https://shellnet.ackinacki.org';

class SignupRequest {
  final String dappId;
  final String accountId;
  final Uint8List signal;
  final Uri reader;

  /// The asking app's package, as Android reports it.
  final String caller;

  SignupRequest._(
      this.dappId, this.accountId, this.signal, this.reader, this.caller);

  String get registry => '$dappId:$accountId';

  /// Validates the Intent extras; throws [FormatException] on anything off.
  factory SignupRequest.parse(Map<Object?, Object?> extras) {
    final registry = extras['registry'];
    final signal = extras['signal'];
    if (registry is! String || signal is! String) {
      throw const FormatException('registry and signal are required');
    }
    final parts = registry.toLowerCase().split(':');
    if (parts.length != 2 || !parts.every(_isHex32)) {
      throw const FormatException(
          'registry must be dapp_id:account_id, 64 hex digits each');
    }
    if (!_isHex32(signal.toLowerCase())) {
      throw const FormatException('signal must be 64 hex digits');
    }
    final readerText = extras['reader'];
    final reader = Uri.parse(readerText is String && readerText.isNotEmpty
        ? readerText
        : shellnetReader);
    // Plain http only for a local test node.
    final local = reader.host == 'localhost' || reader.host == '10.0.2.2';
    if (!(reader.scheme == 'https' || (reader.scheme == 'http' && local)) ||
        reader.host.isEmpty) {
      throw const FormatException('reader must be an https URL');
    }
    // Android names the caller only for startActivityForResult; without it
    // there is no one to hand the result to (and, once registries name the
    // app allowed to ask, nothing to check).
    final caller = extras['caller'];
    if (caller is! String || caller.isEmpty) {
      throw const FormatException(
          'start HUS with startActivityForResult, so it knows who is asking');
    }
    return SignupRequest._(
        parts[0], parts[1], hexDecode(signal), reader, caller);
  }

  static bool _isHex32(String s) =>
      s.length == 64 && RegExp(r'^[0-9a-f]+$').hasMatch(s);
}

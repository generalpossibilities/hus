// The Android side of a request (MainActivity.kt): the Intent that started
// the HUS app, and the result handed back to the app that asked.

import 'package:flutter/services.dart';

import 'hex.dart';

class Caller {
  static const MethodChannel _ch = MethodChannel('org.hus/caller');

  /// The sign-up request's extras, or null when the HUS app was opened
  /// from the launcher.
  static Future<Map<Object?, Object?>?> request() =>
      _ch.invokeMethod<Map<Object?, Object?>>('request');

  /// Hands the sign-up body back and closes.
  static Future<void> succeed(Uint8List body, Uint8List nullifier) =>
      _ch.invokeMethod('finish', {
        'ok': true,
        'body': body,
        'nullifier': hexEncode(nullifier),
      });

  /// Tells the asking app why there's no sign-up and closes. [reason] is one
  /// of: cancelled, bad_request, not_allowed, not_enrolled,
  /// already_signed_up, failed.
  static Future<void> fail(String reason) =>
      _ch.invokeMethod('finish', {'ok': false, 'error': reason});
}

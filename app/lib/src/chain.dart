// Reads a registry account from a Block Manager (`GET /v2/account`). Only
// reads: the app never sends to the chain. The account payload is decoded in
// Rust (HusNative.accountData), as the operators' node decodes it.
import 'dart:convert';
import 'dart:typed_data';

import 'package:http/http.dart' as http;

class ChainException implements Exception {
  final String message;
  ChainException(this.message);
  @override
  String toString() => 'ChainException: $message';
}

class BlockManagerReader {
  final Uri base;
  final http.Client _client;

  BlockManagerReader(this.base, {http.Client? client})
      : _client = client ?? http.Client();

  /// The account's payload (its `boc`, base64-decoded).
  Future<Uint8List> accountPayload(String dappId, String accountId) async {
    final uri = base.replace(
      path: '${base.path.replaceAll(RegExp(r'/+$'), '')}/v2/account',
      queryParameters: {'account_id': accountId, 'dapp_id': dappId},
    );
    final http.Response r;
    try {
      r = await _client.get(uri).timeout(const Duration(seconds: 30));
    } catch (e) {
      throw ChainException('could not reach ${base.host}: $e');
    }
    if (r.statusCode == 404) {
      throw ChainException('no such registry on ${base.host}');
    }
    if (r.statusCode != 200) {
      throw ChainException('${base.host} answered HTTP ${r.statusCode}');
    }
    final Object? v;
    try {
      v = jsonDecode(r.body);
    } on FormatException {
      throw ChainException('${base.host} sent something other than JSON');
    }
    final boc = v is Map ? v['boc'] : null;
    if (boc is! String) throw ChainException('the account has no data');
    try {
      return base64Decode(boc);
    } on FormatException {
      throw ChainException('the account data is not base64');
    }
  }

  void close() => _client.close();
}

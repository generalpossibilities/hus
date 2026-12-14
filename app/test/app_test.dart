import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:hus_app/src/chain.dart';
import 'package:hus_app/src/hex.dart';
import 'package:hus_app/src/identity.dart';
import 'package:hus_app/src/native.dart';
import 'package:hus_app/src/request.dart';

const registryHex =
    '9c1fb6d6371e160baff3690d48242abb916ff4f460c1446b5235e2469479ecc3';
final signalHex = 'ab' * 32;

class MemoryStore implements SecretStore {
  final Map<String, String> values = {};
  @override
  Future<String?> read(String key) async => values[key];
  @override
  Future<void> write(String key, String value) async => values[key] = value;
}

/// `njd-node`'s demo identities: seed = SHA-256 of the label.
Uint8List demoSeed(String name) =>
    Uint8List.fromList(sha256.convert(utf8.encode('demo identity $name')).bytes);

void main() {
  group('SignupRequest', () {
    test('accepts a well-formed request and defaults to Shellnet', () {
      final r = SignupRequest.parse({
        'registry': '$registryHex:$registryHex',
        'signal': signalHex,
        'caller': 'org.example.app',
      });
      expect(r.registry, '$registryHex:$registryHex');
      expect(r.signal, hexDecode(signalHex));
      expect(r.reader.toString(), shellnetReader);
      expect(r.caller, 'org.example.app');
    });

    test('refuses malformed requests', () {
      for (final bad in <Map<Object?, Object?>>[
        {},
        {'registry': registryHex, 'signal': signalHex},
        {'registry': '$registryHex:abc', 'signal': signalHex},
        {'registry': '$registryHex:$registryHex', 'signal': 'zz' * 32},
        {'registry': '$registryHex:$registryHex', 'signal': 'ab'},
        // Not started for a result: no app to answer, and no caller to check.
        {'registry': '$registryHex:$registryHex', 'signal': signalHex},
        {
          'registry': '$registryHex:$registryHex',
          'signal': signalHex,
          'reader': 'http://evil.example',
          'caller': 'org.example.app',
        },
      ]) {
        expect(() => SignupRequest.parse(bad), throwsFormatException,
            reason: '$bad');
      }
    });
  });

  group('BlockManagerReader', () {
    test('asks for the account and decodes its boc', () async {
      late Uri asked;
      final client = MockClient((req) async {
        asked = req.url;
        return http.Response(jsonEncode({'boc': base64Encode([2, 0, 0, 0])}), 200);
      });
      final r = BlockManagerReader(Uri.parse(shellnetReader), client: client);
      expect(await r.accountPayload('aa', 'bb'), [2, 0, 0, 0]);
      expect(asked.path, '/v2/account');
      expect(asked.queryParameters, {'account_id': 'bb', 'dapp_id': 'aa'});
    });

    test('reports HTTP errors and junk', () async {
      for (final resp in [
        http.Response('', 404),
        http.Response('', 500),
        http.Response('not json', 200),
        http.Response(jsonEncode({'nope': 1}), 200),
      ]) {
        final r = BlockManagerReader(Uri.parse(shellnetReader),
            client: MockClient((_) async => resp));
        await expectLater(r.accountPayload('aa', 'bb'),
            throwsA(isA<ChainException>()));
      }
    });
  });

  group('Identity', () {
    test('makes a seed once and keeps it', () async {
      final store = MemoryStore();
      final a = await Identity(store, random: Random(1)).seed();
      final b = await Identity(store, random: Random(2)).seed();
      expect(a.length, 32);
      expect(b, a);
    });
  });

  // The native library: built from sdk/ for the host and named by
  // HUS_SDK_LIB (e.g. target/debug/libhus_sdk.so); skipped without it.
  final lib = Platform.environment['HUS_SDK_LIB'];
  group('HusNative on the live Shellnet registry', () {
    late HusNative native;
    late Uint8List state;
    setUpAll(() {
      native = HusNative.open();
      state = native.accountData(
          File('test/fixtures/shellnet_registry.boc').readAsBytesSync());
    });

    test('reads who is enrolled and who signed up', () {
      final stored = native.status(demoSeed('stored'), state);
      expect(stored.enrolled, isTrue);
      expect(stored.signedUp, isTrue);
      expect(stored.scope[0], 77);
      expect(native.landed(state, stored.nullifier, stored.signedUpWith!), isTrue);
      expect(native.landed(state, stored.nullifier, hexDecode(signalHex)), isFalse);

      final newcomer = native.status(demoSeed('newcomer'), state);
      expect(newcomer.enrolled, isTrue);
      expect(newcomer.signedUp, isFalse);

      final nobody = native.status(demoSeed('nobody'), state);
      expect(nobody.enrolled, isFalse);
    });

    test('makes a sign-up only for an enrolled person who has not signed up', () {
      final entropy = Uint8List(32);
      final signal = hexDecode(signalHex);
      final ok = native.signup(demoSeed('newcomer'), state, signal, entropy);
      expect(ok.outcome, SignupOutcome.ok);
      final body = ok.body!;
      final st = native.status(demoSeed('newcomer'), state);
      // root ‖ scope ‖ nullifier ‖ signal ‖ proof
      expect(body.sublist(32, 64), st.scope);
      expect(body.sublist(64, 96), st.nullifier);
      expect(body.sublist(96, 128), signal);
      // About 61 KB: well inside what an Intent result can carry.
      expect(body.length, inInclusiveRange(50000, 200000));

      expect(native.signup(demoSeed('stored'), state, signal, entropy).outcome,
          SignupOutcome.alreadySignedUp);
      expect(native.signup(demoSeed('nobody'), state, signal, entropy).outcome,
          SignupOutcome.notEnrolled);
    });

    test('refuses an account that is not a registry', () {
      expect(() => native.accountData(Uint8List.fromList([1, 2, 3])),
          throwsA(isA<HusNativeException>()));
      expect(() => native.status(demoSeed('stored'), Uint8List(10)),
          throwsA(isA<HusNativeException>()));
    });
  }, skip: lib == null ? 'set HUS_SDK_LIB to a host build of libhus_sdk' : false);
}

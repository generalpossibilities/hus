import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:hus_app/main.dart';
import 'package:hus_app/src/chain.dart';
import 'package:hus_app/src/hex.dart';
import 'package:hus_app/src/identity.dart';
import 'package:hus_app/src/native.dart';
import 'package:hus_app/src/request.dart';

const registryHex =
    '9c1fb6d6371e160baff3690d48242abb916ff4f460c1446b5235e2469479ecc3';
final signalHex = 'ab' * 32;

// The v4 fixture (sdk/src/app.rs, the_app_fixture_is_current): a registry at
// 0x21…:0x21…, bound to org.example.app with certificate 0xC5…; "stored"
// signed up with signal 0x5A…, "newcomer" enrolled and not signed up.
final fixtureAddress = Uint8List.fromList(List.filled(64, 0x21));
const fixtureApp = 'org.example.app';
final fixtureCert = Uint8List.fromList(List.filled(32, 0xC5));
final otherCert = Uint8List.fromList(List.filled(32, 0x01));

class MemoryStore implements SecretStore {
  final Map<String, String> values = {};
  @override
  Future<String?> read(String key) async => values[key];
  @override
  Future<void> write(String key, String value) async => values[key] = value;
}

/// `njd-node`'s demo identities: seed = SHA-256 of the label.
Uint8List demoSeed(String name) => Uint8List.fromList(
  sha256.convert(utf8.encode('demo identity $name')).bytes,
);

void main() {
  group('SignupRequest', () {
    test(
      'accepts a well-formed request; reads only from the built-in reader',
      () {
        final r = SignupRequest.parse({
          'registry': '$registryHex:$registryHex',
          'signal': signalHex,
          'caller': 'org.example.app',
          'caller_certs': [fixtureCert, Uint8List(5)],
          'reader': 'https://evil.example', // ignored
        });
        expect(r.registry, '$registryHex:$registryHex');
        expect(r.address, hexDecode(registryHex + registryHex));
        expect(r.signal, hexDecode(signalHex));
        expect(r.caller, 'org.example.app');
        expect(r.callerCerts, [
          fixtureCert,
        ], reason: 'malformed digests dropped');
        expect(readerUrl, shellnetReader);
      },
    );

    test('refuses malformed requests', () {
      for (final bad in <Map<Object?, Object?>>[
        {},
        {'registry': registryHex, 'signal': signalHex},
        {'registry': '$registryHex:abc', 'signal': signalHex},
        {'registry': '$registryHex:$registryHex', 'signal': 'zz' * 32},
        {'registry': '$registryHex:$registryHex', 'signal': 'ab'},
        // Neither, both, or a malformed or empty account.
        {'registry': '$registryHex:$registryHex', 'caller': 'a.b'},
        {
          'registry': '$registryHex:$registryHex',
          'signal': signalHex,
          'account': '$registryHex:$registryHex',
          'caller': 'a.b',
        },
        {
          'registry': '$registryHex:$registryHex',
          'account': registryHex,
          'caller': 'a.b',
        },
        {
          'registry': '$registryHex:$registryHex',
          'account': '${'00' * 32}:${'00' * 32}',
          'caller': 'a.b',
        },
        // Not started for a result: no app to answer, and no caller to check.
        {'registry': '$registryHex:$registryHex', 'signal': signalHex},
        {
          'registry': '$registryHex:$registryHex',
          'signal': signalHex,
          'caller': '',
        },
      ]) {
        expect(
          () => SignupRequest.parse(bad),
          throwsFormatException,
          reason: '$bad',
        );
      }
    });
  });

  group('ApproveAccountScreen', () {
    Future<void> show(WidgetTester t, LinkState link, VoidCallback ok) =>
        t.pumpWidget(
          MaterialApp(
            home: ApproveAccountScreen(
              caller: 'org.example.any',
              account: '${'0a' * 32}:${'a1' * 32}',
              contract: 'c0' * 32,
              link: link,
              upgradeAt: DateTime(2027, 2, 3),
              onApprove: ok,
            ),
          ),
        );

    testWidgets('shows the whole account, who asks, and what it does', (
      t,
    ) async {
      var approved = 0;
      await show(t, LinkState.none, () => approved++);
      expect(find.text('a1' * 32), findsOneWidget);
      expect(find.textContaining('org.example.any'), findsOneWidget);
      expect(find.textContaining('only if this is your own'), findsOneWidget);
      expect(find.textContaining('2027-02-03'), findsOneWidget);
      expect(approved, 0, reason: 'nothing happens without a tap');
      await t.tap(find.text('Use this account'));
      expect(approved, 1);
    });

    testWidgets('a move says the other account stops counting', (t) async {
      await show(t, LinkState.anotherAccount, () {});
      expect(find.textContaining('other account stops'), findsOneWidget);
      expect(find.text('Move here'), findsOneWidget);
      await show(t, LinkState.thisAccount, () {});
      expect(find.text('Renew'), findsOneWidget);
    });
  });

  group('BlockManagerReader', () {
    test('asks for the account and decodes its boc', () async {
      late Uri asked;
      final client = MockClient((req) async {
        asked = req.url;
        return http.Response(
          jsonEncode({
            'boc': base64Encode([2, 0, 0, 0]),
          }),
          200,
        );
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
        final r = BlockManagerReader(
          Uri.parse(shellnetReader),
          client: MockClient((_) async => resp),
        );
        await expectLater(
          r.accountPayload('aa', 'bb'),
          throwsA(isA<ChainException>()),
        );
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
  group(
    'HusNative',
    () {
      late HusNative native;
      late Uint8List state;
      setUpAll(() {
        native = HusNative.open();
        state = File('test/fixtures/registry_v4.state').readAsBytesSync();
      });

      test('allows only the app the registry is bound to', () {
        expect(native.callerAllowed(state, fixtureApp, [fixtureCert]), isTrue);
        // Any certificate in the lineage (key rotation).
        expect(
          native.callerAllowed(state, fixtureApp, [otherCert, fixtureCert]),
          isTrue,
        );
        expect(native.callerAllowed(state, fixtureApp, [otherCert]), isFalse);
        expect(native.callerAllowed(state, fixtureApp, []), isFalse);
        expect(
          native.callerAllowed(state, 'org.example.thief', [fixtureCert]),
          isFalse,
        );
      });

      test('reads who is enrolled and who signed up', () {
        final stored = native.status(demoSeed('stored'), state, fixtureAddress);
        expect(stored.enrolled, isTrue);
        expect(stored.signedUpWith, Uint8List.fromList(List.filled(32, 0x5A)));
        expect(
          native.landed(state, stored.nullifier, stored.signedUpWith!),
          isTrue,
        );
        expect(
          native.landed(state, stored.nullifier, hexDecode(signalHex)),
          isFalse,
        );

        final newcomer = native.status(
          demoSeed('newcomer'),
          state,
          fixtureAddress,
        );
        expect(newcomer.enrolled, isTrue);
        expect(newcomer.signedUp, isFalse);

        final nobody = native.status(demoSeed('nobody'), state, fixtureAddress);
        expect(nobody.enrolled, isFalse);
      });

      test('makes a sign-up only for the bound app, for an enrolled person '
          'who has not signed up', () {
        final entropy = Uint8List(32);
        final signal = hexDecode(signalHex);
        SignupResult signup(String who, String app, Uint8List cert) =>
            native.signup(
              demoSeed(who),
              state,
              fixtureAddress,
              app,
              [cert],
              signal,
              entropy,
            );

        final ok = signup('newcomer', fixtureApp, fixtureCert);
        expect(ok.outcome, SignupOutcome.ok);
        final body = ok.body!;
        final st = native.status(demoSeed('newcomer'), state, fixtureAddress);
        // root ‖ scope ‖ nullifier ‖ signal ‖ proof
        expect(body.sublist(32, 64), st.scope);
        expect(body.sublist(64, 96), st.nullifier);
        expect(body.sublist(96, 128), signal);
        // About 61 KB: well inside what an Intent result can carry.
        expect(body.length, inInclusiveRange(50000, 200000));

        expect(
          signup('stored', fixtureApp, fixtureCert).outcome,
          SignupOutcome.alreadySignedUp,
        );
        expect(
          signup('nobody', fixtureApp, fixtureCert).outcome,
          SignupOutcome.notEnrolled,
        );
        // Another app gets the same answer whoever the person is.
        for (final who in ['newcomer', 'stored', 'nobody']) {
          expect(
            signup(who, fixtureApp, otherCert).outcome,
            SignupOutcome.wrongApp,
          );
          expect(
            signup(who, 'org.example.thief', fixtureCert).outcome,
            SignupOutcome.wrongApp,
          );
        }
      });

      test('each registry has its own commitment, so a registry deployed to '
          'probe this phone finds nothing', () {
        final seed = demoSeed('newcomer');
        final probe = Uint8List.fromList(List.filled(64, 0x66));
        expect(
          native.identityCommitment(seed, probe),
          isNot(native.identityCommitment(seed, fixtureAddress)),
        );
        // The fixture's state as another app's registry would copy it: the
        // person is enrolled at the original address only.
        expect(native.status(seed, state, fixtureAddress).enrolled, isTrue);
        final probed = native.status(seed, state, probe);
        final stranger = native.status(demoSeed('nobody'), state, probe);
        expect(probed.enrolled, isFalse);
        expect(probed.enrolled, stranger.enrolled);
        expect(
          native
              .signup(
                seed,
                state,
                probe,
                fixtureApp,
                [fixtureCert],
                hexDecode(signalHex),
                Uint8List(32),
              )
              .outcome,
          SignupOutcome.notEnrolled,
        );
      });

      test('a contract\'s registry takes an account from any app, and never '
          'a plain sign-up', () {
        final coin =
            File('test/fixtures/registry_v4_contract.state').readAsBytesSync();
        expect(native.info(state).consumer, isNull);
        expect(native.info(state).upgradeAt, isNull);
        expect(native.info(coin).consumer, List.filled(64, 0xC0));
        final a = Uint8List.fromList(List.filled(64, 0xA1));
        final b = Uint8List.fromList(List.filled(64, 0xA2));
        LinkStatus at(String who, Uint8List account) =>
            native.linkStatus(demoSeed(who), coin, fixtureAddress, account);
        expect(at('stored', a).link, LinkState.thisAccount);
        expect(at('stored', b).link, LinkState.anotherAccount);
        expect(at('newcomer', a).link, LinkState.none);
        expect(at('nobody', a).enrolled, isFalse);

        final moved = native.link(
          demoSeed('stored'),
          coin,
          fixtureAddress,
          b,
          Uint8List(32),
        );
        expect(moved.outcome, SignupOutcome.ok);
        // root ‖ scope ‖ nullifier ‖ signal ‖ account ‖ number ‖ proof
        expect(moved.body!.sublist(64, 96), at('stored', b).nullifier);
        expect(moved.body!.sublist(128, 192), b);
        expect(moved.body!.sublist(192, 196), [2, 0, 0, 0]);
        expect(
          native
              .link(demoSeed('nobody'), coin, fixtureAddress, a, Uint8List(32))
              .outcome,
          SignupOutcome.notEnrolled,
        );
        // Each kind of registry refuses the other's request.
        expect(
          native
              .link(
                demoSeed('newcomer'),
                state,
                fixtureAddress,
                a,
                Uint8List(32),
              )
              .outcome,
          SignupOutcome.wrongApp,
        );
        expect(native.callerAllowed(coin, fixtureApp, [fixtureCert]), isFalse);
      });

      test('another address is another scope', () {
        final here = native.status(demoSeed('newcomer'), state, fixtureAddress);
        final elsewhere = native.status(
          demoSeed('newcomer'),
          state,
          Uint8List.fromList(List.filled(64, 0x22)),
        );
        expect(elsewhere.scope, isNot(here.scope));
        expect(elsewhere.nullifier, isNot(here.nullifier));
      });

      test('refuses accounts that are not v4 registries', () {
        expect(
          () => native.accountData(Uint8List.fromList([1, 2, 3])),
          throwsA(isA<HusNativeException>()),
        );
        // The Shellnet registry of 4 Dec is version 2: no app binding.
        final v2 = native.accountData(
          File('test/fixtures/shellnet_registry.boc').readAsBytesSync(),
        );
        expect(
          () => native.callerAllowed(v2, fixtureApp, [fixtureCert]),
          throwsA(isA<HusNativeException>()),
        );
        expect(
          () =>
              native.status(demoSeed('stored'), Uint8List(10), fixtureAddress),
          throwsA(isA<HusNativeException>()),
        );
      });
    },
    skip: lib == null ? 'set HUS_SDK_LIB to a host build of libhus_sdk' : false,
  );
}

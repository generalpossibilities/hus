// The person's identity seed: 32 random bytes made on this phone and kept
// only here, in Android Keystore-backed storage. App backups and device
// transfers exclude it (AndroidManifest: allowBackup=false and
// data_extraction_rules.xml), so no cloud provider ever holds it.
//
// Whoever has the seed can sign up as this person; there is no recovery
// that hands it back (HUS never holds a user's secret).
import 'dart:math';
import 'dart:typed_data';

import 'package:flutter_secure_storage/flutter_secure_storage.dart';

import 'hex.dart';

abstract class SecretStore {
  Future<String?> read(String key);
  Future<void> write(String key, String value);
}

class KeystoreSecretStore implements SecretStore {
  final FlutterSecureStorage _s = const FlutterSecureStorage(
    aOptions: AndroidOptions(encryptedSharedPreferences: true),
  );

  @override
  Future<String?> read(String key) => _s.read(key: key);

  @override
  Future<void> write(String key, String value) =>
      _s.write(key: key, value: value);
}

class Identity {
  static const String _key = 'hus.identity.seed.v1';

  final SecretStore _store;
  final Random _random;

  Identity(this._store, {Random? random}) : _random = random ?? Random.secure();

  /// This phone's seed, made on first use.
  Future<Uint8List> seed() async {
    final stored = await _store.read(_key);
    if (stored != null) {
      final s = hexDecode(stored);
      if (s.length == 32) return s;
      throw StateError('the stored identity is damaged');
    }
    final s = Uint8List.fromList(
      List.generate(32, (_) => _random.nextInt(256)),
    );
    await _store.write(_key, hexEncode(s));
    return s;
  }
}

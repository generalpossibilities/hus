import 'dart:typed_data';

String hexEncode(List<int> bytes) =>
    bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();

Uint8List hexDecode(String s) {
  if (s.length.isOdd) throw const FormatException('odd-length hex');
  final out = Uint8List(s.length ~/ 2);
  for (var i = 0; i < out.length; i++) {
    final v = int.tryParse(s.substring(2 * i, 2 * i + 2), radix: 16);
    if (v == null) throw const FormatException('not hex');
    out[i] = v;
  }
  return out;
}

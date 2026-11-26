import 'package:yaml/yaml.dart';

import '../algorithm.dart';

/// What a crypto package on pub.dev is known to provide.
enum LibraryKind { classical, postQuantum, pinning, hashing }

/// A crypto-relevant package resolved in a `pubspec.lock`.
final class CryptoLibrary {
  const CryptoLibrary({
    required this.name,
    required this.version,
    required this.kind,
    required this.direct,
    required this.lockfile,
    this.sha256,
    this.provides = const [],
  });

  final String name;
  final String version;
  final LibraryKind kind;

  /// Listed in the app's own pubspec, not pulled in transitively.
  final bool direct;

  /// Lockfile path relative to the scan root.
  final String lockfile;

  /// Archive hash pub recorded for hosted packages.
  final String? sha256;

  /// Algorithms the package can provide; linked in the CBOM only when the
  /// source scan actually found them.
  final List<Algorithm> provides;

  String get purl => 'pkg:pub/$name@$version';
}

typedef _Known = (LibraryKind, List<Algorithm>);

const _classicalAsym = [
  Algorithms.rsa,
  Algorithms.rsaKey,
  Algorithms.rsaSignature,
  Algorithms.ec,
  Algorithms.ecdsa,
  Algorithms.ecdh,
];

const _knownPackages = <String, _Known>{
  'pointycastle': (
    LibraryKind.classical,
    [
      ..._classicalAsym,
      Algorithms.des,
      Algorithms.rc4,
      Algorithms.md5,
      Algorithms.sha1,
    ],
  ),
  'cryptography': (
    LibraryKind.classical,
    [..._classicalAsym, Algorithms.x25519, Algorithms.ed25519],
  ),
  'cryptography_plus': (
    LibraryKind.classical,
    [..._classicalAsym, Algorithms.x25519, Algorithms.ed25519],
  ),
  'cryptography_flutter': (
    LibraryKind.classical,
    [..._classicalAsym, Algorithms.x25519, Algorithms.ed25519],
  ),
  'cryptography_flutter_plus': (
    LibraryKind.classical,
    [..._classicalAsym, Algorithms.x25519, Algorithms.ed25519],
  ),
  'webcrypto': (LibraryKind.classical, _classicalAsym),
  'encrypt': (LibraryKind.classical, _classicalAsym),
  'fast_rsa': (
    LibraryKind.classical,
    [Algorithms.rsa, Algorithms.rsaKey, Algorithms.rsaSignature],
  ),
  'basic_utils': (LibraryKind.classical, _classicalAsym),
  'dart_jsonwebtoken': (
    LibraryKind.classical,
    [..._classicalAsym, Algorithms.ed25519],
  ),
  'jose': (LibraryKind.classical, [..._classicalAsym, Algorithms.ed25519]),
  'jose_plus': (LibraryKind.classical, [..._classicalAsym, Algorithms.ed25519]),
  'jaguar_jwt': (LibraryKind.classical, _classicalAsym),
  'corsac_jwt': (LibraryKind.classical, _classicalAsym),
  'crypto': (LibraryKind.hashing, [Algorithms.md5, Algorithms.sha1]),
  'http_certificate_pinning': (LibraryKind.pinning, []),
  'ssl_pinning_plugin': (LibraryKind.pinning, []),
  'pqcrypto': (
    LibraryKind.postQuantum,
    [
      Algorithms.mlKem,
      Algorithms.mlKem512,
      Algorithms.mlKem768,
      Algorithms.mlKem1024,
      Algorithms.mlDsa,
      Algorithms.mlDsa44,
      Algorithms.mlDsa65,
      Algorithms.mlDsa87,
      Algorithms.slhDsa,
    ],
  ),
  'liboqs': (LibraryKind.postQuantum, []),
  'oqs': (LibraryKind.postQuantum, []),
  'flutter_pqc': (LibraryKind.postQuantum, []),
  'sk_pqc': (LibraryKind.postQuantum, [Algorithms.mlKem768, Algorithms.x25519]),
  'post_quantum_crypto': (LibraryKind.postQuantum, [Algorithms.xWing]),
  'pqtransport': (LibraryKind.postQuantum, []),
};

/// Reads a `pubspec.lock` and returns the crypto-relevant packages.
///
/// Throws [FormatException] on a lockfile that is not valid YAML; the caller
/// reports it instead of silently producing an incomplete CBOM.
List<CryptoLibrary> scanLockfile(String relativePath, String content) {
  final doc = loadYaml(content);
  final packages = doc is YamlMap ? doc['packages'] : null;
  if (packages is! YamlMap) return const [];
  final out = <CryptoLibrary>[];
  for (final entry in packages.entries) {
    final name = entry.key;
    final info = entry.value;
    final known = _knownPackages[name];
    if (known == null || name is! String || info is! YamlMap) continue;
    final description = info['description'];
    final sha = description is YamlMap ? description['sha256'] : null;
    out.add(
      CryptoLibrary(
        name: name,
        version: '${info['version'] ?? 'unknown'}',
        kind: known.$1,
        provides: known.$2,
        direct: '${info['dependency']}'.startsWith('direct'),
        lockfile: relativePath,
        sha256: sha is String && RegExp(r'^[0-9a-f]{64}$').hasMatch(sha)
            ? sha
            : null,
      ),
    );
  }
  return out;
}

import 'package:analyzer/dart/analysis/utilities.dart';
import 'package:analyzer/dart/ast/ast.dart';
import 'package:analyzer/dart/ast/token.dart';
import 'package:path/path.dart' as p;

import '../algorithm.dart';
import '../finding.dart';

/// Scans Dart source with the analyzer's parser.
///
/// Works on the token stream, not on resolved types: no `pub get`, no SDK
/// lookup and no code execution are needed, and comments never match because
/// the scanner keeps them out of the token stream. Library imports raise
/// confidence and gate identifiers too generic to trust alone (`Ecdh`, `RSA`).
final class DartScanner {
  const DartScanner();

  List<Finding> scan(
    String relativePath,
    String content, {
    Set<String> libraryImports = const {},
  }) => scanWithDirectives(
    relativePath,
    content,
    libraryImports: libraryImports,
  ).findings;

  /// Like [scan], plus the file's own import URIs and, for a part file, the
  /// root-relative path of its library. A part has no imports of its own, so
  /// `ProjectScanner` rescans it with its library's as [libraryImports].
  // shortcut: `part of some.name;` and `package:` part-of URIs are not
  // resolved, so such parts keep their import-less scan. Map library names
  // too if users report misses.
  ({List<Finding> findings, Set<String> imports, String? partOf})
  scanWithDirectives(
    String relativePath,
    String content, {
    Set<String> libraryImports = const {},
  }) {
    final result = parseString(content: content, throwIfDiagnostics: false);
    final directives = result.unit.directives;
    final imports = <String>{
      for (final d in directives)
        if (d is NamespaceDirective) ?d.uri.stringValue,
    };
    final partOfUri = directives
        .whereType<PartOfDirective>()
        .firstOrNull
        ?.uri
        ?.stringValue;
    final partOf = partOfUri == null || partOfUri.contains(':')
        ? null
        : p.posix.normalize(
            p.posix.join(p.posix.dirname(relativePath), partOfUri),
          );
    final allImports = {...imports, ...libraryImports};
    final libs = {
      for (final e in _libraryPrefixes.entries)
        if (allImports.any((i) => e.value.any(i.startsWith))) e.key,
    };

    final findings = <Finding>[];
    final seen = <String>{};
    void add(Token t, _Match m) {
      final loc = result.lineInfo.getLocation(t.offset);
      if (!seen.add('${loc.lineNumber}:${m.algorithm?.id ?? m.rule}')) return;
      findings.add(
        Finding(
          algorithm: m.algorithm,
          rule: m.rule,
          path: relativePath,
          line: loc.lineNumber,
          column: loc.columnNumber,
          detector: m.detector,
          source: SourceKind.dart,
          confidence: m.confidence,
        ),
      );
    }

    Token t = result.unit.beginToken;
    while (!t.isEof) {
      final m = t.type == TokenType.STRING
          ? _matchString(_unquote(t.lexeme), libs)
          : t.isIdentifier
          ? _matchIdentifier(t.lexeme, libs)
          : null;
      if (m != null) add(t, m);
      t = t.next!;
    }
    return (findings: findings, imports: imports, partOf: partOf);
  }
}

final class _Match {
  const _Match(this.algorithm, this.detector, this.confidence, [this.rule]);
  final Algorithm? algorithm;
  final String detector;
  final Confidence confidence;
  final Rule? rule;
}

/// Library key to import URI prefixes.
const _libraryPrefixes = <String, List<String>>{
  'pointycastle': ['package:pointycastle/'],
  'cryptography': [
    'package:cryptography/',
    'package:cryptography_flutter/',
    'package:cryptography_plus/',
    'package:cryptography_flutter_plus/',
  ],
  'webcrypto': ['package:webcrypto/'],
  'encrypt': ['package:encrypt/'],
  'fast_rsa': ['package:fast_rsa/'],
  'basic_utils': ['package:basic_utils/'],
  'crypto': ['package:crypto/'],
  'jwt': [
    'package:dart_jsonwebtoken/',
    'package:jose/',
    'package:jose_plus/',
    'package:jaguar_jwt/',
    'package:corsac_jwt/',
  ],
};

/// An identifier rule. Without [requiresImport] the name is distinctive
/// enough to report without its import, at medium confidence.
typedef _IdRule = ({Algorithm algorithm, String lib, bool requiresImport});

_IdRule _r(Algorithm a, String lib, {bool requiresImport = false}) =>
    (algorithm: a, lib: lib, requiresImport: requiresImport);

final _identifierRules = <String, _IdRule>{
  // pointycastle
  'RSAKeyGenerator': _r(Algorithms.rsaKey, 'pointycastle'),
  'RSAKeyGeneratorParameters': _r(Algorithms.rsaKey, 'pointycastle'),
  'RSAPublicKey': _r(Algorithms.rsaKey, 'pointycastle'),
  'RSAPrivateKey': _r(Algorithms.rsaKey, 'pointycastle'),
  'RSAEngine': _r(Algorithms.rsa, 'pointycastle'),
  'OAEPEncoding': _r(Algorithms.rsa, 'pointycastle'),
  'PKCS1Encoding': _r(Algorithms.rsa, 'pointycastle'),
  'RSASigner': _r(Algorithms.rsaSignature, 'pointycastle'),
  'PSSSigner': _r(Algorithms.rsaSignature, 'pointycastle'),
  'ECKeyGenerator': _r(Algorithms.ec, 'pointycastle'),
  'ECKeyGeneratorParameters': _r(Algorithms.ec, 'pointycastle'),
  'ECPublicKey': _r(Algorithms.ec, 'pointycastle'),
  'ECPrivateKey': _r(Algorithms.ec, 'pointycastle'),
  'ECDomainParameters': _r(Algorithms.ec, 'pointycastle'),
  'ECDSASigner': _r(Algorithms.ecdsa, 'pointycastle'),
  'ECDHBasicAgreement': _r(Algorithms.ecdh, 'pointycastle'),
  'ECDHAgreement': _r(Algorithms.ecdh, 'pointycastle'),
  'DESedeEngine': _r(Algorithms.des, 'pointycastle'),
  'DESEngine': _r(Algorithms.des, 'pointycastle'),
  'RC4Engine': _r(Algorithms.rc4, 'pointycastle'),
  'MD5Digest': _r(Algorithms.md5, 'pointycastle'),
  'SHA1Digest': _r(Algorithms.sha1, 'pointycastle'),
  // cryptography: names too generic without the import.
  'X25519': _r(Algorithms.x25519, 'cryptography', requiresImport: true),
  'Ed25519': _r(Algorithms.ed25519, 'cryptography', requiresImport: true),
  'Ecdh': _r(Algorithms.ecdh, 'cryptography', requiresImport: true),
  'Ecdsa': _r(Algorithms.ecdsa, 'cryptography', requiresImport: true),
  'RsaPss': _r(Algorithms.rsaSignature, 'cryptography', requiresImport: true),
  'RsaSsaPkcs1v15': _r(
    Algorithms.rsaSignature,
    'cryptography',
    requiresImport: true,
  ),
  // webcrypto
  'RsaOaepPrivateKey': _r(Algorithms.rsa, 'webcrypto'),
  'RsaOaepPublicKey': _r(Algorithms.rsa, 'webcrypto'),
  'RsaPssPrivateKey': _r(Algorithms.rsaSignature, 'webcrypto'),
  'RsaPssPublicKey': _r(Algorithms.rsaSignature, 'webcrypto'),
  'RsassaPkcs1V15PrivateKey': _r(Algorithms.rsaSignature, 'webcrypto'),
  'RsassaPkcs1V15PublicKey': _r(Algorithms.rsaSignature, 'webcrypto'),
  'EcdsaPrivateKey': _r(Algorithms.ecdsa, 'webcrypto'),
  'EcdsaPublicKey': _r(Algorithms.ecdsa, 'webcrypto'),
  'EcdhPrivateKey': _r(Algorithms.ecdh, 'webcrypto'),
  'EcdhPublicKey': _r(Algorithms.ecdh, 'webcrypto'),
  // basic_utils
  'generateRSAKeyPair': _r(Algorithms.rsaKey, 'basic_utils'),
  'generateEcKeyPair': _r(Algorithms.ec, 'basic_utils'),
  'rsaSign': _r(Algorithms.rsaSignature, 'basic_utils', requiresImport: true),
  'ecSign': _r(Algorithms.ecdsa, 'basic_utils', requiresImport: true),
  // package:crypto top-level hashes.
  'md5': _r(Algorithms.md5, 'crypto', requiresImport: true),
  'sha1': _r(Algorithms.sha1, 'crypto', requiresImport: true),
};

/// `RSA` is a class in both `encrypt` and `fast_rsa`.
const _rsaLibs = {'encrypt', 'fast_rsa'};

/// JWS / JWE `alg` values (RFC 7518, RFC 8037).
final _joseAlgorithms = <String, Algorithm>{
  for (final v in ['RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512'])
    v: Algorithms.rsaSignature,
  for (final v in ['ES256', 'ES384', 'ES512', 'ES256K']) v: Algorithms.ecdsa,
  'EdDSA': Algorithms.ed25519,
  'RSA-OAEP': Algorithms.rsa,
  'RSA-OAEP-256': Algorithms.rsa,
  'RSA1_5': Algorithms.rsa,
  'ECDH-ES': Algorithms.ecdh,
  'ECDH-ES+A128KW': Algorithms.ecdh,
  'ECDH-ES+A256KW': Algorithms.ecdh,
};

/// TLS trust or pinning hooks, reported under [Rule.certificatePinning].
const _pinningIdentifiers = {
  'setTrustedCertificates',
  'setTrustedCertificatesBytes',
  'badCertificateCallback',
  'HttpCertificatePinning',
  'CertificatePinningInterceptor',
  'SslPinningPlugin',
};

/// pointycastle registry names such as `SHA-256/RSA`, `SHA-256/ECDSA`.
final _registrySignature = RegExp(r'^[A-Za-z0-9-]+/(DET-)?(RSA|ECDSA|PSS)$');

_Match? _matchIdentifier(String name, Set<String> libs) {
  final rule = _identifierRules[name];
  if (rule != null) {
    final imported = libs.contains(rule.lib);
    if (rule.requiresImport && !imported) return null;
    return _Match(
      rule.algorithm,
      '${rule.lib} $name',
      imported ? Confidence.high : Confidence.medium,
    );
  }
  if (name == 'RSA') {
    final lib = libs.intersection(_rsaLibs);
    return lib.isEmpty
        ? null
        : _Match(Algorithms.rsa, '${lib.first} RSA', Confidence.high);
  }
  final jose = _joseAlgorithms[name];
  if (jose != null && libs.contains('jwt')) {
    return _Match(jose, 'JWT algorithm $name', Confidence.high);
  }
  if (_pinningIdentifiers.contains(name)) {
    return _Match(
      null,
      'TLS trust hook $name',
      Confidence.medium,
      Rule.certificatePinning,
    );
  }
  final pq = matchPostQuantumName(name);
  return pq == null ? null : _Match(pq, 'identifier $name', Confidence.medium);
}

_Match? _matchString(String value, Set<String> libs) {
  if (value.isEmpty || value.length > 64) return null;
  final jose = _joseAlgorithms[value];
  if (jose != null) {
    return _Match(
      jose,
      'JOSE alg "$value"',
      libs.contains('jwt') ? Confidence.high : Confidence.medium,
    );
  }
  final reg = _registrySignature.firstMatch(value);
  if (reg != null) {
    final a = reg.group(2) == 'ECDSA'
        ? Algorithms.ecdsa
        : Algorithms.rsaSignature;
    return _Match(
      a,
      'registry name ${quoteSafe(value)}',
      libs.contains('pointycastle') ? Confidence.high : Confidence.medium,
    );
  }
  if (value.startsWith('RSA/')) {
    return _Match(
      Algorithms.rsa,
      'registry name ${quoteSafe(value)}',
      libs.contains('pointycastle') ? Confidence.high : Confidence.medium,
    );
  }
  // Whole literal must look like an algorithm name, not prose about one.
  if (!_algorithmName.hasMatch(value)) return null;
  final pq = matchPostQuantumName(value);
  return pq == null
      ? null
      : _Match(pq, 'name ${quoteSafe(value)}', Confidence.medium);
}

final _algorithmName = RegExp(r'^[A-Za-z0-9_-]{2,32}$');

/// Matches post-quantum algorithm names across naming styles:
/// `MlKem768`, `ML-KEM-768`, `ml_kem_768`, `Kyber768`, `MLDSA65`.
Algorithm? matchPostQuantumName(String name) {
  final n = name.toLowerCase().replaceAll(RegExp('[-_]'), '');
  for (final (prefix, algorithm) in _pqPrefixes) {
    if (n.startsWith(prefix)) return algorithm;
  }
  return null;
}

// Most specific first.
const _pqPrefixes = <(String, Algorithm)>[
  ('xwing', Algorithms.xWing),
  ('mlkem512', Algorithms.mlKem512),
  ('mlkem768', Algorithms.mlKem768),
  ('mlkem1024', Algorithms.mlKem1024),
  ('kyber512', Algorithms.mlKem512),
  ('kyber768', Algorithms.mlKem768),
  ('kyber1024', Algorithms.mlKem1024),
  ('mlkem', Algorithms.mlKem),
  ('kyber', Algorithms.mlKem),
  ('mldsa44', Algorithms.mlDsa44),
  ('mldsa65', Algorithms.mlDsa65),
  ('mldsa87', Algorithms.mlDsa87),
  ('dilithium2', Algorithms.mlDsa44),
  ('dilithium3', Algorithms.mlDsa65),
  ('dilithium5', Algorithms.mlDsa87),
  ('mldsa', Algorithms.mlDsa),
  ('dilithium', Algorithms.mlDsa),
  ('slhdsa', Algorithms.slhDsa),
  ('sphincs', Algorithms.slhDsa),
];

String _unquote(String lexeme) {
  var s = lexeme.startsWith('r') ? lexeme.substring(1) : lexeme;
  for (final q in const ["'''", '"""', "'", '"']) {
    if (s.length >= 2 * q.length && s.startsWith(q) && s.endsWith(q)) {
      return s.substring(q.length, s.length - q.length);
    }
  }
  return s;
}

import '../algorithm.dart';
import '../finding.dart';
import 'dart_scanner.dart' show matchPostQuantumName;

/// Scans Kotlin, Java, Swift and Objective-C sources plus the Android network
/// security config and iOS `Info.plist` with pattern rules.
///
/// Comments are blanked out first (offsets kept) so commented-out code does not
/// match. The patterns target platform API names (JCA, Android Keystore,
/// Security.framework, CryptoKit, CommonCrypto), which are specific enough that
/// a full parser per language is not needed.
// shortcut: regex rules, no Kotlin/Swift parser; a crypto call built from
// string concatenation or a constant is missed. Upgrade to tree-sitter
// grammars if users report misses.
final class NativeScanner {
  const NativeScanner();

  static bool handles(String relativePath) {
    final p = relativePath.toLowerCase();
    return _codeExtensions.any(p.endsWith) ||
        (p.endsWith('.xml') && p.contains('/res/xml/')) ||
        p.endsWith('info.plist');
  }

  List<Finding> scan(String relativePath, String content) {
    final lower = relativePath.toLowerCase();
    final isCode = _codeExtensions.any(lower.endsWith);
    final source = lower.endsWith('.kt') || lower.endsWith('.java')
        ? SourceKind.android
        : isCode
        ? SourceKind.ios
        : SourceKind.config;
    final text = isCode ? blankComments(content) : _blankXmlComments(content);
    final lines = _LineIndex(text);
    final findings = <Finding>[];
    final seen = <String>{};

    void add(int offset, Algorithm? a, String detector, {Rule? rule}) {
      final (line, column) = lines.locate(offset);
      if (!seen.add('$line:${a?.id ?? rule}')) return;
      findings.add(
        Finding(
          algorithm: a,
          rule: rule,
          path: relativePath,
          line: line,
          column: column,
          detector: detector,
          source: source,
        ),
      );
    }

    if (!isCode) {
      for (final m in _configPinning.allMatches(text)) {
        add(
          m.start,
          null,
          'pinning config ${m.group(1)}',
          rule: Rule.certificatePinning,
        );
      }
      return findings;
    }

    for (final m in _jca.allMatches(text)) {
      final a = classifyJca(m.group(1)!, m.group(2)!);
      if (a != null) {
        add(m.start, a, '${m.group(1)}.getInstance(${quoteSafe(m.group(2)!)})');
      }
    }
    for (final (pattern, algorithm) in _symbolRules) {
      for (final m in pattern.allMatches(text)) {
        add(m.start, algorithm, m.group(0)!.replaceAll(RegExp(r'\s+'), ''));
      }
    }
    for (final m in _pqSymbol.allMatches(text)) {
      final a = matchPostQuantumName(m.group(0)!);
      if (a != null) add(m.start, a, m.group(0)!);
    }
    for (final m in _codePinning.allMatches(text)) {
      add(
        m.start,
        null,
        'pinning API ${m.group(0)}',
        rule: Rule.certificatePinning,
      );
    }
    return findings;
  }
}

const _codeExtensions = ['.kt', '.java', '.swift', '.m', '.mm'];

final _jca = RegExp(
  r'\b(KeyPairGenerator|Signature|KeyAgreement|Cipher|KeyFactory|KeyGenerator|MessageDigest)'
  r'\s*\.\s*getInstance\s*\(\s*"([^"\n]{1,64})"',
);

/// Maps a JCA `getInstance` call to an algorithm.
Algorithm? classifyJca(String api, String name) {
  final pq = matchPostQuantumName(name);
  if (pq != null) return pq;
  final n = name.toUpperCase();
  final base = n.split('/').first;
  switch (api) {
    case 'MessageDigest':
      if (n == 'MD5') return Algorithms.md5;
      if (n == 'SHA-1' || n == 'SHA1' || n == 'SHA') return Algorithms.sha1;
    case 'Cipher':
      if (base == 'RSA') return Algorithms.rsa;
      if (base.startsWith('DES') || base == 'TRIPLEDES') return Algorithms.des;
      if (base == 'RC4' || base == 'ARCFOUR') return Algorithms.rc4;
    case 'KeyGenerator':
      if (base.startsWith('DES') || base == 'TRIPLEDES') return Algorithms.des;
    case 'Signature':
      if (n.contains('WITHRSA') || n.startsWith('RSASSA')) {
        return Algorithms.rsaSignature;
      }
      if (n.contains('WITHECDSA')) return Algorithms.ecdsa;
      if (n == 'ED25519' || n == 'EDDSA') return Algorithms.ed25519;
      if (n.contains('WITHDSA')) return Algorithms.dsa;
    case 'KeyAgreement':
      if (n == 'ECDH') return Algorithms.ecdh;
      if (n == 'XDH' || n == 'X25519') return Algorithms.x25519;
      if (n == 'DH' || n == 'DIFFIEHELLMAN') return Algorithms.dh;
    case 'KeyPairGenerator' || 'KeyFactory':
      return switch (n) {
        'RSA' => Algorithms.rsaKey,
        'EC' => Algorithms.ec,
        'ED25519' || 'EDDSA' => Algorithms.ed25519,
        'X25519' || 'XDH' => Algorithms.x25519,
        'DSA' => Algorithms.dsa,
        'DH' || 'DIFFIEHELLMAN' => Algorithms.dh,
        _ => null,
      };
  }
  return null;
}

final _symbolRules = <(RegExp, Algorithm)>[
  // Android Keystore
  (RegExp(r'\bKeyProperties\s*\.\s*KEY_ALGORITHM_RSA\b'), Algorithms.rsaKey),
  (RegExp(r'\bKeyProperties\s*\.\s*KEY_ALGORITHM_EC\b'), Algorithms.ec),
  (
    RegExp(r'\bKeyProperties\s*\.\s*SIGNATURE_PADDING_RSA_\w+'),
    Algorithms.rsaSignature,
  ),
  (
    RegExp(r'\bKeyProperties\s*\.\s*ENCRYPTION_PADDING_RSA_\w+'),
    Algorithms.rsa,
  ),
  (RegExp(r'\bKeyProperties\s*\.\s*DIGEST_MD5\b'), Algorithms.md5),
  (RegExp(r'\bKeyProperties\s*\.\s*DIGEST_SHA1\b'), Algorithms.sha1),
  // Security.framework
  (RegExp(r'\bkSecAttrKeyTypeRSA\b'), Algorithms.rsaKey),
  (RegExp(r'\bkSecAttrKeyTypeEC(SECPrimeRandom)?\b'), Algorithms.ec),
  (RegExp(r'\bkSecKeyAlgorithmRSAEncryption\w*'), Algorithms.rsa),
  (RegExp(r'\bkSecKeyAlgorithmRSASignature\w*'), Algorithms.rsaSignature),
  (RegExp(r'\bkSecKeyAlgorithmECDSASignature\w*'), Algorithms.ecdsa),
  (RegExp(r'\bkSecKeyAlgorithmEC(DH|IES)\w*'), Algorithms.ecdh),
  // Swift spells the same constants as members: `.rsaSignatureMessagePKCS1v15SHA256`.
  (RegExp(r'\.\s*rsaSignature\w+'), Algorithms.rsaSignature),
  (RegExp(r'\.\s*rsaEncryption\w+'), Algorithms.rsa),
  (RegExp(r'\.\s*ecdsaSignature\w+'), Algorithms.ecdsa),
  (
    RegExp(r'\.\s*ec(dh|ies)\w*KeyExchange\w*|\.\s*eciesEncryption\w+'),
    Algorithms.ecdh,
  ),
  // CryptoKit (also matches SecureEnclave.P256.*)
  (RegExp(r'\bP(256|384|521)\s*\.\s*Signing\b'), Algorithms.ecdsa),
  (RegExp(r'\bP(256|384|521)\s*\.\s*KeyAgreement\b'), Algorithms.ecdh),
  (RegExp(r'\bCurve25519\s*\.\s*Signing\b'), Algorithms.ed25519),
  (RegExp(r'\bCurve25519\s*\.\s*KeyAgreement\b'), Algorithms.x25519),
  (RegExp(r'\bInsecure\s*\.\s*MD5\b'), Algorithms.md5),
  (RegExp(r'\bInsecure\s*\.\s*SHA1\b'), Algorithms.sha1),
  (RegExp(r'\b(P256|P384|P521)_SHA\d+_\w+'), Algorithms.ecdh),
  (RegExp(r'\bCurve25519_SHA\d+_\w+'), Algorithms.x25519),
  // CommonCrypto
  (RegExp(r'\bCC_MD5\b'), Algorithms.md5),
  (RegExp(r'\bCC_SHA1\b'), Algorithms.sha1),
  (RegExp(r'\bkCCAlgorithm(DES|3DES)\b'), Algorithms.des),
  (RegExp(r'\bkCCAlgorithmRC4\b'), Algorithms.rc4),
];

/// CryptoKit `MLKEM768`, `MLDSA65`, `XWingMLKEM768X25519…`, JCA-style
/// `ML-KEM-768` outside getInstance, BouncyCastle `Kyber`/`Dilithium`.
final _pqSymbol = RegExp(
  r'\b(XWing\w*|ML-?KEM(-?\d+)?|ML-?DSA(-?\d+)?|MLKEM\d*|MLDSA\d*|SLH-?DSA\w*|Kyber\d*|Dilithium\d*)\b',
);

final _codePinning = RegExp(
  r'\b(CertificatePinner|PinnedCertificatesTrustEvaluator|PublicKeysTrustEvaluator|kTSKPublicKeyHashes|TrustKit)\b',
);

final _configPinning = RegExp(r'(<pin-set\b|<key>\s*NSPinnedDomains\s*</key>)');

/// Replaces `//` and `/* */` comments with spaces, keeping newlines and
/// offsets. String and character literals are skipped so `"http://x"` stays.
// shortcut: no nested /* */ (Swift allows it) and no Swift raw/multi-line
// strings; worst case is one missed or one extra match near such code.
String blankComments(String s) {
  final out = StringBuffer();
  var i = 0;
  while (i < s.length) {
    final c = s[i];
    final next = i + 1 < s.length ? s[i + 1] : '';
    if (c == '/' && next == '/') {
      while (i < s.length && s[i] != '\n') {
        out.write(' ');
        i++;
      }
    } else if (c == '/' && next == '*') {
      final end = s.indexOf('*/', i + 2);
      final stop = end == -1 ? s.length : end + 2;
      for (; i < stop; i++) {
        out.write(s[i] == '\n' ? '\n' : ' ');
      }
    } else if (c == '"' || c == "'") {
      out.write(c);
      i++;
      while (i < s.length && s[i] != c && s[i] != '\n') {
        if (s[i] == '\\' && i + 1 < s.length) {
          out.write(s[i]);
          i++;
        }
        out.write(s[i]);
        i++;
      }
      if (i < s.length) {
        out.write(s[i]);
        i++;
      }
    } else {
      out.write(c);
      i++;
    }
  }
  return out.toString();
}

String _blankXmlComments(String s) => s.replaceAllMapped(
  RegExp(r'<!--[\s\S]*?-->'),
  (m) => m.group(0)!.replaceAll(RegExp(r'[^\n]'), ' '),
);

final class _LineIndex {
  _LineIndex(String text) {
    for (var i = 0; i < text.length; i++) {
      if (text.codeUnitAt(i) == 0x0A) _starts.add(i + 1);
    }
  }

  final _starts = <int>[0];

  /// 1-based (line, column).
  (int, int) locate(int offset) {
    var lo = 0, hi = _starts.length - 1;
    while (lo < hi) {
      final mid = (lo + hi + 1) >> 1;
      if (_starts[mid] <= offset) {
        lo = mid;
      } else {
        hi = mid - 1;
      }
    }
    return (lo + 1, offset - _starts[lo] + 1);
  }
}

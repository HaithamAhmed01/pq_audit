import 'algorithm.dart';

enum Confidence { high, medium, low }

/// Where a finding was detected.
enum SourceKind { dart, android, ios, config, lockfile }

/// A SARIF rule. Each finding maps to exactly one.
enum Rule {
  vulnerableKeyExchange(
    'PQA001',
    'quantum-vulnerable-key-exchange',
    'Quantum-vulnerable key exchange or encryption',
    'RSA encryption, ECDH, X25519 and finite-field DH are broken by Shor\'s '
        'algorithm. Recorded traffic can be decrypted later '
        '(harvest-now-decrypt-later). Migrate to ML-KEM-768 or a hybrid such '
        'as X25519MLKEM768 / X-Wing.',
    9.0,
  ),
  vulnerableSignature(
    'PQA002',
    'quantum-vulnerable-signature',
    'Quantum-vulnerable signature',
    'RSA, ECDSA, Ed25519 and DSA signatures can be forged once a '
        'cryptographically relevant quantum computer exists. Plan migration '
        'to ML-DSA-65 (FIPS 204), or a hybrid ECDSA + ML-DSA signature while '
        'verifiers are upgraded.',
    7.0,
  ),
  vulnerableUnknown(
    'PQA003',
    'quantum-vulnerable-asymmetric-key',
    'Quantum-vulnerable asymmetric key',
    'An RSA or elliptic-curve key is created or loaded, but its use '
        '(signing or key agreement) could not be determined. Review it and '
        'plan migration to ML-KEM / ML-DSA.',
    6.0,
  ),
  classicallyBroken(
    'PQA004',
    'classically-broken-algorithm',
    'Classically broken algorithm',
    'MD5, SHA-1, DES/3DES and RC4 are broken or deprecated today, without '
        'a quantum computer. Replace with SHA-256/SHA-3 or AES-GCM / '
        'ChaCha20-Poly1305.',
    7.5,
  ),
  certificatePinning(
    'PQA005',
    'certificate-pinning-inventory',
    'Certificate or public-key pinning',
    'Pins bind the app to today\'s classical (RSA/ECDSA) server keys. When '
        'the server migrates to post-quantum or hybrid certificates these '
        'pins must be rotated in a coordinated release, or the app stops '
        'connecting. Record them in the migration plan.',
    3.0,
  );

  const Rule(this.id, this.name, this.title, this.help, this.score);
  final String id;
  final String name;
  final String title;
  final String help;

  /// Quantum-risk score, 0.0 to 10.0, in the CVSS-like scale GitHub code
  /// scanning reads from `security-severity`.
  ///
  /// Key exchange and encryption score higher than signatures because of
  /// harvest-now-decrypt-later: traffic recorded today is decrypted later,
  /// while a signature only has to resist forgery until it is verified.
  final double score;

  static Rule forAlgorithm(Algorithm a) => switch (a.risk) {
    QuantumRisk.classicallyBroken => Rule.classicallyBroken,
    _ => switch (a.primitive) {
      Primitive.signature => Rule.vulnerableSignature,
      Primitive.keyAgree ||
      Primitive.pke ||
      Primitive.kem => Rule.vulnerableKeyExchange,
      _ => Rule.vulnerableUnknown,
    },
  };
}

/// One detected use of cryptography.
///
/// Findings carry a location and a short detector description, never the
/// source line itself, so reports cannot leak secrets embedded in code.
final class Finding {
  Finding({
    required this.algorithm,
    required this.path,
    required this.line,
    required this.column,
    required this.detector,
    required this.source,
    this.confidence = Confidence.high,
    this.rule,
  });

  /// Null for findings that are not an algorithm (certificate pins).
  final Algorithm? algorithm;

  /// Path relative to the scan root, `/`-separated.
  final String path;
  final int line;
  final int column;

  /// What matched, e.g. `pointycastle RSASigner`.
  final String detector;
  final SourceKind source;
  final Confidence confidence;
  final Rule? rule;

  /// The SARIF rule, or null for inventory-only findings (post-quantum use).
  Rule? get effectiveRule {
    if (rule != null) return rule;
    final a = algorithm;
    if (a == null) return null;
    if (a.risk == QuantumRisk.resistant || a.risk == QuantumRisk.hybrid) {
      return null;
    }
    return Rule.forAlgorithm(a);
  }

  double get riskScore => effectiveRule?.score ?? 0.0;

  Severity get severity => Severity.fromScore(riskScore);
}

enum Severity {
  none,
  low,
  medium,
  high,
  critical;

  /// CVSS v3 qualitative bands, the same GitHub uses for `security-severity`.
  static Severity fromScore(double s) => s >= 9.0
      ? critical
      : s >= 7.0
      ? high
      : s >= 4.0
      ? medium
      : s > 0.0
      ? low
      : none;
}

final _safeValue = RegExp(r'^[A-Za-z0-9_./+-]{1,40}$');

/// Quotes a value taken from scanned source for a report, or redacts it.
///
/// Only short algorithm-name-shaped values pass, so a string literal that
/// happens to match a rule can never carry a secret into a CBOM or SARIF file
/// that gets uploaded to a code-scanning service.
String quoteSafe(String value) =>
    _safeValue.hasMatch(value) ? '"$value"' : '<redacted>';

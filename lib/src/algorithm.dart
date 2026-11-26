/// How an algorithm holds up against a cryptographically relevant quantum
/// computer (CRQC).
enum QuantumRisk {
  /// Broken by Shor's algorithm (RSA, ECC, finite-field DH).
  vulnerable,

  /// Already broken or deprecated against classical attackers (MD5, SHA-1,
  /// DES, RC4). Fix before worrying about quantum.
  classicallyBroken,

  /// Combines a classical and a post-quantum primitive (X-Wing, hybrid TLS).
  hybrid,

  /// Standardised post-quantum primitive (FIPS 203/204/205) or a symmetric
  /// primitive with an adequate security margin against Grover.
  resistant,
}

/// CycloneDX 1.6 `cryptoProperties.algorithmProperties.primitive` values used
/// by this tool.
enum Primitive {
  signature('signature'),
  keyAgree('key-agree'),
  pke('pke'),
  kem('kem'),
  hash('hash'),
  ae('ae'),
  blockCipher('block-cipher'),
  streamCipher('stream-cipher'),
  other('other');

  const Primitive(this.cyclonedx);
  final String cyclonedx;
}

/// A cryptographic algorithm the scanner can recognise.
final class Algorithm {
  const Algorithm({
    required this.id,
    required this.name,
    required this.primitive,
    required this.risk,
    this.nistQuantumLevel = 0,
    this.parameterSet,
    this.oid,
  });

  /// Stable identifier, also used as the CBOM `bom-ref` suffix.
  final String id;
  final String name;
  final Primitive primitive;
  final QuantumRisk risk;

  /// NIST PQC security category (0 = none, 1..5).
  final int nistQuantumLevel;
  final String? parameterSet;
  final String? oid;

  /// Per-finding quantum-risk score, 0.0 (none) to 10.0 (critical), in the
  /// CVSS-like scale GitHub code scanning reads from `security-severity`.
  ///
  /// Key exchange and encryption score higher than signatures because of
  /// harvest-now-decrypt-later: traffic recorded today is decrypted later,
  /// while a signature only has to resist forgery until it is verified.
  double get riskScore => switch (risk) {
    QuantumRisk.vulnerable => switch (primitive) {
      Primitive.keyAgree || Primitive.pke || Primitive.kem => 9.0,
      Primitive.signature => 7.0,
      _ => 6.0,
    },
    QuantumRisk.classicallyBroken => 7.5,
    QuantumRisk.hybrid || QuantumRisk.resistant => 0.0,
  };
}

/// The algorithm catalogue. Detection rules reference these by id.
abstract final class Algorithms {
  // Classical asymmetric: Shor-vulnerable.
  static const rsa = Algorithm(
    id: 'rsa',
    name: 'RSA',
    primitive: Primitive.pke,
    risk: QuantumRisk.vulnerable,
    oid: '1.2.840.113549.1.1.1',
  );
  static const rsaSignature = Algorithm(
    id: 'rsa-signature',
    name: 'RSA signature (PKCS#1 v1.5 / PSS)',
    primitive: Primitive.signature,
    risk: QuantumRisk.vulnerable,
    oid: '1.2.840.113549.1.1.1',
  );
  static const rsaKey = Algorithm(
    id: 'rsa-key',
    name: 'RSA key (use unknown)',
    primitive: Primitive.other,
    risk: QuantumRisk.vulnerable,
    oid: '1.2.840.113549.1.1.1',
  );
  static const ecdsa = Algorithm(
    id: 'ecdsa',
    name: 'ECDSA',
    primitive: Primitive.signature,
    risk: QuantumRisk.vulnerable,
    oid: '1.2.840.10045.2.1',
  );
  static const ecdh = Algorithm(
    id: 'ecdh',
    name: 'ECDH',
    primitive: Primitive.keyAgree,
    risk: QuantumRisk.vulnerable,
    oid: '1.3.132.1.12',
  );
  static const ec = Algorithm(
    id: 'ec',
    name: 'Elliptic-curve key (ECDSA or ECDH)',
    primitive: Primitive.other,
    risk: QuantumRisk.vulnerable,
    oid: '1.2.840.10045.2.1',
  );
  static const ed25519 = Algorithm(
    id: 'ed25519',
    name: 'Ed25519',
    primitive: Primitive.signature,
    risk: QuantumRisk.vulnerable,
    oid: '1.3.101.112',
  );
  static const x25519 = Algorithm(
    id: 'x25519',
    name: 'X25519',
    primitive: Primitive.keyAgree,
    risk: QuantumRisk.vulnerable,
    oid: '1.3.101.110',
  );
  static const dh = Algorithm(
    id: 'dh',
    name: 'Finite-field Diffie-Hellman',
    primitive: Primitive.keyAgree,
    risk: QuantumRisk.vulnerable,
    oid: '1.2.840.113549.1.3.1',
  );
  static const dsa = Algorithm(
    id: 'dsa',
    name: 'DSA',
    primitive: Primitive.signature,
    risk: QuantumRisk.vulnerable,
    oid: '1.2.840.10040.4.1',
  );

  // Classically broken.
  static const md5 = Algorithm(
    id: 'md5',
    name: 'MD5',
    primitive: Primitive.hash,
    risk: QuantumRisk.classicallyBroken,
    oid: '1.2.840.113549.2.5',
  );
  static const sha1 = Algorithm(
    id: 'sha1',
    name: 'SHA-1',
    primitive: Primitive.hash,
    risk: QuantumRisk.classicallyBroken,
    oid: '1.3.14.3.2.26',
  );
  static const des = Algorithm(
    id: 'des',
    name: 'DES / 3DES',
    primitive: Primitive.blockCipher,
    risk: QuantumRisk.classicallyBroken,
  );
  static const rc4 = Algorithm(
    id: 'rc4',
    name: 'RC4',
    primitive: Primitive.streamCipher,
    risk: QuantumRisk.classicallyBroken,
  );

  // Post-quantum (FIPS 203 / 204 / 205).
  static const mlKem512 = Algorithm(
    id: 'ml-kem-512',
    name: 'ML-KEM-512',
    primitive: Primitive.kem,
    risk: QuantumRisk.resistant,
    nistQuantumLevel: 1,
    parameterSet: '512',
    oid: '2.16.840.1.101.3.4.4.1',
  );
  static const mlKem768 = Algorithm(
    id: 'ml-kem-768',
    name: 'ML-KEM-768',
    primitive: Primitive.kem,
    risk: QuantumRisk.resistant,
    nistQuantumLevel: 3,
    parameterSet: '768',
    oid: '2.16.840.1.101.3.4.4.2',
  );
  static const mlKem1024 = Algorithm(
    id: 'ml-kem-1024',
    name: 'ML-KEM-1024',
    primitive: Primitive.kem,
    risk: QuantumRisk.resistant,
    nistQuantumLevel: 5,
    parameterSet: '1024',
    oid: '2.16.840.1.101.3.4.4.3',
  );
  static const mlKem = Algorithm(
    id: 'ml-kem',
    name: 'ML-KEM (parameter set unknown)',
    primitive: Primitive.kem,
    risk: QuantumRisk.resistant,
  );
  static const mlDsa44 = Algorithm(
    id: 'ml-dsa-44',
    name: 'ML-DSA-44',
    primitive: Primitive.signature,
    risk: QuantumRisk.resistant,
    nistQuantumLevel: 2,
    parameterSet: '44',
    oid: '2.16.840.1.101.3.4.3.17',
  );
  static const mlDsa65 = Algorithm(
    id: 'ml-dsa-65',
    name: 'ML-DSA-65',
    primitive: Primitive.signature,
    risk: QuantumRisk.resistant,
    nistQuantumLevel: 3,
    parameterSet: '65',
    oid: '2.16.840.1.101.3.4.3.18',
  );
  static const mlDsa87 = Algorithm(
    id: 'ml-dsa-87',
    name: 'ML-DSA-87',
    primitive: Primitive.signature,
    risk: QuantumRisk.resistant,
    nistQuantumLevel: 5,
    parameterSet: '87',
    oid: '2.16.840.1.101.3.4.3.19',
  );
  static const mlDsa = Algorithm(
    id: 'ml-dsa',
    name: 'ML-DSA (parameter set unknown)',
    primitive: Primitive.signature,
    risk: QuantumRisk.resistant,
  );
  static const slhDsa = Algorithm(
    id: 'slh-dsa',
    name: 'SLH-DSA',
    primitive: Primitive.signature,
    risk: QuantumRisk.resistant,
  );
  static const xWing = Algorithm(
    id: 'x-wing',
    name: 'X-Wing (ML-KEM-768 + X25519)',
    primitive: Primitive.kem,
    risk: QuantumRisk.hybrid,
    nistQuantumLevel: 3,
  );
}

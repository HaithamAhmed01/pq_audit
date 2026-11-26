import 'dart:io';

import 'package:pq_audit/pq_audit.dart';
import 'package:pq_audit/src/scanners/dart_scanner.dart';
import 'package:pq_audit/src/scanners/lockfile_scanner.dart';
import 'package:pq_audit/src/scanners/native_scanner.dart';
import 'package:test/test.dart';

const fixture = 'test/fixtures/sample_app';

String read(String rel) => File('$fixture/$rel').readAsStringSync();

Map<int, String> byLine(List<Finding> fs) => {
  for (final f in fs) f.line: f.algorithm?.id ?? f.effectiveRule!.id,
};

void main() {
  group('DartScanner', () {
    const scanner = DartScanner();

    test('finds classical, JOSE and PQ use with the right algorithm', () {
      final fs = scanner.scan(
        'lib/crypto_service.dart',
        read('lib/crypto_service.dart'),
      );
      expect(byLine(fs), {
        8: 'rsa-signature',
        9: 'ecdsa',
        10: 'x25519',
        11: 'ed25519',
        12: 'ecdsa',
        13: 'rsa-signature',
        14: 'ecdsa',
        16: 'ml-kem-768',
        17: 'x-wing',
      });
    });

    test('comments and prose inside strings never match', () {
      final fs = scanner.scan(
        'lib/crypto_service.dart',
        read('lib/crypto_service.dart'),
      );
      expect(fs.where((f) => f.line <= 6 || f.line == 15), isEmpty);
    });

    test('generic names need their library import', () {
      expect(
        scanner.scan('lib/u.dart', read('lib/untrusted_names.dart')),
        isEmpty,
      );
    });

    test('a file with syntax errors is still scanned', () {
      final fs = scanner.scan('lib/broken.dart', read('lib/broken.dart'));
      expect(byLine(fs), {2: 'md5'});
    });

    test('import raises confidence', () {
      final fs = scanner.scan(
        'a.dart',
        "import 'package:pointycastle/export.dart';\nfinal s = RSASigner;",
      );
      expect(fs.single.confidence, Confidence.high);
      final bare = scanner.scan('a.dart', 'final s = RSASigner;');
      expect(bare.single.confidence, Confidence.medium);
    });
  });

  group('matchPostQuantumName', () {
    test('covers naming styles and picks parameter sets', () {
      expect(matchPostQuantumName('ML-KEM-768'), Algorithms.mlKem768);
      expect(matchPostQuantumName('ml_kem_1024'), Algorithms.mlKem1024);
      expect(matchPostQuantumName('MLDSA65'), Algorithms.mlDsa65);
      expect(matchPostQuantumName('Dilithium5'), Algorithms.mlDsa87);
      expect(matchPostQuantumName('MlKem'), Algorithms.mlKem);
      expect(matchPostQuantumName('XWingMLKEM768X25519'), Algorithms.xWing);
      expect(matchPostQuantumName('Mlkemx'), Algorithms.mlKem);
      expect(matchPostQuantumName('RSA'), isNull);
    });
  });

  group('NativeScanner', () {
    const scanner = NativeScanner();

    test('Kotlin: JCA and Keystore, comments skipped, URL kept', () {
      const rel = 'android/app/src/main/kotlin/com/example/KeyStore.kt';
      final fs = scanner.scan(rel, read(rel));
      expect(byLine(fs), {
        9: 'ec',
        10: 'ecdsa',
        11: 'rsa',
        12: 'x25519',
        13: 'sha1',
        14: 'ml-kem',
        15: 'PQA005',
      });
      expect(fs.first.source, SourceKind.android);
    });

    test('Swift: CryptoKit, Security.framework, Secure Enclave PQ', () {
      const rel = 'ios/Runner/Keys.swift';
      final fs = scanner.scan(rel, read(rel));
      expect(byLine(fs), {
        6: 'ecdsa',
        7: 'x25519',
        8: 'rsa-key',
        9: 'rsa-signature',
        10: 'ml-dsa-65',
        11: 'ml-kem-768',
        12: 'md5',
      });
    });

    test('network security config pins, XML comments skipped', () {
      const rel = 'android/app/src/main/res/xml/network_security_config.xml';
      final fs = scanner.scan(rel, read(rel));
      expect(fs.single.line, 6);
      expect(fs.single.effectiveRule, Rule.certificatePinning);
    });

    test('Info.plist NSPinnedDomains', () {
      final fs = scanner.scan(
        'ios/Runner/Info.plist',
        '<dict>\n  <key>NSPinnedDomains</key>\n</dict>',
      );
      expect(fs.single.line, 2);
    });

    test('classifyJca', () {
      expect(
        classifyJca('Signature', 'SHA256withRSA/PSS'),
        Algorithms.rsaSignature,
      );
      expect(classifyJca('Cipher', 'DESede/CBC/PKCS5Padding'), Algorithms.des);
      expect(classifyJca('KeyAgreement', 'ECDH'), Algorithms.ecdh);
      expect(classifyJca('KeyPairGenerator', 'ML-DSA-65'), Algorithms.mlDsa65);
      expect(classifyJca('Cipher', 'AES/GCM/NoPadding'), isNull);
      expect(classifyJca('MessageDigest', 'SHA-256'), isNull);
    });

    test('blankComments keeps offsets and string contents', () {
      const src = 'a // x\n/* y\n z */ "http://k" \'/\'';
      final out = blankComments(src);
      expect(out.length, src.length);
      expect(out.split('\n').length, 3);
      expect(out, contains('"http://k"'));
      expect(out, isNot(contains('x')));
      expect(out, isNot(contains('y')));
    });

    test('handles only supported files', () {
      expect(
        NativeScanner.handles('android/app/src/main/res/xml/n.xml'),
        isTrue,
      );
      expect(
        NativeScanner.handles('android/app/src/main/AndroidManifest.xml'),
        isFalse,
      );
      expect(NativeScanner.handles('ios/Runner/AppDelegate.swift'), isTrue);
      expect(NativeScanner.handles('README.md'), isFalse);
    });
  });

  group('scanLockfile', () {
    test('keeps crypto packages, validates hashes', () {
      final libs = scanLockfile('pubspec.lock', read('pubspec.lock'));
      expect(libs.map((l) => l.name), [
        'pointycastle',
        'cryptography',
        'pqcrypto',
      ]);
      final pc = libs.first;
      expect(pc.direct, isTrue);
      expect(pc.version, '3.9.1');
      expect(pc.sha256, hasLength(64));
      expect(pc.purl, 'pkg:pub/pointycastle@3.9.1');
      expect(libs[1].direct, isFalse);
      expect(libs[1].sha256, isNull, reason: 'malformed hash dropped');
      expect(libs[2].kind, LibraryKind.postQuantum);
    });

    test('invalid YAML throws, empty lock returns nothing', () {
      expect(
        () => scanLockfile('l', 'packages: [unclosed'),
        throwsA(isA<Exception>()),
      );
      expect(scanLockfile('l', 'sdks: {}'), isEmpty);
    });
  });
}

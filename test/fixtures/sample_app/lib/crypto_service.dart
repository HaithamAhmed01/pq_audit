import 'package:pointycastle/export.dart';
import 'package:cryptography/cryptography.dart';
import 'package:dart_jsonwebtoken/dart_jsonwebtoken.dart';

// RSASigner in a comment must not match. ECDSASigner neither.
/* X25519() in a block comment */
class CryptoService {
  final signer = RSASigner(SHA256Digest(), '0609608648016503040201');
  final ecdsa = ECDSASigner(SHA256Digest());
  final kx = X25519();
  final ed = Ed25519();
  final registry = Signer('SHA-256/ECDSA');
  String sign(JWT jwt, key) => jwt.sign(key, algorithm: JWTAlgorithm.RS256);
  final header = {'alg': 'ES256'};
  final note = 'we use RSASigner here'; // inside a string: not an identifier
  final pq = MlKem768();
  final hybrid = 'X-Wing';
}

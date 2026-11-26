# Example

```sh
dart run pq_audit path/to/flutter_app --cbom cbom.cdx.json --sarif pq_audit.sarif
```

```
pq_audit: sample_app (7 files scanned)

CRITICAL (4)
  android/app/src/main/kotlin/com/example/KeyStore.kt:11:17  PQA001 RSA  [Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding")]
  lib/crypto_service.dart:10:14  PQA001 X25519  [cryptography X25519]
  ...
HIGH (12)
  ios/Runner/Keys.swift:6:33  PQA002 ECDSA  [P256.Signing]
  lib/crypto_service.dart:13:70  PQA002 RSA signature (PKCS#1 v1.5 / PSS)  [JWT algorithm RS256]
  ...

Post-quantum / hybrid in use: ML-DSA-65, ML-KEM-768, X-Wing (ML-KEM-768 + X25519)
Crypto packages: pointycastle 3.9.1, cryptography 2.7.0, pqcrypto 0.4.0 (PQ)
```

See `example/github_workflow.yml` for GitHub code scanning.

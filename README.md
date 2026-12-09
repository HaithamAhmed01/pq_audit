# pq_audit

A Cryptography Bill of Materials (CBOM) scanner for Dart and Flutter projects.

Before migrating an app to post-quantum cryptography you need to know where
it uses cryptography today. `pq_audit` scans Dart code, the native
`android/` and `ios/` code, network security configs and `pubspec.lock`, and
writes:

- a **CycloneDX 1.6 CBOM** (validated against the official schema in CI),
- a **SARIF 2.1.0** log for GitHub code scanning,
- a terminal summary with a **quantum-risk score** per finding.

```sh
dart pub add --dev pq_audit
dart run pq_audit --cbom cbom.cdx.json --sarif pq_audit.sarif
```

## What it detects

| Where | What |
|---|---|
| Dart | `pointycastle`, `cryptography`, `webcrypto`, `encrypt`, `fast_rsa`, `basic_utils`, `crypto` (MD5/SHA-1); JWT/JOSE `alg` values (`RS256`, `ES256`, `EdDSA`, `RSA-OAEP`, `ECDH-ES`…); TLS trust hooks and pinning packages; post-quantum names (`ML-KEM-*`, `ML-DSA-*`, `SLH-DSA`, X-Wing, Kyber, Dilithium) as inventory |
| Kotlin / Java | JCA `getInstance` for `KeyPairGenerator`, `Signature`, `KeyAgreement`, `Cipher`, `KeyFactory`, `KeyGenerator`, `MessageDigest`; Android Keystore `KeyProperties`; OkHttp `CertificatePinner` |
| Swift / Obj-C | CryptoKit (`P256/P384/P521`, `Curve25519`, `Insecure`, HPKE suites, `SecureEnclave`, `MLKEM*`, `MLDSA*`, X-Wing); Security.framework `kSecAttrKeyType*` and `kSecKeyAlgorithm*`; CommonCrypto; Alamofire/TrustKit pinning |
| Config | `res/xml/*` `<pin-set>`; `Info.plist` `NSPinnedDomains` |
| `pubspec.lock` | Crypto packages, with version, purl and the pub archive SHA-256 |

## Rules and scores

Scores use the 0–10 scale GitHub reads from `security-severity`.

| Rule | Meaning | Score |
|---|---|---|
| `PQA001` | Quantum-vulnerable key exchange / encryption (RSA-OAEP, ECDH, X25519, DH) | 9.0 critical |
| `PQA004` | Classically broken (MD5, SHA-1, DES/3DES, RC4) | 7.5 high |
| `PQA002` | Quantum-vulnerable signature (RSA, ECDSA, Ed25519, DSA) | 7.0 high |
| `PQA003` | RSA / EC key whose use could not be determined | 6.0 medium |
| `PQA005` | Certificate / public-key pin to rotate during migration | 3.0 low |

Key exchange scores above signatures because of *harvest-now-decrypt-later*:
traffic recorded today can be decrypted once a quantum computer exists, while
a signature only has to resist forgery until it is verified.

Post-quantum and hybrid use is recorded in the CBOM as inventory and never
raises an alert.

## Verdict

Every scan ends with one verdict, also written to the SARIF run
(`properties.pqAuditVerdict`) and the CBOM (`metadata.properties`,
`pq_audit:verdict`):

| Verdict | Meaning |
|---|---|
| `VULNERABLE` | Classical or broken cryptography was found. |
| `UNVERIFIED` | Nothing classical was found, but readiness cannot be shown: no post-quantum use detected, the scan was incomplete, or a classical package sits in `pubspec.lock` with no traced use. The reasons are listed. |
| `PQ-READY` | Post-quantum use found, nothing classical, complete scan, no untraced classical package. |

An empty result is `UNVERIFIED`, never safe. `PQ-READY` is the strongest
claim a static scan can make. It does **not** cover TLS inside dependencies
and the OS, algorithms chosen at runtime, or the server side (see "Limits").

## CI

```sh
dart run pq_audit --sarif pq_audit.sarif --fail-on critical
dart run pq_audit --require-pq-ready   # gate on the verdict
```

Exit codes: `0` clean or below `--fail-on`, `1` a finding reached
`--fail-on` or `--require-pq-ready` was given and the verdict is not
`PQ-READY`, `2` usage or I/O error. On pull requests from forks, install the tool with
`dart pub global activate pq_audit <version>` instead of `dart run`:
`dart run` resolves the PR's own `pubspec.yaml`, which the PR author can
point at a package they control. A GitHub Actions example that uploads
the SARIF to code scanning is in
[`example/github_workflow.yml`](example/github_workflow.yml).

## What this tool guarantees

- **Read-only and offline.** It never runs `pub get`, never executes or
  compiles project code, and makes no network requests.
- **No source text in reports.** Findings carry a path, line, column and the
  name of the matched API. Values taken from string literals are included only
  when they look like an algorithm name (`[A-Za-z0-9_./+-]{1,40}`), otherwise
  they are `<redacted>`. A SARIF upload cannot leak a secret from a line it
  flagged.
- **Stays inside the project.** Symlinks (files and directories, including
  `pubspec.yaml`) are never followed, so a link cannot pull files from outside the root into a report.
- **Bounded.** Files over 2 MiB are skipped and the walk stops after
  `--max-files` (default 100 000); both are reported as warnings, so an
  incomplete scan is never shown as a clean one.
- **Safe report writes.** `--cbom` / `--sarif` refuse a symlinked target or
  a symlinked directory inside the working directory, and write atomically.
  A repository cannot redirect the report onto another file.
- **Terminal-safe.** Control characters in file names and package names are
  stripped from terminal output; SARIF URIs are percent-encoded.
- **Few dependencies.** Only `analyzer`, `args`, `path` and `yaml`, all
  published by the Dart team.

## Limits — what it does not guarantee

A report without findings means *no direct use of a known API was found*,
and its verdict is `UNVERIFIED`. Even `PQ-READY` does not mean the app is
quantum-safe.

- **Static, syntactic matching.** Dart is parsed with the analyzer (comments
  and strings are told apart from code), but types are not resolved. Kotlin,
  Java, Swift and Objective-C use pattern rules after comments are removed.
  An algorithm chosen at runtime, built by string concatenation, or passed
  through a constant defined elsewhere is missed.
- **Direct use only.** Crypto inside dependencies (including the TLS stack of
  `dart:io`, `http`, `dio`, OkHttp, URLSession) is not traced. Packages are
  listed from `pubspec.lock`; their internals are not scanned.
- **Generic names are gated.** `X25519`, `Ecdh`, `RSA` and similar are reported
  only when the file, or the library a `part` file belongs to, imports the
  library that defines them. Code that re-exports those classes through its
  own library is missed, and so is a part declared with
  `part of some.library.name;` instead of a URI.
- **Symmetric primitives are not inventoried** in this version (AES, SHA-2,
  HMAC), except the classically broken ones.
- **Not a substitute** for a cryptographic review, a TLS configuration test
  or a dynamic analysis.

## Programmatic use

```dart
import 'package:pq_audit/pq_audit.dart';

final result = const ProjectScanner().scan('path/to/app');
final cbom = buildCbom(result);   // Map, encode with jsonEncode
final sarif = buildSarif(result);
print(buildText(result));
```

## Roadmap

- Resolved-type analysis for Dart (catches re-exports and aliases).
- Symmetric-algorithm inventory and key sizes.
- `analysis_server_plugin` lint rules (for example: new RSA use needs an ADR).
- Baseline file to suppress accepted findings.

## Reporting a vulnerability

See [SECURITY.md](SECURITY.md).

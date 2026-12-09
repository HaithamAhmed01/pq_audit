import 'dart:math';

import '../algorithm.dart';
import '../finding.dart';
import '../project_scanner.dart';
import '../version.dart';

/// Builds a CycloneDX 1.6 CBOM (JSON) from a scan.
///
/// One `cryptographic-asset` component per algorithm, with every occurrence as
/// `evidence.occurrences`; one `library` component per crypto package from the
/// lockfiles, linked to the algorithms it `provides` when they were found.
Map<String, Object?> buildCbom(ScanResult result, {DateTime? now}) {
  final byAlgorithm = <String, List<Finding>>{};
  for (final f in result.findings) {
    final a = f.algorithm;
    if (a != null) (byAlgorithm[a.id] ??= []).add(f);
  }

  final components = <Map<String, Object?>>[];
  final found = <String>{};
  for (final entry in byAlgorithm.entries) {
    final a = entry.value.first.algorithm!;
    found.add(a.id);
    components.add({
      'type': 'cryptographic-asset',
      'bom-ref': _algRef(a),
      'name': a.name,
      'cryptoProperties': {
        'assetType': 'algorithm',
        'algorithmProperties': {
          'primitive': a.primitive.cyclonedx,
          if (a.parameterSet != null) 'parameterSetIdentifier': a.parameterSet,
          'nistQuantumSecurityLevel': a.nistQuantumLevel,
        },
        if (a.oid != null) 'oid': a.oid,
      },
      'evidence': {
        'occurrences': [
          for (final f in entry.value)
            {
              'location': f.path,
              'line': f.line,
              'offset': f.column,
              'additionalContext': f.detector,
            },
        ],
      },
      'properties': [
        {'name': 'pq_audit:quantumRisk', 'value': a.risk.name},
        {'name': 'pq_audit:riskScore', 'value': a.riskScore.toStringAsFixed(1)},
      ],
    });
  }

  final seenLibs = <String>{};
  final dependencies = <Map<String, Object?>>[];
  for (final lib in result.libraries) {
    if (!seenLibs.add(lib.purl)) continue;
    final ref = 'lib:${lib.purl}';
    components.add({
      'type': 'library',
      'bom-ref': ref,
      'name': lib.name,
      'version': lib.version,
      'purl': lib.purl,
      'scope': 'required',
      if (lib.sha256 != null)
        'hashes': [
          {'alg': 'SHA-256', 'content': lib.sha256},
        ],
      'properties': [
        {'name': 'pq_audit:libraryKind', 'value': lib.kind.name},
        {'name': 'pq_audit:direct', 'value': '${lib.direct}'},
        {'name': 'pq_audit:lockfile', 'value': lib.lockfile},
      ],
    });
    final provides = [
      for (final a in lib.provides)
        if (found.contains(a.id)) _algRef(a),
    ];
    if (provides.isNotEmpty) {
      dependencies.add({'ref': ref, 'provides': provides});
    }
  }

  return {
    'bomFormat': 'CycloneDX',
    'specVersion': '1.6',
    'serialNumber': 'urn:uuid:${_uuidV4()}',
    'version': 1,
    'metadata': {
      'timestamp': (now ?? DateTime.now()).toUtc().toIso8601String(),
      'tools': {
        'components': [
          {
            'type': 'application',
            'name': 'pq_audit',
            'version': packageVersion,
          },
        ],
      },
      'component': {
        'type': 'application',
        'bom-ref': 'app',
        'name': result.projectName,
        if (result.projectVersion != null) 'version': result.projectVersion,
      },
      'properties': [
        {'name': 'pq_audit:verdict', 'value': result.verdict.label},
      ],
    },
    'components': components,
    if (dependencies.isNotEmpty) 'dependencies': dependencies,
  };
}

String _algRef(Algorithm a) => 'crypto:algorithm:${a.id}';

/// RFC 4122 version 4 UUID from a CSPRNG.
String _uuidV4() {
  final r = Random.secure();
  final b = List<int>.generate(16, (_) => r.nextInt(256));
  b[6] = (b[6] & 0x0f) | 0x40;
  b[8] = (b[8] & 0x3f) | 0x80;
  final h = b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();
  return '${h.substring(0, 8)}-${h.substring(8, 12)}-${h.substring(12, 16)}-'
      '${h.substring(16, 20)}-${h.substring(20)}';
}

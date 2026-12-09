import '../finding.dart';
import '../project_scanner.dart';
import '../version.dart';

/// Builds a SARIF 2.1.0 log for GitHub code scanning.
///
/// Only findings with a rule are results; post-quantum use is inventory and
/// lives in the CBOM. Messages carry the detector name, never source text.
Map<String, Object?> buildSarif(ScanResult result) {
  final issues = result.issues;
  final rules = Rule.values;
  // Numbered per key, so two identical calls in one file stay two alerts
  // while the fingerprint still survives line shifts.
  final counts = <String, int>{};
  String fingerprint(Finding f) {
    final key =
        '${f.effectiveRule!.id}:${f.path}:${f.algorithm?.id ?? 'pin'}:${f.detector}';
    return '$key:${counts.update(key, (n) => n + 1, ifAbsent: () => 1)}';
  }

  return {
    r'$schema': 'https://json.schemastore.org/sarif-2.1.0.json',
    'version': '2.1.0',
    'runs': [
      {
        'tool': {
          'driver': {
            'name': 'pq_audit',
            'version': packageVersion,
            'semanticVersion': packageVersion,
            'informationUri': 'https://pub.dev/packages/pq_audit',
            'rules': [
              for (final r in rules)
                {
                  'id': r.id,
                  'name': r.name,
                  'shortDescription': {'text': r.title},
                  'fullDescription': {'text': r.help},
                  'help': {'text': r.help},
                  'defaultConfiguration': {'level': _level(r.score)},
                  'properties': {
                    'security-severity': r.score.toStringAsFixed(1),
                    'tags': ['security', 'cryptography', 'post-quantum'],
                    'precision': 'high',
                  },
                },
            ],
          },
        },
        'properties': {'pqAuditVerdict': result.verdict.label},
        'results': [
          for (final f in issues)
            {
              'ruleId': f.effectiveRule!.id,
              'ruleIndex': rules.indexOf(f.effectiveRule!),
              'level': _level(f.riskScore),
              'message': {'text': _message(f)},
              'locations': [
                {
                  'physicalLocation': {
                    'artifactLocation': {
                      'uri': Uri(path: f.path).toString(),
                      'uriBaseId': '%SRCROOT%',
                    },
                    'region': {'startLine': f.line, 'startColumn': f.column},
                  },
                },
              ],
              'partialFingerprints': {'pqAudit/v1': fingerprint(f)},
              'properties': {
                'quantumRiskScore': f.riskScore,
                'confidence': f.confidence.name,
                'source': f.source.name,
              },
            },
        ],
      },
    ],
  };
}

String _message(Finding f) {
  final a = f.algorithm;
  final what = a == null ? f.detector : '${a.name} via ${f.detector}';
  return '$what. Quantum-risk score ${f.riskScore.toStringAsFixed(1)} '
      '(${f.severity.name}), confidence ${f.confidence.name}.';
}

String _level(double score) => score >= 7.0
    ? 'error'
    : score >= 4.0
    ? 'warning'
    : 'note';

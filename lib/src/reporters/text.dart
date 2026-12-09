import '../finding.dart';
import '../project_scanner.dart';
import '../scanners/lockfile_scanner.dart';

/// Human-readable summary for the terminal.
String buildText(ScanResult result) {
  final b = StringBuffer();
  final issues = result.issues;
  final inventory = result.findings.where((f) => f.effectiveRule == null);
  b.writeln(
    'pq_audit: ${result.projectName} '
    '(${result.filesScanned} files scanned)',
  );
  b.writeln();

  if (issues.isEmpty) {
    b.writeln('No direct use of classical or broken cryptography detected.');
  } else {
    for (final s in Severity.values.reversed) {
      final group = issues.where((f) => f.severity == s).toList();
      if (group.isEmpty) continue;
      b.writeln('${s.name.toUpperCase()} (${group.length})');
      for (final f in group) {
        final what = f.algorithm?.name ?? f.effectiveRule!.title;
        b.writeln(
          '  ${f.path}:${f.line}:${f.column}  '
          '${f.effectiveRule!.id} $what  [${f.detector}]'
          '${f.confidence == Confidence.high ? '' : ' (${f.confidence.name} confidence)'}',
        );
      }
      b.writeln();
    }
  }

  final pq = inventory.map((f) => f.algorithm!).toSet();
  if (pq.isNotEmpty) {
    b.writeln(
      'Post-quantum / hybrid in use: '
      '${pq.map((a) => a.name).join(', ')}',
    );
  }
  final libs = result.libraries;
  if (libs.isNotEmpty) {
    b.writeln(
      'Crypto packages: ${libs.map((l) => '${l.name} ${l.version}'
          '${l.kind == LibraryKind.postQuantum ? ' (PQ)' : ''}').toSet().join(', ')}',
    );
  }
  for (final w in result.warnings) {
    b.writeln('warning: $w');
  }
  b.writeln();
  b.writeln('Verdict: ${result.verdict.label}');
  if (result.verdict == Verdict.unverified) {
    for (final g in result.gaps) {
      b.writeln('  - $g');
    }
  }
  if (result.verdict == Verdict.pqReady) {
    b.writeln(
      '  Not covered: TLS inside dependencies and the OS, algorithms chosen '
      'at runtime, the server side.',
    );
  }
  b.writeln(
    'Max severity: ${result.maxSeverity.name}. '
    'Static analysis finds direct API use only; see README "Limits".',
  );
  return _clean(b.toString());
}

/// Strips control characters (newline kept) so a hostile file name or pubspec cannot inject
/// terminal escape sequences into CI logs.
String _clean(String s) =>
    s.replaceAll(RegExp(r'[\u0000-\u0009\u000b-\u001f\u007f-\u009f]'), '?');

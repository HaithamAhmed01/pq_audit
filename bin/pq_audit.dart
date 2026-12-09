import 'dart:convert';
import 'dart:io';

import 'package:args/args.dart';
import 'package:pq_audit/pq_audit.dart';
import 'package:pq_audit/src/safe_write.dart';

/// Exit codes: 0 clean or below threshold, 1 findings at or above
/// `--fail-on` or a verdict short of PQ-READY under `--require-pq-ready`,
/// 2 usage or I/O error.
Future<void> main(List<String> args) async {
  exitCode = await run(args, stdout, stderr);
}

Future<int> run(List<String> args, IOSink out, IOSink err) async {
  final parser = ArgParser()
    ..addOption('cbom', valueHelp: 'file', help: 'Write a CycloneDX 1.6 CBOM.')
    ..addOption('sarif', valueHelp: 'file', help: 'Write a SARIF 2.1.0 log.')
    ..addOption(
      'fail-on',
      allowed: ['none', 'low', 'medium', 'high', 'critical'],
      defaultsTo: 'none',
      help: 'Exit 1 when a finding reaches this severity.',
    )
    ..addFlag(
      'require-pq-ready',
      negatable: false,
      help: 'Exit 1 unless the verdict is PQ-READY.',
    )
    ..addOption('max-files', defaultsTo: '100000', help: 'File count limit.')
    ..addFlag('quiet', abbr: 'q', negatable: false, help: 'No text report.')
    ..addFlag('version', negatable: false)
    ..addFlag('help', abbr: 'h', negatable: false);

  final ArgResults opts;
  try {
    opts = parser.parse(args);
  } on FormatException catch (e) {
    err.writeln('${e.message}\n\n${_usage(parser)}');
    return 2;
  }
  if (opts.flag('help')) {
    out.writeln(_usage(parser));
    return 0;
  }
  if (opts.flag('version')) {
    out.writeln(packageVersion);
    return 0;
  }
  if (opts.rest.length > 1) {
    err.writeln('Expected at most one project path.\n\n${_usage(parser)}');
    return 2;
  }
  final maxFiles = int.tryParse(opts.option('max-files')!);
  if (maxFiles == null || maxFiles < 1) {
    err.writeln('--max-files must be a positive integer.');
    return 2;
  }

  final ScanResult result;
  try {
    result = ProjectScanner(maxFiles: maxFiles)
        .scan(opts.rest.isEmpty ? '.' : opts.rest.single);
  } on ArgumentError catch (e) {
    err.writeln('pq_audit: ${e.message}: ${e.invalidValue}');
    return 2;
  }

  const encoder = JsonEncoder.withIndent('  ');
  try {
    if (opts.option('cbom') case final path?) {
      writeReportFile(path, '${encoder.convert(buildCbom(result))}\n');
    }
    if (opts.option('sarif') case final path?) {
      writeReportFile(path, '${encoder.convert(buildSarif(result))}\n');
    }
  } on FileSystemException catch (e) {
    err.writeln('pq_audit: cannot write ${e.path}: ${e.message}');
    return 2;
  }

  if (!opts.flag('quiet')) out.write(buildText(result));

  final threshold = Severity.values.byName(opts.option('fail-on')!);
  final failed =
      (threshold != Severity.none &&
          result.maxSeverity.index >= threshold.index) ||
      (opts.flag('require-pq-ready') && result.verdict != Verdict.pqReady);
  return failed ? 1 : 0;
}

String _usage(ArgParser parser) =>
    'Usage: dart run pq_audit [project-dir] [options]\n\n${parser.usage}';

// Each test spawns the CLI in JIT mode; slow CI runners exceed the 30 s default.
@Timeout(Duration(minutes: 3))
library;

import 'dart:convert';
import 'dart:io';

import 'package:path/path.dart' as p;
import 'package:pq_audit/pq_audit.dart';
import 'package:test/test.dart';
import 'package:yaml/yaml.dart';

Future<ProcessResult> cli(List<String> args) =>
    Process.run(Platform.resolvedExecutable, ['bin/pq_audit.dart', ...args]);

void main() {
  test('writes CBOM and SARIF, exits 1 at threshold', () async {
    final tmp = Directory.systemTemp.createTempSync('pq_cli_');
    addTearDown(() => tmp.deleteSync(recursive: true));
    final cbom = p.join(tmp.path, 'out.cdx.json');
    final sarif = p.join(tmp.path, 'out.sarif');
    final r = await cli([
      'test/fixtures/sample_app',
      '--cbom',
      cbom,
      '--sarif',
      sarif,
      '--fail-on',
      'critical',
      '-q',
    ]);
    expect(r.exitCode, 1, reason: '${r.stderr}');
    expect(r.stdout, isEmpty);
    expect(
      (jsonDecode(File(cbom).readAsStringSync()) as Map)['specVersion'],
      '1.6',
    );
    expect(
      (jsonDecode(File(sarif).readAsStringSync()) as Map)['version'],
      '2.1.0',
    );
  });

  test('symlinked report path is refused with exit 2', () async {
    final tmp = Directory.systemTemp.createTempSync('pq_cli_link_');
    addTearDown(() => tmp.deleteSync(recursive: true));
    final victim = File(p.join(tmp.path, 'victim'))..writeAsStringSync('keep');
    final link = p.join(tmp.path, 'out.sarif');
    Link(link).createSync(victim.path);
    final r = await cli(['test/fixtures/sample_app', '--sarif', link, '-q']);
    expect(r.exitCode, 2);
    expect(r.stderr, contains('symlink'));
    expect(victim.readAsStringSync(), 'keep');
  });

  test('default fail-on none exits 0', () async {
    final r = await cli(['test/fixtures/sample_app', '-q']);
    expect(r.exitCode, 0);
  });

  test('--require-pq-ready exits 1 unless PQ-READY', () async {
    final r = await cli(['test/fixtures/sample_app', '--require-pq-ready']);
    expect(r.exitCode, 1);
    expect(r.stdout, contains('Verdict: VULNERABLE'));
  });

  test('usage errors exit 2', () async {
    expect((await cli(['--fail-on', 'bogus'])).exitCode, 2);
    expect((await cli(['a', 'b'])).exitCode, 2);
    expect((await cli(['--max-files', '0'])).exitCode, 2);
    expect((await cli(['does/not/exist'])).exitCode, 2);
    expect(
      (await cli(['.', '--cbom', '/no/such/dir/x.json', '-q'])).exitCode,
      2,
    );
  });

  test('version matches pubspec', () async {
    final pubspec = loadYaml(File('pubspec.yaml').readAsStringSync()) as Map;
    expect(packageVersion, pubspec['version']);
    expect(
      ((await cli(['--version'])).stdout as String).trim(),
      packageVersion,
    );
  });
}

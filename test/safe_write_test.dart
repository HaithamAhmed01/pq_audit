import 'dart:io';

import 'package:path/path.dart' as p;
import 'package:pq_audit/src/safe_write.dart';
import 'package:test/test.dart';

void main() {
  late Directory tmp;
  late String repo;
  late File victim;
  setUp(() {
    tmp = Directory.systemTemp.createTempSync('pq_write_');
    repo = p.join(tmp.path, 'repo');
    Directory(repo).createSync();
    victim = File(p.join(tmp.path, 'victim.txt'))..writeAsStringSync('keep');
  });
  tearDown(() => tmp.deleteSync(recursive: true));

  test('writes and overwrites a regular file, leaves no temp files', () {
    final out = p.join(repo, 'out.sarif');
    writeReportFile(out, 'one', base: repo);
    writeReportFile(out, 'two', base: repo);
    expect(File(out).readAsStringSync(), 'two');
    expect(Directory(repo).listSync(), hasLength(1));
  });

  test('refuses a symlinked target and leaves its target untouched', () {
    final out = p.join(repo, 'out.sarif');
    Link(out).createSync(victim.path);
    expect(
      () => writeReportFile(out, 'x', base: repo),
      throwsA(isA<FileSystemException>()),
    );
    expect(victim.readAsStringSync(), 'keep');
  });

  test('refuses a symlinked directory inside the base', () {
    final outside = Directory(p.join(tmp.path, 'outside'))..createSync();
    Link(p.join(repo, 'reports')).createSync(outside.path);
    expect(
      () => writeReportFile(
        p.join(repo, 'reports', 'out.sarif'),
        'x',
        base: repo,
      ),
      throwsA(isA<FileSystemException>()),
    );
    expect(outside.listSync(), isEmpty);
  });

  test('refuses a directory target', () {
    expect(
      () => writeReportFile(repo, 'x', base: tmp.path),
      throwsA(isA<FileSystemException>()),
    );
  });

  test('paths outside the base are trusted', () {
    final out = p.join(tmp.path, 'out.sarif');
    writeReportFile(out, 'ok', base: repo);
    expect(File(out).readAsStringSync(), 'ok');
  });
}

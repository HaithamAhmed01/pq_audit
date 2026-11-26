import 'dart:convert';
import 'dart:io';

import 'package:path/path.dart' as p;
import 'package:yaml/yaml.dart';

import 'finding.dart';
import 'scanners/dart_scanner.dart';
import 'scanners/lockfile_scanner.dart';
import 'scanners/native_scanner.dart';

/// Result of scanning one project.
final class ScanResult {
  ScanResult({
    required this.root,
    required this.projectName,
    required this.projectVersion,
    required this.findings,
    required this.libraries,
    required this.filesScanned,
    required this.warnings,
  });

  final String root;
  final String projectName;
  final String? projectVersion;
  final List<Finding> findings;
  final List<CryptoLibrary> libraries;
  final int filesScanned;

  /// Files skipped or unreadable. Reported so a clean result is never
  /// mistaken for a complete one.
  final List<String> warnings;

  List<Finding> get issues =>
      findings.where((f) => f.effectiveRule != null).toList();

  Severity get maxSeverity => issues.fold(
    Severity.none,
    (m, f) => f.severity.index > m.index ? f.severity : m,
  );
}

/// Walks a project and runs every scanner.
///
/// Read-only and offline: never follows symlinks (a link cannot pull files
/// from outside the root into the report), never executes project code, and
/// bounds file size and count so a hostile repository cannot exhaust memory.
final class ProjectScanner {
  const ProjectScanner({
    this.maxFileBytes = 2 * 1024 * 1024,
    this.maxFiles = 100000,
    this.excludeDirs = defaultExcludeDirs,
  });

  final int maxFileBytes;
  final int maxFiles;
  final Set<String> excludeDirs;

  static const defaultExcludeDirs = {
    '.git',
    '.dart_tool',
    '.idea',
    '.gradle',
    '.pub-cache',
    '.symlinks',
    '.fvm',
    'build',
    'Pods',
    'DerivedData',
    'node_modules',
    'ephemeral',
  };

  ScanResult scan(String rootPath) {
    final root = p.normalize(p.absolute(rootPath));
    if (FileSystemEntity.typeSync(root, followLinks: false) !=
        FileSystemEntityType.directory) {
      throw ArgumentError.value(rootPath, 'rootPath', 'not a directory');
    }
    final findings = <Finding>[];
    final libraries = <CryptoLibrary>[];
    final warnings = <String>[];
    var files = 0;

    const dart = DartScanner();
    const native = NativeScanner();

    final pending = <Directory>[Directory(root)];
    while (pending.isNotEmpty) {
      final dir = pending.removeLast();
      final List<FileSystemEntity> entries;
      try {
        entries = dir.listSync(followLinks: false)
          ..sort((a, b) => a.path.compareTo(b.path));
      } on FileSystemException catch (e) {
        warnings.add('${_rel(root, dir.path)}: cannot list (${e.message})');
        continue;
      }
      for (final e in entries) {
        final name = p.basename(e.path);
        if (e is Directory) {
          if (!excludeDirs.contains(name)) pending.add(e);
          continue;
        }
        if (e is! File) continue; // Links are never followed.
        final rel = _rel(root, e.path);
        final isDart = name.endsWith('.dart');
        final isLock = name == 'pubspec.lock';
        if (!isDart && !isLock && !NativeScanner.handles(rel)) continue;

        if (++files > maxFiles) {
          warnings.add('stopped after $maxFiles files; raise --max-files');
          return _result(root, findings, libraries, files - 1, warnings);
        }
        final String content;
        try {
          if (e.lengthSync() > maxFileBytes) {
            warnings.add('$rel: skipped, larger than $maxFileBytes bytes');
            continue;
          }
          content = utf8.decode(e.readAsBytesSync(), allowMalformed: true);
        } on FileSystemException catch (err) {
          warnings.add('$rel: cannot read (${err.message})');
          continue;
        }
        try {
          if (isDart) {
            findings.addAll(dart.scan(rel, content));
          } else if (isLock) {
            libraries.addAll(scanLockfile(rel, content));
          } else {
            findings.addAll(native.scan(rel, content));
          }
        } on Exception catch (err) {
          warnings.add('$rel: not scanned (${_describe(err)})');
        }
      }
    }
    return _result(root, findings, libraries, files, warnings);
  }

  ScanResult _result(
    String root,
    List<Finding> findings,
    List<CryptoLibrary> libraries,
    int files,
    List<String> warnings,
  ) {
    findings.sort((a, b) {
      final c = a.path.compareTo(b.path);
      if (c != 0) return c;
      final l = a.line.compareTo(b.line);
      return l != 0 ? l : a.column.compareTo(b.column);
    });
    final (name, version) = _readPubspec(root, maxFileBytes);
    return ScanResult(
      root: root,
      projectName: name,
      projectVersion: version,
      findings: findings,
      libraries: libraries,
      filesScanned: files,
      warnings: warnings,
    );
  }
}

String _rel(String root, String path) =>
    p.posix.joinAll(p.split(p.relative(path, from: root)));

/// Names an exception by type and position only. Parser messages quote the
/// offending source line, which must not reach a report.
String _describe(Exception err) {
  if (err is YamlException) {
    final start = err.span?.start;
    return start == null
        ? 'invalid YAML'
        : 'invalid YAML at ${start.line + 1}:${start.column + 1}';
  }
  return err.runtimeType.toString();
}

/// Reads the project name and version. Same rules as the walk: a symlinked
/// or oversized `pubspec.yaml` is ignored, so a link cannot pull another
/// file's `name`/`version` into a report.
(String, String?) _readPubspec(String root, int maxFileBytes) {
  final fallback = p.basename(root);
  final path = p.join(root, 'pubspec.yaml');
  if (FileSystemEntity.typeSync(path, followLinks: false) !=
      FileSystemEntityType.file) {
    return (fallback, null);
  }
  final file = File(path);
  try {
    if (file.lengthSync() > maxFileBytes) return (fallback, null);
    final doc = loadYaml(file.readAsStringSync());
    if (doc is! YamlMap) return (fallback, null);
    final name = doc['name'];
    final version = doc['version'];
    return (name is String ? name : fallback, version?.toString());
  } on Exception {
    return (fallback, null);
  }
}

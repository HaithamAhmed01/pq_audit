import 'dart:io';
import 'dart:math';

import 'package:path/path.dart' as p;

/// Writes a report without following symlinks planted in the repository.
///
/// In CI the scanned repository (and so the working directory) can be
/// attacker-controlled, for example a pull request from a fork. A symlink at
/// the report path, or a symlinked directory on the way to it, would
/// otherwise redirect the write onto any file the runner can modify. So:
///
/// - the target itself must not be a symlink or a directory;
/// - no directory between [base] (default: the working directory) and the
///   target may be a symlink; directories outside [base], such as `/tmp` or
///   `$RUNNER_TEMP`, are chosen by the workflow author and trusted;
/// - content goes to an exclusively created temporary file that is renamed
///   over the target, and `rename` replaces a directory entry rather than
///   following it, so a link swapped in after the checks is overwritten, not
///   followed.
///
/// Throws [FileSystemException] when a check fails.
void writeReportFile(String path, String content, {String? base}) {
  final target = p.normalize(p.absolute(path));
  final root = p.normalize(p.absolute(base ?? Directory.current.path));

  final type = FileSystemEntity.typeSync(target, followLinks: false);
  if (type == FileSystemEntityType.link) {
    throw FileSystemException('refusing to write through a symlink', path);
  }
  if (type == FileSystemEntityType.directory) {
    throw FileSystemException('is a directory', path);
  }
  if (p.isWithin(root, target)) {
    var dir = p.dirname(target);
    while (p.isWithin(root, dir)) {
      if (FileSystemEntity.isLinkSync(dir)) {
        throw FileSystemException(
          'refusing to write through symlinked directory $dir',
          path,
        );
      }
      dir = p.dirname(dir);
    }
  }

  final suffix = Random.secure().nextInt(1 << 32).toRadixString(16);
  final temp = File(
    p.join(p.dirname(target), '.${p.basename(target)}.$suffix.tmp'),
  );
  temp.createSync(exclusive: true);
  try {
    temp.writeAsStringSync(content, flush: true);
    temp.renameSync(target);
  } catch (_) {
    if (temp.existsSync()) temp.deleteSync();
    rethrow;
  }
}

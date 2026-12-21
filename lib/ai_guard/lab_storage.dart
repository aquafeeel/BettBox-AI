import 'dart:convert';
import 'dart:io';

import 'package:path/path.dart' as path;

// This selects UI storage only. It never authorizes a service operation.
bool isLabAcceptanceStorageManifest(Object? value) {
  if (value is! Map<String, Object?>) return false;
  final revision = value['source_commit'];
  return value['schema'] == 1 &&
      value['development_only'] == true &&
      value['lab_acceptance'] == true &&
      value['source_dirty'] == false &&
      value['service'] == 'BettBoxAIGuardService' &&
      value['managed_proxy_port'] == 17890 &&
      revision is String &&
      RegExp(r'^[0-9a-f]{40}$').hasMatch(revision);
}

bool usesLabUserData(
  Directory applicationDirectory, {
  required bool isWindows,
}) {
  if (!isWindows) return false;
  final metadata = File(
    path.join(applicationDirectory.path, 'claudeguard', 'build-info.json'),
  );
  RandomAccessFile? input;
  try {
    if (FileSystemEntity.typeSync(metadata.path, followLinks: false) !=
        FileSystemEntityType.file) {
      return false;
    }
    const maxBytes = 64 * 1024;
    input = metadata.openSync();
    if (input.lengthSync() > maxBytes) return false;
    final bytes = input.readSync(maxBytes + 1);
    if (bytes.length > maxBytes) return false;
    return isLabAcceptanceStorageManifest(jsonDecode(utf8.decode(bytes)));
  } on FileSystemException {
    return false;
  } on FormatException {
    return false;
  } finally {
    input?.closeSync();
  }
}

Directory labUserDataDirectory(Directory applicationSupportDirectory) =>
    Directory(
      path.join(
        applicationSupportDirectory.parent.path,
        'BettBox-AI Lab Acceptance',
      ),
    );

import 'dart:convert';
import 'dart:io';

import 'package:bett_box/ai_guard/lab_storage.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as path;

void main() {
  Map<String, Object?> manifest() => {
    'schema': 1,
    'development_only': true,
    'lab_acceptance': true,
    'source_dirty': false,
    'source_commit': 'a' * 40,
    'service': 'BettBoxAIGuardService',
    'managed_proxy_port': 17890,
  };

  test('only an explicit clean lab manifest selects isolated user data', () {
    expect(isLabAcceptanceStorageManifest(manifest()), isTrue);
    for (final key in ['development_only', 'lab_acceptance']) {
      expect(
        isLabAcceptanceStorageManifest({...manifest(), key: false}),
        isFalse,
      );
      expect(
        isLabAcceptanceStorageManifest({...manifest(), key: 'true'}),
        isFalse,
      );
    }
    expect(
      isLabAcceptanceStorageManifest({...manifest(), 'source_dirty': true}),
      isFalse,
    );
    expect(
      isLabAcceptanceStorageManifest({...manifest(), 'schema': 2}),
      isFalse,
    );
    expect(
      isLabAcceptanceStorageManifest({
        ...manifest(),
        'service': 'OtherService',
      }),
      isFalse,
    );
    expect(
      isLabAcceptanceStorageManifest({...manifest(), 'source_commit': 'bad'}),
      isFalse,
    );
    expect(
      isLabAcceptanceStorageManifest({
        ...manifest(),
        'managed_proxy_port': 7890,
      }),
      isFalse,
    );
    expect(isLabAcceptanceStorageManifest(null), isFalse);
    expect(isLabAcceptanceStorageManifest([]), isFalse);
  });

  test('lab configuration is a sibling of the ordinary per-user directory', () {
    final ordinary = Directory(path.join(Directory.systemTemp.path, 'Bettbox'));
    final lab = labUserDataDirectory(ordinary);
    expect(
      lab.path,
      path.join(ordinary.parent.path, 'BettBox-AI Lab Acceptance'),
    );
    expect(lab.path, isNot(ordinary.path));
  });

  group('bundle detection', () {
    late Directory root;
    late File metadata;
    setUp(() {
      root = Directory.systemTemp.createTempSync('bettbox-lab-storage-test-');
      metadata = File(path.join(root.path, 'claudeguard', 'build-info.json'));
      metadata.parent.createSync();
    });
    tearDown(() => root.deleteSync(recursive: true));

    test('recognizes the installed lab metadata without creating application files', () {
      metadata.writeAsStringSync(jsonEncode(manifest()));
      expect(usesLabUserData(root, isWindows: true), isTrue);
      expect(usesLabUserData(root, isWindows: false), isFalse);
      expect(root.listSync(recursive: true).whereType<File>().length, 1);
    });

    test(
      'missing, malformed and oversized metadata does not select lab storage',
      () {
        expect(usesLabUserData(root, isWindows: true), isFalse);
        metadata.writeAsStringSync('{');
        expect(usesLabUserData(root, isWindows: true), isFalse);
        metadata.writeAsStringSync(
          '${jsonEncode(manifest())}${' ' * (64 * 1024)}',
        );
        expect(usesLabUserData(root, isWindows: true), isFalse);
      },
    );

    test('the maximum metadata size is bounded in bytes', () {
      final content = jsonEncode(manifest());
      metadata.writeAsStringSync(
        '$content${' ' * (64 * 1024 - utf8.encode(content).length)}',
      );
      expect(usesLabUserData(root, isWindows: true), isTrue);
      metadata.writeAsStringSync(' ', mode: FileMode.append);
      expect(usesLabUserData(root, isWindows: true), isFalse);
    });
  });
}

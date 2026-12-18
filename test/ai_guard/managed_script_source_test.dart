import 'dart:io';

import 'package:bett_box/common/common.dart';
import 'package:bett_box/models/models.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  late Directory home;
  setUpAll(() async {
    home = await Directory.systemTemp.createTemp('bettbox_ai_script_source_');
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(
          const MethodChannel('plugins.flutter.io/path_provider'),
          (_) async => home.path,
        );
  });
  tearDownAll(() async {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(
          const MethodChannel('plugins.flutter.io/path_provider'),
          null,
        );
    await home.delete(recursive: true);
  });

  test('missing custom script cannot fall back to bundled script', () async {
    await expectLater(
      ManagedScript.read(const ManagedProps(syncedVersion: 'custom:test')),
      throwsA(isA<FileSystemException>()),
    );
  });

  test('selected custom script is read unchanged', () async {
    final file = File(await appPath.getScriptPath(managedScriptId));
    await file.parent.create(recursive: true);
    await file.writeAsString('function main(config) { return config; }');
    expect(
      await ManagedScript.read(
        const ManagedProps(syncedVersion: 'custom:test'),
      ),
      'function main(config) { return config; }',
    );
  });

  test('default managed profile continues to use bundled script', () async {
    expect(
      await ManagedScript.read(const ManagedProps()),
      await ManagedScript.readBundled(),
    );
  });
}

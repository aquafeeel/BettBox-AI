import 'dart:io';

import 'package:bett_box/common/proxy.dart' as ordinary;
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:proxy/proxy.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  final calls = <MethodCall>[];

  setUp(() {
    calls.clear();
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(const MethodChannel('proxy'), (call) async {
          calls.add(call);
          return true;
        });
  });

  tearDown(() {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(const MethodChannel('proxy'), null);
  });

  test('ordinary system proxy keeps the normal platform implementation', () {
    expect(ordinary.proxy.runtimeType, Proxy);
  });

  test('ordinary proxy can start and stop its user-selected port', () async {
    expect(await ordinary.proxy!.startProxy(7890, ['example.test']), isTrue);
    expect(await ordinary.proxy!.stopProxy(), isTrue);
    expect(calls.map((call) => call.method), ['StartProxy', 'StopProxy']);
    expect(calls.first.arguments, {
      'port': 7890,
      'bypassDomain': ['example.test'],
    });
  }, skip: !Platform.isWindows);

  for (final file in [
    'lib/controller.dart',
    'lib/controller/startup.dart',
    'lib/clash/service.dart',
  ]) {
    test('$file keeps the ordinary core independent of managed enrollment', () {
      final source = File(file).readAsStringSync();
      expect(source, isNot(contains('managedProtectionLock')));
      expect(source, isNot(contains('ManagedProtectionActive')));
      expect(source, isNot(contains('startProxy(17890)')));
    });
  }

  test('protection form does not change the ordinary global proxy', () {
    final source = File('lib/views/residential_draft.dart').readAsStringSync();
    expect(source, isNot(contains('managedProtectionLock')));
    expect(source, isNot(contains('startProxy(')));
    expect(source, contains('_backend.configure(request)'));
  });
}

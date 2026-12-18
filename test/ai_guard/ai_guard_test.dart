import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:bett_box/ai_guard/ai_guard.dart';
import 'package:flutter_test/flutter_test.dart';

Map<String, Object?> passingJson() => {
  'version': '4.0.0',
  'daemon_online': true,
  'passed': true,
  'lifecycle': 'armed',
  'protection': 'monitoring',
  'access_level': 'tun',
  'checked_at': DateTime.now().millisecondsSinceEpoch ~/ 1000,
  'tripped': null,
  'last_error': '',
  'targets': [
    {'id': 'claude', 'name': 'Claude', 'state': 'pass', 'country': 'US'},
  ],
};

void main() {
  group('CLI projection', () {
    test('rejects stale, future and unsupported version snapshots', () {
      final now = DateTime.utc(2026, 12, 18, 12);
      final seconds = now.millisecondsSinceEpoch ~/ 1000;
      for (final age in [0, 60, 61, -1]) {
        final state = AiGuardSnapshot.fromCheckJson(
          {...passingJson(), 'checked_at': seconds - age},
          exitCode: 0,
          now: now,
        );
        expect(state.passed, age >= 0 && age <= 60);
      }
      for (final version in [null, '', '5.0.0', '4.0', '4.01.0', 4]) {
        expect(
          AiGuardSnapshot.fromCheckJson(
            {...passingJson(), 'version': version, 'checked_at': seconds},
            exitCode: 0,
            now: now,
          ).passed,
          isFalse,
        );
      }
    });
    test('matches snake_case envelope and safe target fields', () {
      final json = passingJson();
      (json['targets']! as List<Object?>).add({
        'id': 'custom-secret',
        'name': 'secret',
        'state': 'disabled',
        'anchorUrl': 'https://secret',
        'ip': '192.0.2.1',
        'reason': 'token=secret',
        'country': 'secret',
      });
      final state = AiGuardSnapshot.fromCheckJson(json, exitCode: 0);
      expect(state.passed, isTrue);
      expect(
        state.checkedAt!.millisecondsSinceEpoch ~/ 1000,
        json['checked_at'],
      );
      expect(state.targets.first.name, 'Claude');
      expect(state.targets.first.country, 'US');
      expect(state.targets.last.id, 'custom-2');
      expect(state.targets.last.name, '自定义目标 2');
      expect(state.targets.last.country, isNull);
      expect(() => state.targets.clear(), throwsUnsupportedError);
    });

    test('offline and incomplete payloads never pass', () {
      for (final payload in <Map<String, Object?>>[
        {},
        {'daemon_online': false, 'passed': true},
        {'daemon_online': true, 'passed': true},
        {...passingJson(), 'lifecycle': 'future_state'},
        {...passingJson(), 'protection': 'future_state'},
        {...passingJson(), 'access_level': 'unknown'},
        {...passingJson(), 'checked_at': null},
        {...passingJson(), 'checked_at': 99999999999999999},
        {
          ...passingJson(),
          'tripped': {'detail': 'secret'},
        },
        {...passingJson(), 'last_error': 'secret'},
        {...passingJson(), 'targets': []},
        {
          ...passingJson(),
          'targets': [null],
        },
        {
          ...passingJson(),
          'targets': [
            {'state': 'future_state'},
          ],
        },
        {
          ...passingJson(),
          'targets': [
            {'state': 'disabled'},
          ],
        },
      ]) {
        expect(
          AiGuardSnapshot.fromCheckJson(payload, exitCode: 0).passed,
          isFalse,
        );
      }
      expect(
        AiGuardSnapshot.fromCheckJson(passingJson(), exitCode: 2).passed,
        isFalse,
      );
    });

    test('known non-passing states stay visible', () {
      final state = AiGuardSnapshot.fromCheckJson({
        ...passingJson(),
        'passed': false,
        'protection': 'global_cut',
        'access_level': 'system_proxy',
      }, exitCode: 2);
      expect(state.protection, AiGuardProtection.globalCut);
      expect(state.accessLevel, AiGuardAccess.systemProxy);
      expect(state.daemonOnline, isTrue);
      expect(state.passed, isFalse);
    });
  });

  group('read-only process boundary', () {
    test('unsupported and missing installs never start a process', () async {
      var starts = 0;
      Future<Process> start(String path, List<String> args) async {
        starts++;
        return FakeGuardProcess();
      }

      expect(
        (await AiGuardBridge(
          isWindows: false,
          startProcess: start,
        ).readStatus()).availability,
        AiGuardAvailability.unsupported,
      );
      expect(
        (await AiGuardBridge(
          isWindows: true,
          fileExists: (_) async => false,
          startProcess: start,
        ).readStatus()).availability,
        AiGuardAvailability.notInstalled,
      );
      expect(starts, 0);
    });

    test('uses only bundled absolute path and fixed check arguments', () async {
      final child = FakeGuardProcess(output: jsonEncode(passingJson()));
      final bridge = AiGuardBridge(
        isWindows: true,
        fileExists: (_) async => true,
        startProcess: (path, args) async {
          expect(File(path).isAbsolute, isTrue);
          expect(
            path,
            '${File(Platform.resolvedExecutable).parent.path}'
            '${Platform.pathSeparator}claudeguard${Platform.pathSeparator}'
            'claudeguard-cli.exe',
          );
          expect(args, ['--check', '--timeout-ms', '2000']);
          return child;
        },
      );
      expect((await bridge.readStatus()).passed, isTrue);
    });

    test('refuses relative application path', () async {
      var called = false;
      final state = await AiGuardBridge(
        isWindows: true,
        applicationExecutable: 'bettbox.exe',
        fileExists: (_) async {
          called = true;
          return true;
        },
      ).readStatus();
      expect(state.availability, AiGuardAvailability.failed);
      expect(called, isFalse);
    });

    test(
      'rejects malformed JSON, bad exit codes and oversized streams',
      () async {
        for (final child in [
          FakeGuardProcess(output: 'secret invalid json'),
          FakeGuardProcess(output: '[]'),
          FakeGuardProcess(output: jsonEncode(passingJson()), code: 1),
          FakeGuardProcess(output: 'x' * 2048),
          FakeGuardProcess(output: '{}', error: 'secret' * 500),
        ]) {
          final state = await AiGuardBridge(
            isWindows: true,
            maxOutputBytes: 1024,
            fileExists: (_) async => true,
            startProcess: (_, _) async => child,
          ).readStatus();
          expect(state.passed, isFalse);
          expect(
            state.availability,
            anyOf(
              AiGuardAvailability.failed,
              AiGuardAvailability.invalidResponse,
            ),
          );
          expect(child.killed, isTrue);
        }
      },
    );

    test('times out hung child and does not expose exceptions', () async {
      final child = FakeGuardProcess(hang: true);
      final state = await AiGuardBridge(
        isWindows: true,
        timeout: const Duration(milliseconds: 30),
        fileExists: (_) async => true,
        startProcess: (_, _) async => child,
      ).readStatus();
      expect(state.availability, AiGuardAvailability.timeout);
      expect(child.killed, isTrue);
      final failed = await AiGuardBridge(
        isWindows: true,
        fileExists: (_) async => true,
        startProcess: (_, _) async =>
            throw const ProcessException('secret', []),
      ).readStatus();
      expect(failed.availability, AiGuardAvailability.failed);
    });

    test('kills child arriving after startup timeout', () async {
      final pending = Completer<Process>();
      final state = await AiGuardBridge(
        isWindows: true,
        timeout: const Duration(milliseconds: 10),
        fileExists: (_) async => true,
        startProcess: (_, _) => pending.future,
      ).readStatus();
      expect(state.availability, AiGuardAvailability.timeout);
      final late = FakeGuardProcess();
      pending.complete(late);
      await Future<void>.delayed(Duration.zero);
      expect(late.killed, isTrue);
    });
  });
}

class FakeGuardProcess implements Process {
  FakeGuardProcess({
    this.output = '{}',
    this.error = '',
    this.code = 0,
    this.hang = false,
  });

  final String output;
  final String error;
  final int code;
  final bool hang;
  bool killed = false;

  @override
  Future<int> get exitCode =>
      hang ? Completer<int>().future : Future.value(code);
  @override
  Stream<List<int>> get stdout => Stream.value(utf8.encode(output));
  @override
  Stream<List<int>> get stderr => Stream.value(utf8.encode(error));
  @override
  bool kill([ProcessSignal signal = ProcessSignal.sigterm]) => killed = true;
  @override
  int get pid => 1;
  @override
  IOSink get stdin => throw UnimplementedError();
}

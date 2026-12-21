import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:bett_box/ai_guard/config_transaction.dart';
import 'package:bett_box/ai_guard/managed_bridge.dart';
import 'package:flutter_test/flutter_test.dart';

Map<String, Object?> activeManagedJson(DateTime now) => {
  'daemon_online': true,
  'machine_enrolled': true,
  'state': <String, Object?>{
    'enrolled': true,
    'service_boot_id': 'boot-1',
    'generation': 1,
    'phase': 'active',
    'blocked_verified': false,
    'core_verified': true,
    'proxy_port': 17890,
    'expected_ip': '8.8.8.8',
    'observed_ip': '8.8.8.8',
    'checked_at': now.millisecondsSinceEpoch ~/ 1000,
    'program_paths': [r'C:\Apps\Claude.exe'],
    'lab_build': false,
    'message': 'never display a raw secret',
    'notification': {'enabled': true, 'hasWebhook': true, 'queued': 2},
  },
};

void main() {
  test(
    'active state requires a fresh exact exit and complete service proof',
    () {
      final now = DateTime.utc(2026, 12, 21);
      final valid = ManagedGuardSnapshot.fromJson(
        activeManagedJson(now),
        now: now,
      );
      expect(valid.active, isTrue);
      expect(valid.notificationEnabled, isTrue);
      expect(valid.notificationQueued, 2);
      expect(valid.toString(), isNot(contains('raw secret')));
      for (final change in <Map<String, Object?>>[
        {'phase': 'future'},
        {'core_verified': false},
        {'blocked_verified': true},
        {'observed_ip': '198.51.100.11'},
        {'proxy_port': 7890},
        {
          'checked_at':
              now
                  .subtract(const Duration(seconds: 31))
                  .millisecondsSinceEpoch ~/
              1000,
        },
        {
          'checked_at':
              now.add(const Duration(seconds: 1)).millisecondsSinceEpoch ~/
              1000,
        },
        {'program_paths': []},
        {'service_boot_id': ''},
        {'generation': 0},
      ]) {
        final json = activeManagedJson(now);
        (json['state']! as Map<String, Object?>).addAll(change);
        expect(ManagedGuardSnapshot.fromJson(json, now: now).active, isFalse);
      }
      final offline = activeManagedJson(now)..['daemon_online'] = false;
      expect(ManagedGuardSnapshot.fromJson(offline, now: now).active, isFalse);
    },
  );

  test('production backend sends correlated service transactions', () async {
    final calls = <Map<String, Object?>>[];
    final request = GuardedConfigRequest(
      candidate: {'password': 'fixture-secret'},
      expectedIp: '8.8.8.8',
      programPaths: const [r'C:\Apps\Claude.exe'],
    );
    final backend = ManagedGuardBridge(
      transport: (command) async {
        calls.add(command);
        final phase = switch (command['op']) {
          'guarded_begin' => 'blocked',
          'guarded_apply' => 'applied',
          _ => 'committed',
        };
        return {
          'status': 'guarded_receipt',
          'receipt': {
            'request_id': request.id,
            'digest': request.digest,
            'service_boot_id': 'boot',
            'generation': 1,
            'phase': phase,
          },
        };
      },
    );
    expect(
      await GuardedConfigCoordinator(backend).apply(request),
      GuardedConfigOutcome.committed,
    );
    expect(calls.map((c) => c['op']), [
      'guarded_begin',
      'guarded_apply',
      'guarded_commit',
    ]);
    expect(
      (calls.first['request']! as Map)['program_paths'],
      request.programPaths,
    );
    expect((calls[1]['receipt']! as Map)['phase'], 'blocked');
  });

  test(
    'malformed receipt is rejected and cancellation must confirm blocking',
    () async {
      final backend = ManagedGuardBridge(
        transport: (_) async => {
          'status': 'guarded_receipt',
          'receipt': {'phase': 'committed'},
        },
      );
      final request = GuardedConfigRequest(
        candidate: {},
        expectedIp: '8.8.8.8',
        programPaths: const [r'C:\Apps\Claude.exe'],
      );
      expect(
        await GuardedConfigCoordinator(backend).apply(request),
        GuardedConfigOutcome.unknown,
      );
    },
  );

  test(
    'CLI receives secrets only on bounded stdin and uses fixed arguments',
    () async {
      final child = ManagedTestProcess(
        jsonEncode({
          'status': 'guarded_hold',
          'receipt': {
            'request_id': 'request',
            'service_boot_id': 'boot',
            'cancelled': true,
            'blocked': true,
          },
        }),
      );
      final bridge = ManagedGuardBridge(
        isWindows: true,
        fileExists: (_) async => true,
        startProcess: (file, args) async {
          expect(File(file).isAbsolute, isTrue);
          expect(file, endsWith(r'claudeguard\claudeguard-cli.exe'));
          expect(args, ['--managed-request', '--timeout-ms', '3000']);
          return child;
        },
      );
      expect((await bridge.cancelAndKeepBlocked('request')).blocked, isTrue);
      expect(jsonDecode(utf8.decode(child.input))['op'], 'guarded_cancel');
      expect(child.killed, isTrue);
    },
  );

  test('timeouts and errors are sanitized', () async {
    final child = ManagedTestProcess('', hang: true);
    final bridge = ManagedGuardBridge(
      isWindows: true,
      timeout: const Duration(milliseconds: 20),
      fileExists: (_) async => true,
      startProcess: (_, _) async => child,
    );
    expect((await bridge.readStatus()).online, isFalse);
    expect(child.killed, isTrue);
    final failed = ManagedGuardBridge(
      transport: (_) async => throw StateError('fixture-secret'),
    );
    expect(
      () => failed.cancelAndKeepBlocked('id'),
      throwsA(predicate((e) => !e.toString().contains('fixture-secret'))),
    );
  });
}

class ManagedTestProcess implements Process {
  ManagedTestProcess(this.output, {this.hang = false}) {
    final controller = StreamController<List<int>>();
    controller.stream.listen(input.addAll);
    stdin = IOSink(controller.sink);
  }
  final String output;
  final bool hang;
  final input = <int>[];
  bool killed = false;
  @override
  late final IOSink stdin;
  @override
  Future<int> get exitCode => hang ? Completer<int>().future : Future.value(0);
  @override
  Stream<List<int>> get stdout => Stream.value(utf8.encode(output));
  @override
  Stream<List<int>> get stderr => const Stream.empty();
  @override
  int get pid => 1;
  @override
  bool kill([ProcessSignal signal = ProcessSignal.sigterm]) => killed = true;
}

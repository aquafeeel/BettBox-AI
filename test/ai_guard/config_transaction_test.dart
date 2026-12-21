import 'dart:async';
import 'dart:convert';

import 'package:bett_box/ai_guard/config_transaction.dart';
import 'package:flutter_test/flutter_test.dart';

GuardedConfigRequest request() => GuardedConfigRequest(
  candidate: {
    'password': 'test-only-secret',
    'rules': ['MATCH,REJECT'],
  },
  expectedIp: '8.8.8.8',
  programPaths: const [r'C:\Apps\Claude.exe'],
);

class TestBackend implements GuardedConfigBackend {
  final events = <String>[];
  String? failAt;
  String? mismatch;
  GuardedConfigPhase? tamperPhase;
  bool confirmsCancellation = true;
  bool wrongHoldRequest = false;
  bool confirmsBlocking = true;
  Completer<void>? beginGate;
  late GuardedConfigRequest current;

  GuardedConfigReceipt receipt(GuardedConfigPhase phase) {
    final mismatch = tamperPhase == null || tamperPhase == phase
        ? this.mismatch
        : null;
    return GuardedConfigReceipt(
      requestId: mismatch == 'request' ? 'another-request' : current.id,
      digest: mismatch == 'digest' ? 'another-digest' : current.digest,
      serviceBootId: mismatch == 'boot' && phase != GuardedConfigPhase.blocked
          ? 'restarted-service'
          : 'boot-1',
      generation:
          mismatch == 'generation' && phase != GuardedConfigPhase.blocked
          ? 8
          : mismatch == 'zero'
          ? 0
          : 7,
      phase: mismatch == 'phase'
          ? phase == GuardedConfigPhase.committed
                ? GuardedConfigPhase.applied
                : GuardedConfigPhase.committed
          : phase,
    );
  }

  void step(String name) {
    events.add(name);
    if (failAt == name) throw StateError('test-only-secret');
  }

  @override
  Future<GuardedConfigReceipt> beginBlocked(
    GuardedConfigRequest request,
  ) async {
    current = request;
    step('block');
    await beginGate?.future;
    return receipt(GuardedConfigPhase.blocked);
  }

  @override
  Future<GuardedConfigReceipt> apply(GuardedConfigReceipt blocked) async {
    step('apply');
    return receipt(GuardedConfigPhase.applied);
  }

  @override
  Future<GuardedConfigReceipt> verifyAndCommit(
    GuardedConfigReceipt applied,
  ) async {
    step('verify-commit');
    return receipt(GuardedConfigPhase.committed);
  }

  @override
  Future<GuardedConfigHoldReceipt> cancelAndKeepBlocked(
    String requestId,
  ) async {
    expect(requestId, current.id);
    step('cancel-hold');
    return GuardedConfigHoldReceipt(
      requestId: wrongHoldRequest ? 'another-request' : requestId,
      serviceBootId: 'boot-1',
      cancelled: confirmsCancellation,
      blocked: confirmsBlocking,
    );
  }
}

void main() {
  test(
    'request binds immutable exact executable paths and rejects unsafe scope',
    () {
      final paths = [r'C:\Apps\Claude.exe'];
      final original = GuardedConfigRequest(
        candidate: {},
        expectedIp: '8.8.8.8',
        programPaths: paths,
      );
      paths[0] = r'C:\Apps\Other.exe';
      expect(original.programPaths, [r'C:\Apps\Claude.exe']);
      expect(() => original.programPaths.clear(), throwsUnsupportedError);
      final changed = GuardedConfigRequest(
        candidate: {},
        expectedIp: '8.8.8.8',
        programPaths: paths,
      );
      expect(changed.digest, isNot(original.digest));
      for (final invalid in <List<String>>[
        [],
        ['Claude.exe'],
        [r'\\server\Claude.exe'],
        [r'C:\Apps\..\Claude.exe'],
        [r'C:\Apps\Claude.exe:stream'],
        [r'C:\Apps\Claude.exe,REJECT'],
      ]) {
        expect(
          () => GuardedConfigRequest(
            candidate: {},
            expectedIp: '8.8.8.8',
            programPaths: invalid,
          ),
          throwsFormatException,
        );
      }
      expect(
        () => GuardedConfigRequest(
          candidate: {},
          expectedIp: '::1',
          programPaths: const [r'C:\Apps\Claude.exe'],
        ),
        throwsFormatException,
      );
      for (final reserved in [
        '0.1.2.3',
        '10.0.0.1',
        '100.64.0.1',
        '127.0.0.1',
        '169.254.1.2',
        '172.16.0.1',
        '192.0.0.1',
        '192.0.2.1',
        '192.88.99.1',
        '192.168.1.1',
        '198.18.0.1',
        '198.51.100.1',
        '203.0.113.1',
        '224.0.0.1',
        '240.0.0.1',
      ]) {
        expect(
          () => GuardedConfigRequest(
            candidate: const {},
            expectedIp: reserved,
            programPaths: const [r'C:\Apps\Claude.exe'],
          ),
          throwsFormatException,
          reason: '$reserved is not a public expected exit',
        );
      }
    },
  );
  test('candidate is immutable, redacted and bound to the expected egress', () {
    final source = <String, Object?>{
      'nested': {'password': 'test-only-secret'},
    };
    final first = GuardedConfigRequest(
      candidate: source,
      expectedIp: '8.8.8.8',
      programPaths: const [r'C:\Apps\Claude.exe'],
    );
    (source['nested'] as Map)['password'] = 'modified';
    final decoded = jsonDecode(first.candidateJson) as Map<String, Object?>;
    expect(
      (decoded['nested'] as Map<String, Object?>)['password'],
      'test-only-secret',
    );
    expect(first.toString(), isNot(contains('test-only-secret')));
    final same = GuardedConfigRequest(
      candidate: jsonDecode(first.candidateJson) as Map<String, Object?>,
      expectedIp: '8.8.8.8',
      programPaths: const [r'C:\Apps\Claude.exe'],
    );
    final changedIp = GuardedConfigRequest(
      candidate: jsonDecode(first.candidateJson) as Map<String, Object?>,
      expectedIp: '8.8.4.4',
      programPaths: const [r'C:\Apps\Claude.exe'],
    );
    expect(first.id, matches(RegExp(r'^[a-f0-9]{64}$')));
    expect(same.id, isNot(first.id));
    expect(same.digest, first.digest);
    expect(changedIp.digest, isNot(first.digest));
    expect(
      () => GuardedConfigRequest(
        candidate: {},
        expectedIp: 'example.com',
        programPaths: const [r'C:\Apps\Claude.exe'],
      ),
      throwsFormatException,
    );
    expect(
      () => GuardedConfigRequest(
        candidate: {'unsupported': Object()},
        expectedIp: '8.8.8.8',
        programPaths: const [r'C:\Apps\Claude.exe'],
      ),
      throwsFormatException,
    );
  });

  test(
    'block acknowledgement precedes apply and service atomic verification',
    () async {
      final backend = TestBackend();
      expect(
        await GuardedConfigCoordinator(backend).apply(request()),
        GuardedConfigOutcome.committed,
      );
      expect(backend.events, ['block', 'apply', 'verify-commit']);
    },
  );

  for (final stage in ['block', 'apply', 'verify-commit']) {
    test(
      '$stage failure cancels and retains blocking without fallback',
      () async {
        final backend = TestBackend()..failAt = stage;
        expect(
          await GuardedConfigCoordinator(backend).apply(request()),
          GuardedConfigOutcome.held,
        );
        final expected = ['block', 'apply', 'verify-commit'];
        expect(backend.events, [
          ...expected.take(expected.indexOf(stage) + 1),
          'cancel-hold',
        ]);
      },
    );
  }

  for (final mismatch in [
    'request',
    'digest',
    'phase',
    'zero',
    'boot',
    'generation',
  ]) {
    test('rejects mismatched $mismatch receipt before advancing', () async {
      final backend = TestBackend()..mismatch = mismatch;
      expect(
        await GuardedConfigCoordinator(backend).apply(request()),
        GuardedConfigOutcome.held,
      );
      expect(backend.events, [
        'block',
        if (mismatch == 'boot' || mismatch == 'generation') 'apply',
        'cancel-hold',
      ]);
    });
  }

  test('concurrent requests do not start another transaction', () async {
    final backend = TestBackend()..beginGate = Completer<void>();
    final coordinator = GuardedConfigCoordinator(backend);
    final pending = coordinator.apply(request());
    expect(await coordinator.apply(request()), GuardedConfigOutcome.busy);
    expect(backend.events, ['block']);
    backend.beginGate!.complete();
    expect(await pending, GuardedConfigOutcome.committed);
  });

  for (final cancellationThrows in [false, true]) {
    test(
      'unconfirmed cancellation latches unknown and prevents another apply ($cancellationThrows)',
      () async {
        final backend = TestBackend()
          ..mismatch = 'request'
          ..confirmsCancellation = false
          ..failAt = cancellationThrows ? 'cancel-hold' : null;
        final coordinator = GuardedConfigCoordinator(backend);
        expect(
          await coordinator.apply(request()),
          GuardedConfigOutcome.unknown,
        );
        backend.mismatch = null;
        backend.confirmsCancellation = true;
        backend.failAt = null;
        expect(
          await coordinator.apply(request()),
          GuardedConfigOutcome.unknown,
        );
        expect(backend.events, ['block', 'cancel-hold']);
      },
    );
  }

  for (final mismatch in ['request', 'digest', 'boot', 'generation', 'phase']) {
    test(
      'does not report success for a stale final $mismatch receipt',
      () async {
        final backend = TestBackend()
          ..mismatch = mismatch
          ..tamperPhase = GuardedConfigPhase.committed;
        expect(
          await GuardedConfigCoordinator(backend).apply(request()),
          GuardedConfigOutcome.held,
        );
        expect(backend.events, [
          'block',
          'apply',
          'verify-commit',
          'cancel-hold',
        ]);
      },
    );
  }

  for (final wrongRequest in [false, true]) {
    test(
      'requires correlated cancellation and confirmed blocking ($wrongRequest)',
      () async {
        final backend = TestBackend()
          ..failAt = 'apply'
          ..wrongHoldRequest = wrongRequest
          ..confirmsBlocking = wrongRequest;
        expect(
          await GuardedConfigCoordinator(backend).apply(request()),
          GuardedConfigOutcome.unknown,
        );
      },
    );
  }

  test('confirmed hold permits a new blocked transaction', () async {
    final backend = TestBackend()..failAt = 'apply';
    final coordinator = GuardedConfigCoordinator(backend);
    expect(await coordinator.apply(request()), GuardedConfigOutcome.held);
    backend.failAt = null;
    expect(await coordinator.apply(request()), GuardedConfigOutcome.committed);
    expect(backend.events, [
      'block',
      'apply',
      'cancel-hold',
      'block',
      'apply',
      'verify-commit',
    ]);
  });
}

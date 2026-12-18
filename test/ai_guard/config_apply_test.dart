import 'dart:async';

import 'package:bett_box/ai_guard/config_apply.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('required script preserves generated path and invokes once', () async {
    var calls = 0;
    expect(
      await requireScriptedConfig(() async {
        calls++;
        return 'generated.json';
      }),
      'generated.json',
    );
    expect(calls, 1);
  });

  for (final path in ['', '   ', '\n']) {
    test('required script rejects empty output ${path.length}', () async {
      await expectLater(
        requireScriptedConfig(() async => path),
        throwsA(
          isA<ConfigApplyFailure>().having(
            (error) => error.stage,
            'stage',
            ConfigApplyFailureStage.script,
          ),
        ),
      );
    });
  }

  test('script exception is sanitized without retry', () async {
    var calls = 0;
    try {
      await requireScriptedConfig(() async {
        calls++;
        throw StateError('password=secret residence.example');
      });
      fail('must reject');
    } on ConfigApplyFailure catch (error) {
      expect(error.toString(), isNot(contains('secret')));
      expect(error.toString(), isNot(contains('residence.example')));
    }
    expect(calls, 1);
  });

  test('single apply returns exact accepted result', () async {
    final result = Object();
    var calls = 0;
    final actual = await applyConfigOnce(
      apply: () async {
        calls++;
        return result;
      },
      errorMessage: (_) => '',
    );
    expect(identical(actual, result), isTrue);
    expect(calls, 1);
  });

  test('core rejection is sanitized and never retried', () async {
    var calls = 0;
    try {
      await applyConfigOnce(
        apply: () async {
          calls++;
          return 'password=secret';
        },
        errorMessage: (result) => result,
      );
      fail('must reject');
    } on ConfigApplyFailure catch (error) {
      expect(error.stage, ConfigApplyFailureStage.core);
      expect(error.toString(), isNot(contains('secret')));
    }
    expect(calls, 1);
  });

  test('transport exception is sanitized and never retried', () async {
    var calls = 0;
    await expectLater(
      applyConfigOnce<String>(
        apply: () async {
          calls++;
          throw StateError('secret');
        },
        errorMessage: (result) => result,
      ),
      throwsA(isA<ConfigApplyFailure>()),
    );
    expect(calls, 1);
  });

  test('generation failure cannot reach core or commit bookkeeping', () async {
    var coreCalls = 0;
    var committed = false;
    Future<void> setup() async {
      final path = await requireScriptedConfig(() async => '');
      await applyConfigOnce(
        apply: () async {
          coreCalls++;
          return path;
        },
        errorMessage: (_) => '',
      );
      committed = true;
    }

    await expectLater(setup(), throwsA(isA<ConfigApplyFailure>()));
    expect(coreCalls, 0);
    expect(committed, isFalse);
  });

  test('rejected core result cannot commit bookkeeping', () async {
    var committed = false;
    Future<void> setup() async {
      await applyConfigOnce(
        apply: () async => 'rejected',
        errorMessage: (result) => result,
      );
      committed = true;
    }

    await expectLater(setup(), throwsA(isA<ConfigApplyFailure>()));
    expect(committed, isFalse);
  });

  test(
    'pending application cannot report completion before core response',
    () async {
      final gate = Completer<String>();
      var completed = false;
      final pending =
          applyConfigOnce(
            apply: () => gate.future,
            errorMessage: (result) => result,
          ).then((_) {
            completed = true;
          });
      await Future<void>.delayed(Duration.zero);
      expect(completed, isFalse);
      gate.complete('');
      await pending;
      expect(completed, isTrue);
    },
  );
}

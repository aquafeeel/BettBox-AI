import 'dart:async';

import 'package:bett_box/ai_guard/ip_reputation.dart';
import 'package:bett_box/views/ip_reputation.dart';
import 'package:material_ui/material_ui.dart';
import 'package:flutter_test/flutter_test.dart';

import 'ip_reputation_test.dart' show reputationFixture;

Future<void> loadAndSelect(WidgetTester tester) async {
  await tester.tap(find.text('读取可检测节点'));
  await tester.pumpAndSettle();
  await tester.tap(find.byType(DropdownButtonFormField<String>));
  await tester.pumpAndSettle();
  await tester.tap(find.text('Residential').last);
  await tester.pumpAndSettle();
}

void main() {
  testWidgets(
    'requires explicit node selection and consent, clears old report on edit',
    (tester) async {
      final calls = <List<String>>[];
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: SingleChildScrollView(
              child: IpReputationView(
                loadNodes: () async => ['Residential', 'Airport'],
                check: (node, key, expected) async {
                  calls.add([node, key, expected]);
                  return IpReputationReport.parse(
                    reputationFixture(),
                    expectedIp: expected,
                  );
                },
              ),
            ),
          ),
        ),
      );
      expect(calls, isEmpty);
      await tester.tap(find.text('读取可检测节点'));
      await tester.pumpAndSettle();
      expect(
        tester.widget<FilledButton>(find.byType(FilledButton)).onPressed,
        isNull,
      );
      await tester.tap(find.byType(DropdownButtonFormField<String>));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Residential').last);
      await tester.pumpAndSettle();
      expect(
        tester.widget<FilledButton>(find.byType(FilledButton)).onPressed,
        isNull,
      );
      final fields = find.byType(TextField);
      await tester.enterText(fields.at(0), '198.51.100.10');
      await tester.enterText(fields.at(1), 'synthetic-key');
      expect(tester.widget<TextField>(fields.at(1)).obscureText, isTrue);
      await tester.ensureVisible(find.byType(CheckboxListTile));
      await tester.tap(find.byType(CheckboxListTile));
      await tester.pumpAndSettle();
      await tester.ensureVisible(find.text('检测所选出口'));
      await tester.tap(find.text('检测所选出口'));
      await tester.pumpAndSettle();
      expect(calls, [
        ['Residential', 'synthetic-key', '198.51.100.10'],
      ]);
      expect(find.text('预期 IP 对比 一致'), findsOneWidget);
      expect(find.text('本次查询未命中所列风险标记'), findsOneWidget);
      await tester.enterText(fields.at(0), '198.51.100.11');
      await tester.pump();
      expect(find.text('预期 IP 对比 一致'), findsNothing);
      expect(calls.length, 1);
    },
  );

  testWidgets('does not expose exceptions and permits explicit retry', (
    tester,
  ) async {
    var fail = true;
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: SingleChildScrollView(
            child: IpReputationView(
              loadNodes: () async => ['Residential'],
              check: (_, _, _) async {
                if (fail) throw StateError('synthetic-private-key');
                return IpReputationReport.parse({'ip': '198.51.100.10'});
              },
            ),
          ),
        ),
      ),
    );
    await loadAndSelect(tester);
    await tester.ensureVisible(find.byType(CheckboxListTile));
    await tester.tap(find.byType(CheckboxListTile));
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.text('检测所选出口'));
    await tester.tap(find.text('检测所选出口'));
    await tester.pumpAndSettle();
    expect(find.textContaining('检测未完成'), findsOneWidget);
    expect(find.textContaining('synthetic-private-key'), findsNothing);
    fail = false;
    await tester.tap(find.text('检测所选出口'));
    await tester.pumpAndSettle();
    expect(find.text('数据不完整，无法判断全部风险项'), findsOneWidget);
    expect(find.text('代理标记 未知／数据源未提供'), findsOneWidget);
  });

  testWidgets('disables repeated requests while detection is pending', (
    tester,
  ) async {
    final pending = Completer<IpReputationReport>();
    var calls = 0;
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: SingleChildScrollView(
            child: IpReputationView(
              loadNodes: () async => ['Residential'],
              check: (_, _, _) {
                calls++;
                return pending.future;
              },
            ),
          ),
        ),
      ),
    );
    await loadAndSelect(tester);
    await tester.ensureVisible(find.byType(CheckboxListTile));
    await tester.tap(find.byType(CheckboxListTile));
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.text('检测所选出口'));
    await tester.tap(find.text('检测所选出口'));
    await tester.pump();
    expect(
      tester.widget<FilledButton>(find.byType(FilledButton)).onPressed,
      isNull,
    );
    expect(
      tester.widget<TextField>(find.byType(TextField).first).enabled,
      isFalse,
    );
    expect(calls, 1);
    pending.complete(IpReputationReport.parse(reputationFixture()));
    await tester.pumpAndSettle();
    expect(
      tester.widget<FilledButton>(find.byType(FilledButton)).onPressed,
      isNotNull,
    );
  });

  testWidgets('node load failures and empty inventory have safe states', (
    tester,
  ) async {
    var fail = true;
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: SingleChildScrollView(
            child: IpReputationView(
              loadNodes: () async {
                if (fail) throw StateError('private-detail');
                return [];
              },
              check: (_, _, _) async => throw StateError('must not run'),
            ),
          ),
        ),
      ),
    );
    await tester.tap(find.text('读取可检测节点'));
    await tester.pumpAndSettle();
    expect(find.textContaining('读取运行节点失败'), findsOneWidget);
    expect(find.textContaining('private-detail'), findsNothing);
    fail = false;
    await tester.tap(find.text('读取可检测节点'));
    await tester.pumpAndSettle();
    expect(find.textContaining('没有已加载节点'), findsOneWidget);
    expect(find.byType(FilledButton), findsNothing);
  });
}

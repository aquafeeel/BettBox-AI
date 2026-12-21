import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:bett_box/ai_guard/ai_guard.dart';
import 'package:bett_box/ai_guard/managed_bridge.dart';
import 'package:bett_box/views/ai_guard.dart';

void main() {
  testWidgets('load exceptions are hidden and refresh can recover', (
    tester,
  ) async {
    var calls = 0;
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: AiGuardView(
            loadStatus: () async {
              calls++;
              if (calls == 1) throw StateError('secret');
              return const AiGuardSnapshot(
                availability: AiGuardAvailability.notInstalled,
              );
            },
            loadManagedStatus: () async => const ManagedGuardSnapshot(),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.text('读取保护状态失败，请检查服务后重试'), findsOneWidget);
    expect(
      find.text('配套服务尚未安装。开启保护时会请求管理员确认。'),
      findsOneWidget,
    );
    expect(find.textContaining('secret'), findsNothing);
    await tester.tap(find.text('刷新状态'));
    await tester.pumpAndSettle();
    expect(calls, 2);
    expect(find.text('尚未安装配套保护组件'), findsOneWidget);
    expect(tester.takeException(), isNull);
  });
  testWidgets('offline state remains unavailable and refresh is read only', (
    tester,
  ) async {
    var calls = 0;
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: AiGuardView(
            loadStatus: () async {
              calls++;
              return const AiGuardSnapshot(
                availability: AiGuardAvailability.offline,
              );
            },
            loadManagedStatus: () async => const ManagedGuardSnapshot(),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.text('保护服务不可用，无法确认状态'), findsOneWidget);
    await tester.tap(find.text('刷新状态'));
    await tester.pumpAndSettle();
    expect(calls, 2);
    expect(find.text('后台报告最近一次检查通过'), findsNothing);
  });
}

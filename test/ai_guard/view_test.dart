import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:bett_box/ai_guard/ai_guard.dart';
import 'package:bett_box/views/ai_guard.dart';

void main() {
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
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.text('保护服务不可用，无法确认保护状态'), findsOneWidget);
    await tester.tap(find.text('刷新状态'));
    await tester.pumpAndSettle();
    expect(calls, 2);
    expect(find.text('后台报告最近一次检查通过'), findsNothing);
  });
}

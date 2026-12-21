import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:bett_box/ai_guard/ai_guard.dart';
import 'package:bett_box/ai_guard/managed_bridge.dart';
import 'package:bett_box/views/ai_guard.dart';

void main() {
  testWidgets('summary polling waits for an in-flight status request', (
    tester,
  ) async {
    final pending = Completer<ManagedGuardSnapshot>();
    var calls = 0;
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: AiGuardView(
            loadManagedStatus: () {
              calls++;
              return calls == 1
                  ? pending.future
                  : Future.value(const ManagedGuardSnapshot());
            },
          ),
        ),
      ),
    );
    await tester.pump(const Duration(seconds: 8));
    expect(calls, 1);
    expect(find.text('正在读取服务状态…'), findsOneWidget);
    pending.complete(const ManagedGuardSnapshot());
    await tester.pumpAndSettle();
    await tester.pump(const Duration(seconds: 4));
    await tester.pumpAndSettle();
    expect(calls, 2);
    await tester.pumpWidget(const SizedBox.shrink());
  });

  testWidgets('summary refreshes an active route to a verified hold', (
    tester,
  ) async {
    var held = false;
    var calls = 0;
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: AiGuardView(
            loadManagedStatus: () async {
              calls++;
              return ManagedGuardSnapshot(
                online: true,
                enrolled: true,
                phase: held ? 'held' : 'active',
                blockedVerified: held,
                coreVerified: !held,
                fresh: true,
                serviceBootId: 'lab-boot',
                generation: 1,
                expectedIp: '192.0.2.1',
                observedIp: '192.0.2.1',
                programPaths: const [r'C:\Apps\Probe.exe'],
              );
            },
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.textContaining('已登记程序的固定出口已核验'), findsOneWidget);
    held = true;
    await tester.pump(const Duration(seconds: 4));
    await tester.pumpAndSettle();
    expect(calls, 2);
    expect(find.textContaining('已登记程序的固定出口已核验'), findsNothing);
    expect(find.textContaining('已阻断已登记程序的直接连接'), findsOneWidget);
    await tester.pumpWidget(const SizedBox.shrink());
    await tester.pump(const Duration(seconds: 8));
    expect(calls, 2);
  });

  testWidgets(
    'summary does not infer missing installation from a read failure',
    (tester) async {
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: AiGuardView(
              loadManagedStatus: () async => throw StateError('fixture-secret'),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(find.textContaining('暂时无法读取保护服务状态'), findsOneWidget);
      expect(find.textContaining('服务尚未安装'), findsNothing);
      expect(find.textContaining('fixture-secret'), findsNothing);
      await tester.pumpWidget(const SizedBox.shrink());
    },
  );

  testWidgets('unverified held phase cannot claim verified blocking', (
    tester,
  ) async {
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: AiGuardView(
            loadManagedStatus: () async => const ManagedGuardSnapshot(
              online: true,
              enrolled: true,
              phase: 'held',
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.text('尚无法核验已登记程序的阻断状态，请勿启动真实软件账号。'), findsOneWidget);
    expect(find.textContaining('已阻断已登记程序的直接连接'), findsNothing);
    expect(tester.takeException(), isNull);
  });

  testWidgets('verified route keeps the incomplete coverage warning visible', (
    tester,
  ) async {
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: AiGuardView(
            loadManagedStatus: () async => const ManagedGuardSnapshot(
              online: true,
              enrolled: true,
              phase: 'active',
              coreVerified: true,
              fresh: true,
              serviceBootId: 'lab-boot',
              generation: 1,
              expectedIp: '192.0.2.1',
              observedIp: '192.0.2.1',
              programPaths: [r'C:\Apps\Probe.exe'],
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.text('实验功能，暂勿用于真实账号'), findsOneWidget);
    expect(find.textContaining('未登记的子进程'), findsOneWidget);
    expect(find.textContaining('Windows 代发的 DNS 查询'), findsOneWidget);
    expect(find.textContaining('已登记程序的固定出口已核验'), findsOneWidget);
    expect(tester.takeException(), isNull);
  });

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
    expect(find.textContaining('暂时无法读取保护服务状态'), findsOneWidget);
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

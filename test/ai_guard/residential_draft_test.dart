import 'dart:async';

import 'package:material_ui/material_ui.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:bett_box/ai_guard/managed_bridge.dart';
import 'package:bett_box/views/residential_draft.dart';

import 'fixed_route_test.dart' show baseConfig;

void main() {
  testWidgets('an unreadable status does not claim the service is absent', (
    tester,
  ) async {
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: SingleChildScrollView(
            child: ResidentialDraftView(
              loadBase: () async => baseConfig(),
              bridge: ManagedGuardBridge(
                transport: (_) async => throw const ManagedGuardException(),
              ),
              autoRefresh: false,
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.textContaining('暂时无法读取保护服务状态'), findsOneWidget);
    expect(find.textContaining('服务尚未安装'), findsNothing);
  });

  Future<void> showNotifications(
    WidgetTester tester,
    ManagedGuardBridge bridge, {
    bool autoRefresh = false,
  }) async {
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: SingleChildScrollView(
            child: ResidentialDraftView(
              loadBase: () async => baseConfig(),
              bridge: bridge,
              autoRefresh: autoRefresh,
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.text('故障通知（飞书）'));
    await tester.tap(find.text('故障通知（飞书）'));
    await tester.pumpAndSettle();
  }

  Map<String, Object?> notificationStatus(bool enabled) => {
    'daemon_online': true,
    'status': 'managed_status',
    'state': {
      'phase': 'unconfigured',
      'notification': {'hasWebhook': true, 'enabled': enabled},
    },
  };

  testWidgets('notification switch reads the saved enabled state', (
    tester,
  ) async {
    final bridge = ManagedGuardBridge(
      isWindows: true,
      transport: (_) async => notificationStatus(true),
    );
    await showNotifications(tester, bridge);
    expect(
      tester.widget<SwitchListTile>(find.byType(SwitchListTile)).value,
      isTrue,
    );
  });

  testWidgets('status polling preserves an unsaved notification choice', (
    tester,
  ) async {
    final bridge = ManagedGuardBridge(
      isWindows: true,
      transport: (_) async => notificationStatus(true),
    );
    await showNotifications(tester, bridge, autoRefresh: true);
    await tester.ensureVisible(find.byType(SwitchListTile));
    await tester.tap(find.byType(SwitchListTile));
    await tester.pump();
    expect(
      tester.widget<SwitchListTile>(find.byType(SwitchListTile)).value,
      isFalse,
    );
    await tester.pump(const Duration(seconds: 4));
    await tester.pump();
    expect(
      tester.widget<SwitchListTile>(find.byType(SwitchListTile)).value,
      isFalse,
    );
    await tester.pumpWidget(const SizedBox.shrink());
  });

  testWidgets(
    'successful save reloads the authoritative notification setting',
    (tester) async {
      var enabled = true;
      final saved = <bool>[];
      final bridge = ManagedGuardBridge(
        isWindows: true,
        transport: (request) async {
          if (request['op'] == 'save_feishu_config') {
            enabled = request['enabled']! as bool;
            saved.add(enabled);
            return {'status': 'ack'};
          }
          return notificationStatus(enabled);
        },
      );
      await showNotifications(tester, bridge, autoRefresh: true);
      await tester.ensureVisible(find.byType(SwitchListTile));
      await tester.tap(find.byType(SwitchListTile));
      await tester.pump();
      await tester.ensureVisible(find.text('保存通知设置'));
      await tester.tap(find.text('保存通知设置'));
      await tester.pumpAndSettle();
      expect(saved, [false]);
      expect(find.text('飞书通知设置已安全保存。'), findsOneWidget);
      enabled = true;
      await tester.pump(const Duration(seconds: 4));
      await tester.pump();
      expect(
        tester.widget<SwitchListTile>(find.byType(SwitchListTile)).value,
        isTrue,
      );
      await tester.pumpWidget(const SizedBox.shrink());
    },
  );

  testWidgets('late status responses cannot replace a newer service snapshot', (
    tester,
  ) async {
    final delayed = Completer<Map<String, Object?>>();
    var reads = 0;
    final bridge = ManagedGuardBridge(
      isWindows: true,
      transport: (_) async {
        reads++;
        if (reads == 2) return delayed.future;
        return notificationStatus(true);
      },
    );
    await showNotifications(tester, bridge, autoRefresh: true);
    await tester.pump(const Duration(seconds: 4));
    await tester.pump();
    expect(reads, 2);
    await tester.pump(const Duration(seconds: 4));
    await tester.pump();
    expect(reads, 3);
    delayed.complete(notificationStatus(false));
    await tester.pump();
    expect(
      tester.widget<SwitchListTile>(find.byType(SwitchListTile)).value,
      isTrue,
    );
    await tester.pumpWidget(const SizedBox.shrink());
  });

  testWidgets(
    'an offline status does not turn a saved notification choice off',
    (tester) async {
      var online = true;
      final bridge = ManagedGuardBridge(
        isWindows: true,
        transport: (_) async => online ? notificationStatus(true) : {},
      );
      await showNotifications(tester, bridge, autoRefresh: true);
      online = false;
      await tester.pump(const Duration(seconds: 4));
      await tester.pump();
      expect(
        tester.widget<SwitchListTile>(find.byType(SwitchListTile)).value,
        isTrue,
      );
      await tester.pumpWidget(const SizedBox.shrink());
    },
  );

  testWidgets('failed notification approval preserves the draft for retry', (
    tester,
  ) async {
    final bridge = ManagedGuardBridge(
      isWindows: true,
      transport: (request) async {
        if (request['op'] == 'save_feishu_config') {
          throw const ManagedGuardException();
        }
        return notificationStatus(true);
      },
    );
    await showNotifications(tester, bridge, autoRefresh: true);
    await tester.ensureVisible(find.byType(SwitchListTile));
    await tester.tap(find.byType(SwitchListTile));
    await tester.pump();
    await tester.ensureVisible(find.text('保存通知设置'));
    await tester.tap(find.text('保存通知设置'));
    await tester.pumpAndSettle();
    expect(find.textContaining('飞书设置未保存'), findsOneWidget);
    await tester.pump(const Duration(seconds: 4));
    await tester.pump();
    expect(
      tester.widget<SwitchListTile>(find.byType(SwitchListTile)).value,
      isFalse,
    );
    await tester.pumpWidget(const SizedBox.shrink());
  });

  testWidgets('administrator notification approval disables repeated actions', (
    tester,
  ) async {
    final pending = Completer<Map<String, Object?>>();
    var saves = 0;
    final bridge = ManagedGuardBridge(
      isWindows: true,
      transport: (request) async {
        if (request['op'] == 'save_feishu_config') {
          saves++;
          return pending.future;
        }
        return {
          'daemon_online': true,
          'status': 'managed_status',
          'state': {
            'phase': 'unconfigured',
            'notification': {'hasWebhook': true},
          },
        };
      },
    );
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: SingleChildScrollView(
            child: ResidentialDraftView(
              loadBase: () async => baseConfig(),
              bridge: bridge,
              autoRefresh: false,
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.text('故障通知（飞书）'));
    await tester.tap(find.text('故障通知（飞书）'));
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.text('保存通知设置'));
    await tester.tap(find.text('保存通知设置'));
    await tester.pump();
    for (final title in ['保存通知设置', '发送测试消息', '读取 BettBox 机场节点']) {
      expect(
        tester
            .widget<OutlinedButton>(find.widgetWithText(OutlinedButton, title))
            .onPressed,
        isNull,
      );
    }
    expect(
      tester.widget<TextField>(find.byType(TextField).first).enabled,
      isFalse,
    );
    expect(find.textContaining('管理员确认'), findsWidgets);
    expect(saves, 1);
    pending.complete({'status': 'ack'});
    await tester.pumpAndSettle();
    expect(find.text('飞书通知设置已安全保存。'), findsOneWidget);
    expect(
      tester
          .widget<OutlinedButton>(find.widgetWithText(OutlinedButton, '保存通知设置'))
          .onPressed,
      isNotNull,
    );
    expect(tester.takeException(), isNull);
  });

  testWidgets('applies a fixed residential route through verified receipts', (
    tester,
  ) async {
    var phase = 'unconfigured';
    var receiptRequest = <String, Object?>{};
    var configurationCalls = 0;
    final bridge = ManagedGuardBridge(
      isWindows: true,
      transport: (request) async {
        final op = request['op'];
        if (op == 'get_managed_status') {
          return {
            'status': 'managed_status',
            'state': {
              'enrolled': phase == 'active',
              'phase': phase,
              'blocked_verified': false,
              'core_verified': phase == 'active',
              'proxy_port': 17890,
              'service_boot_id': 'vm-service-boot',
              'generation': phase == 'active' ? 1 : 0,
              'expected_ip': phase == 'active' ? '8.8.8.8' : null,
              'observed_ip': phase == 'active' ? '8.8.8.8' : null,
              'checked_at': 1797811200,
              'program_paths': phase == 'active'
                  ? [r'C:\Apps\Claude\Claude.exe']
                  : <String>[],
            },
          };
        }
        if (op == 'guarded_begin') {
          configurationCalls++;
          receiptRequest = (request['request']! as Map).cast<String, Object?>();
          phase = 'active';
        }
        final receipt = {
          'request_id': receiptRequest['id'],
          'digest': receiptRequest['digest'],
          'service_boot_id': 'vm-service-boot',
          'generation': 1,
          'phase': switch (op) {
            'guarded_begin' => 'committed',
            'guarded_apply' => 'applied',
            _ => 'committed',
          },
        };
        if (op == 'guarded_commit') phase = 'active';
        return {'status': 'guarded_receipt', 'receipt': receipt};
      },
    );

    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: SingleChildScrollView(
            child: ResidentialDraftView(
              loadBase: () async => baseConfig(),
              bridge: bridge,
              autoRefresh: false,
              pickExecutables: () async => [r'C:\Apps\Claude\Claude.exe'],
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.text('实验功能，暂勿用于真实账号'), findsOneWidget);
    expect(find.textContaining('未登记的子进程'), findsOneWidget);
    expect(find.textContaining('Windows 代发的 DNS 查询'), findsOneWidget);
    await tester.tap(find.text('读取 BettBox 机场节点'));
    await tester.pumpAndSettle();
    final fields = find.byType(TextField);
    await tester.enterText(fields.at(0), 'residential.example');
    await tester.enterText(fields.at(1), '1080');
    await tester.enterText(fields.at(2), 'user');
    await tester.enterText(fields.at(3), 'secret');
    await tester.enterText(fields.at(4), '8.8.8.8');
    await tester.ensureVisible(find.text('选择受保护软件'));
    await tester.tap(find.text('选择受保护软件'));
    await tester.pumpAndSettle();
    expect(find.text('Claude.exe'), findsOneWidget);
    await tester.ensureVisible(find.text('核验线路并开启保护'));
    await tester.tap(find.text('核验线路并开启保护'));
    await tester.pumpAndSettle();
    expect(find.textContaining('配置已核验'), findsOneWidget);
    expect(configurationCalls, 1);
    expect(
      (receiptRequest['program_paths']! as List).single,
      r'C:\Apps\Claude\Claude.exe',
    );
    expect(tester.widget<TextField>(fields.at(3)).controller!.text, isEmpty);
    expect(tester.takeException(), isNull);
  });

  testWidgets('load failure is sanitized and retry shows empty state', (
    tester,
  ) async {
    var calls = 0;
    final bridge = ManagedGuardBridge(
      isWindows: true,
      transport: (_) async => const {
        'status': 'managed_status',
        'state': {'phase': 'unconfigured'},
      },
    );
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: ResidentialDraftView(
            bridge: bridge,
            autoRefresh: false,
            loadBase: () async {
              if (calls++ == 0) throw StateError('secret-password');
              return {'proxies': <Object>[]};
            },
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('读取 BettBox 机场节点'));
    await tester.pumpAndSettle();
    expect(find.textContaining('读取节点失败'), findsOneWidget);
    expect(find.textContaining('secret-password'), findsNothing);
    await tester.tap(find.text('读取 BettBox 机场节点'));
    await tester.pumpAndSettle();
    expect(find.textContaining('没有可用节点'), findsOneWidget);
    expect(find.text('核验线路并开启保护'), findsNothing);
  });
}

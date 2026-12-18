import 'package:material_ui/material_ui.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:bett_box/views/residential_draft.dart';

import 'fixed_route_test.dart' show baseConfig;

void main() {
  testWidgets(
    'draft validates without applying and invalidates result on edit',
    (tester) async {
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: SingleChildScrollView(
              child: ResidentialDraftView(loadBase: () async => baseConfig()),
            ),
          ),
        ),
      );
      await tester.tap(find.text('读取当前订阅节点'));
      await tester.pumpAndSettle();
      final fields = find.byType(TextField);
      await tester.enterText(fields.at(0), '198.51.100.10');
      await tester.enterText(fields.at(2), 'user');
      await tester.enterText(fields.at(3), ' secret ');
      expect(tester.widget<TextField>(fields.at(3)).obscureText, isTrue);
      await tester.ensureVisible(find.text('检查草稿格式'));
      await tester.tap(find.text('检查草稿格式'));
      await tester.pumpAndSettle();
      expect(find.text('草稿格式检查通过。尚未应用配置、核验出口或开启保护。'), findsOneWidget);
      await tester.enterText(fields.at(0), 'invalid/path');
      await tester.pump();
      expect(find.text('草稿格式检查通过。尚未应用配置、核验出口或开启保护。'), findsNothing);
      await tester.ensureVisible(find.text('检查草稿格式'));
      await tester.tap(find.text('检查草稿格式'));
      await tester.pumpAndSettle();
      expect(find.textContaining('草稿检查未通过'), findsOneWidget);
      expect(tester.takeException(), isNull);
    },
  );

  testWidgets('load failure is sanitized and retry shows empty state', (
    tester,
  ) async {
    var calls = 0;
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: ResidentialDraftView(
            loadBase: () async {
              if (calls++ == 0) throw StateError('secret-password');
              return {'proxies': <Object>[]};
            },
          ),
        ),
      ),
    );
    await tester.tap(find.text('读取当前订阅节点'));
    await tester.pumpAndSettle();
    expect(find.textContaining('读取节点失败'), findsOneWidget);
    expect(find.textContaining('secret-password'), findsNothing);
    await tester.tap(find.text('读取当前订阅节点'));
    await tester.pumpAndSettle();
    expect(find.textContaining('没有可用节点'), findsOneWidget);
    expect(find.text('检查草稿格式'), findsNothing);
  });
}

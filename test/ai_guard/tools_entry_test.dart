import 'package:bett_box/common/common.dart';
import 'package:bett_box/l10n/l10n.dart';
import 'package:bett_box/models/models.dart';
import 'package:bett_box/providers/providers.dart';
import 'package:bett_box/state.dart';
import 'package:bett_box/views/ai_guard.dart';
import 'package:bett_box/views/tools.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

Future<void> _pumpTools(WidgetTester tester) async {
  tester.view.physicalSize = const Size(1024, 768);
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.resetPhysicalSize);
  addTearDown(tester.view.resetDevicePixelRatio);
  globalState.appState = AppState(
    brightness: Brightness.light,
    version: 0,
    viewSize: const Size(1024, 768),
    requests: FixedList(maxLength),
    logs: FixedList(maxLogLength),
    traffics: FixedList(30),
    totalTraffic: Traffic(),
    systemUiOverlayStyle: const SystemUiOverlayStyle(),
  );
  globalState.config = Config(
    themeProps: defaultThemeProps,
    appSetting: const AppSettingProps(),
  );
  await tester.pumpWidget(
    ProviderScope(
      overrides: [viewWidthProvider.overrideWithValue(1024)],
      child: MaterialApp(
        navigatorKey: globalState.navigatorKey,
        localizationsDelegates: const [AppLocalizations.delegate],
        home: Consumer(
          builder: (context, ref, _) {
            globalState.appController = AppController(context, ref);
            globalState.measure = Measure.of(context, 1);
            return const ToolsView();
          },
        ),
      ),
    ),
  );
  await tester.pumpAndSettle();
}

Future<void> _disposeTools(WidgetTester tester) async {
  globalState.navigatorKey.currentState?.popUntil((route) => route.isFirst);
  await tester.pumpAndSettle();
  final searchBack = find.byIcon(Icons.arrow_back).hitTestable();
  if (searchBack.evaluate().isNotEmpty) {
    await tester.tap(searchBack.first);
    await tester.pumpAndSettle();
  }
  await tester.pump(const Duration(seconds: 6));
  await tester.pumpWidget(const SizedBox.shrink());
  await tester.pump(const Duration(seconds: 6));
  await tester.pumpAndSettle();
}

void main() {
  testWidgets('Windows defaults expose AI protection without sidebar flyout', (
    tester,
  ) async {
    await _pumpTools(tester);
    expect(globalState.config.appSetting.sidebarFlyout, isFalse);
    expect(find.text('AI 保护').hitTestable(), findsOneWidget);
    expect(find.text('固定住宅 IP 与保护服务状态'), findsOneWidget);
    expect(tester.takeException(), isNull);
    await _disposeTools(tester);
  }, skip: !system.isWindows);

  testWidgets('Windows settings entry opens the protection page read only', (
    tester,
  ) async {
    await _pumpTools(tester);
    await tester.tap(find.text('AI 保护'));
    await tester.pumpAndSettle();
    expect(find.byType(AiGuardView), findsOneWidget);
    expect(find.text('住宅线路保护'), findsWidgets);
    expect(find.text('实验功能，暂勿用于真实账号'), findsOneWidget);
    expect(tester.takeException(), isNull);
    await _disposeTools(tester);
  }, skip: !system.isWindows);

  for (final query in ['ai', '住宅']) {
    testWidgets('Windows settings search finds protection using $query', (
      tester,
    ) async {
      await _pumpTools(tester);
      await tester.tap(find.byIcon(Icons.search));
      await tester.pumpAndSettle();
      await tester.enterText(find.byType(TextField), query);
      await tester.pump(const Duration(milliseconds: 600));
      await tester.pumpAndSettle();
      expect(find.text('AI 保护').hitTestable(), findsOneWidget);
      expect(tester.takeException(), isNull);
      await _disposeTools(tester);
    }, skip: !system.isWindows);
  }
}

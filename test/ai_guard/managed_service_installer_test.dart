import 'dart:io';

import 'package:bett_box/ai_guard/managed_bridge.dart';
import 'package:bett_box/ai_guard/managed_service_installer.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test(
    'requests only the fixed elevated service installation command',
    () async {
      var requested = false;
      final bridge = ManagedGuardBridge(
        isWindows: true,
        applicationExecutable: r'C:\Program Files\BettBox\Bettbox.exe',
        fileExists: (_) async => true,
        transport: (_) async => const {
          'status': 'offline',
        },
      );
      final installer = ManagedServiceInstaller(
        bridge: bridge,
        isWindows: true,
        applicationExecutable: r'C:\Program Files\BettBox\Bettbox.exe',
        isAdministrator: () => false,
        requestElevation: (executable, arguments) async {
          requested = true;
          expect(
            executable,
            r'C:\Program Files\BettBox\claudeguard\claudeguard-daemon.exe',
          );
          expect(arguments, ['--install-managed-service']);
          return false;
        },
        fileExists: (_) async => true,
        delay: (_) async {},
      );

      expect(await installer.installAndWait(), isFalse);
      expect(requested, isTrue);
    },
  );

  test(
    'never invokes service installer from an absent bundle or non-Windows',
    () async {
      var elevated = false;
      final bridge = ManagedGuardBridge(
        isWindows: false,
        transport: (_) async => const {},
      );
      final installer = ManagedServiceInstaller(
        bridge: bridge,
        isWindows: true,
        applicationExecutable: r'C:\Program Files\BettBox\Bettbox.exe',
        isAdministrator: () => true,
        runElevated: (_, __) async {
          elevated = true;
          return ProcessResult(1, 0, '', '');
        },
        fileExists: (_) async => false,
      );
      expect(await installer.installAndWait(), isFalse);
      expect(elevated, isFalse);
    },
  );
}

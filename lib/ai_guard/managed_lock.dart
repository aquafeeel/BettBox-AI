import 'dart:io';

import 'package:win32/win32.dart' as win;
import 'package:win32_registry/win32_registry.dart' as registry;

/// A separate machine marker survives service downtime and GUI restarts.
/// The UI never deletes this marker or treats a failed read as permission.
final class ManagedProtectionLock {
  ManagedProtectionLock({bool? isWindows, bool Function()? readMarker})
    : _isWindows = isWindows ?? Platform.isWindows,
      _readMarker = readMarker ?? _readNativeMarker;
  final bool _isWindows;
  final bool Function() _readMarker;
  bool _latched = false;

  bool get enabled {
    if (!_isWindows) return false;
    if (_latched) return true;
    try {
      return _latched = _readMarker();
    } catch (_) {
      return _latched = true;
    }
  }

  void retain() {
    _latched = true;
  }

  bool allowsCoreMethod(String? method) =>
      !enabled ||
      const {
        'initClash',
        'getIsInit',
        'shutdown',
        'stopListener',
        'validateConfig',
        'importProfile',
        'getConfig',
        'getRuntimeConfig',
        'getProxyConfig',
        'exportConfig',
        'mergeProfiles',
        'getProxies',
        'getTraffic',
        'getTrafficSnapshot',
        'getConnections',
        'getConnectionsSummary',
        'getExternalProviders',
        'getExternalProvider',
        'getLogs',
        'getRequests',
        'getCountryCode',
        'getMemory',
        'getMode',
        'getCoreStatus',
        'getInterfaces',
        'parseNodes',
        'parseExternalProviderContent',
        'getOverlayStatus',
        'getDelayHistory',
        'getDelayRanking',
        'getDelayHistoryUsage',
        'startLog',
        'stopLog',
        'startTrackRequests',
        'stopTrackRequests',
      }.contains(method);

  static bool _readNativeMarker() {
    final registry.RegistryKey key;
    try {
      key = registry.LOCAL_MACHINE.open(
        r'SOFTWARE\BettBoxAI\Guard',
        config: registry.RegistryOpenConfig(
          access: registry.RegistryAccess(win.KEY_READ | win.KEY_WOW64_64KEY),
        ),
      );
    } on win.WindowsException catch (error) {
      if ((error.hr.code & 0xffff) == 2) return false;
      rethrow;
    }
    try {
      if (key.getInt('Enrolled') != 1) {
        throw StateError('Invalid machine marker');
      }
      return true;
    } finally {
      key.close();
    }
  }
}

final managedProtectionLock = ManagedProtectionLock();

final class ManagedProtectionActive implements Exception {
  const ManagedProtectionActive();
  @override
  String toString() => 'AI 保护已接管代理，请在 AI 保护页修改配置。';
}

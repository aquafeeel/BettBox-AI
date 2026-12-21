import 'package:bett_box/common/system.dart';
import 'package:bett_box/ai_guard/managed_lock.dart';
import 'package:proxy/proxy.dart';

/// Keeps ordinary UI settings from moving or removing the service-owned proxy.
class ManagedAwareProxy extends Proxy {
  ManagedAwareProxy({ManagedProtectionLock? lock, Proxy? delegate})
    : _lock = lock ?? managedProtectionLock,
      _delegate = delegate ?? Proxy();

  final ManagedProtectionLock _lock;
  final Proxy _delegate;

  @override
  Future<bool?> startProxy(int port, [List<String> bypassDomain = const []]) {
    if (_lock.enabled && port != 17890) {
      throw const ManagedProtectionActive();
    }
    return _delegate.startProxy(port, bypassDomain);
  }

  @override
  Future<bool?> stopProxy() {
    if (_lock.enabled) return Future.value(false);
    return _delegate.stopProxy();
  }
}

final proxy = system.isDesktop ? ManagedAwareProxy() : null;

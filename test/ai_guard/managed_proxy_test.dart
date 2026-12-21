import 'package:bett_box/ai_guard/managed_lock.dart';
import 'package:bett_box/common/proxy.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:proxy/proxy.dart';

class _ProxyFixture extends Proxy {
  final calls = <String>[];
  @override
  Future<bool?> startProxy(
    int port, [
    List<String> bypassDomain = const [],
  ]) async {
    calls.add('start:$port');
    return true;
  }

  @override
  Future<bool?> stopProxy() async {
    calls.add('stop');
    return true;
  }
}

void main() {
  test(
    'enrolled protection preserves its proxy across ordinary settings and exit',
    () async {
      var enrolled = false;
      final delegate = _ProxyFixture();
      final proxy = ManagedAwareProxy(
        lock: ManagedProtectionLock(
          isWindows: true,
          readMarker: () => enrolled,
        ),
        delegate: delegate,
      );
      expect(await proxy.startProxy(7890), isTrue);
      expect(await proxy.stopProxy(), isTrue);
      enrolled = true;
      expect(
        () => proxy.startProxy(7890),
        throwsA(isA<ManagedProtectionActive>()),
      );
      expect(await proxy.stopProxy(), isFalse);
      expect(await proxy.startProxy(17890), isTrue);
      expect(delegate.calls, ['start:7890', 'stop', 'start:17890']);
    },
  );
}

import 'package:bett_box/ai_guard/managed_lock.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('machine enrollment and read failures lock ordinary core mutations', () {
    var enrolled = false;
    final lock = ManagedProtectionLock(
      isWindows: true,
      readMarker: () => enrolled,
    );
    expect(lock.enabled, isFalse);
    enrolled = true;
    expect(lock.enabled, isTrue);
    enrolled = false;
    expect(lock.enabled, isTrue);
    expect(lock.allowsCoreMethod('setupConfig'), isFalse);
    expect(lock.allowsCoreMethod('startListener'), isFalse);
    expect(lock.allowsCoreMethod('changeProxy'), isFalse);
    expect(lock.allowsCoreMethod('setState'), isFalse);
    expect(lock.allowsCoreMethod('unknownMethod'), isFalse);
    expect(lock.allowsCoreMethod('stopListener'), isTrue);
    expect(lock.allowsCoreMethod('shutdown'), isTrue);
    expect(lock.allowsCoreMethod('getRuntimeConfig'), isTrue);
    expect(
      ManagedProtectionLock(
        isWindows: true,
        readMarker: () => throw StateError('denied'),
      ).enabled,
      isTrue,
    );
    expect(
      ManagedProtectionLock(
        isWindows: false,
        readMarker: () => throw StateError('unused'),
      ).enabled,
      isFalse,
    );
  });
}

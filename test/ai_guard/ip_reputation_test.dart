import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:bett_box/ai_guard/ip_reputation.dart';
import 'package:flutter_test/flutter_test.dart';

Map<String, Object?> reputationFixture() => {
  'ip': '198.51.100.10',
  'is_datacenter': false,
  'is_proxy': false,
  'is_vpn': false,
  'is_tor': false,
  'is_abuser': false,
  'location': {'country_code': 'US'},
  'company': {'name': 'Synthetic ISP'},
  'asn': {'asn': 64496, 'type': 'isp'},
};

void main() {
  test('preserves provider observations without inferring residential or a safety score', () {
    final report = IpReputationReport.parse(
      reputationFixture(),
      expectedIp: '198.51.100.10',
    );
    expect(report.complete, isTrue);
    expect(report.hasRisk, isFalse);
    expect(report.expectedMatches, isTrue);
    expect(report.country, 'US');
    expect(report.organization, 'Synthetic ISP');
    expect(report.asn, 64496);
    expect(report.networkType, 'isp');
    expect(report.summary, '本次查询未命中所列风险标记');
    expect(report.toString(), isNot(contains(report.ip)));
    expect(
      () => report.flags[ReputationFlag.proxy] = true,
      throwsUnsupportedError,
    );
  });

  test('missing and malformed flags remain unknown', () {
    final report = IpReputationReport.parse({
      'ip': '198.51.100.10',
      'is_proxy': 'false',
      'is_vpn': 0,
      'is_tor': null,
    });
    expect(report.complete, isFalse);
    expect(report.flags.values, everyElement(isNull));
    expect(report.expectedMatches, isNull);
    expect(report.summary, contains('数据不完整'));
  });

  test('risk flags and IP mismatch remain independent', () {
    final report = IpReputationReport.parse({
      ...reputationFixture(),
      'is_abuser': true,
    }, expectedIp: '198.51.100.11');
    expect(report.hasRisk, isTrue);
    expect(report.expectedMatches, isFalse);
    expect(report.summary, contains('不一致'));
    final risk = IpReputationReport.parse({
      ...reputationFixture(),
      'is_vpn': true,
    });
    expect(risk.summary, contains('命中风险标记'));
  });

  test('compares normalized IPv6 and rejects invalid responses', () {
    final report = IpReputationReport.parse({
      'ip': '2001:db8::1',
    }, expectedIp: '2001:0db8:0:0:0:0:0:1');
    expect(report.expectedMatches, isTrue);
    for (final value in <Map<String, Object?>>[
      {},
      {'ip': 'not-an-ip'},
      {'ip': 123},
      {'ip': '198.51.100.10', 'error': 'test error'},
    ]) {
      expect(() => IpReputationReport.parse(value), throwsFormatException);
    }
    expect(
      () =>
          IpReputationReport.parse(reputationFixture(), expectedIp: 'hostname'),
      throwsFormatException,
    );
  });

  test('limits untrusted labels and removes control characters', () {
    final report = IpReputationReport.parse({
      ...reputationFixture(),
      'company': {'name': '\n${'x' * 500}\r'},
    });
    expect(report.organization!.length, 160);
    expect(report.organization, isNot(contains('\n')));
  });

  test('runtime inventory excludes groups, builtins and unknown adapters', () {
    expect(
      reputationProxyNames(
        jsonEncode({
          'names': [
            'DIRECT',
            'REJECT',
            'Pool',
            'Residential',
            'Airport',
            'Future',
            'Residential',
          ],
          'types': [
            'Direct',
            'Reject',
            'Selector',
            'Socks5',
            'Shadowsocks',
            'Unknown',
            'Socks5',
          ],
          'groups': [
            {'name': 'Pool'},
          ],
        }),
      ),
      ['Residential', 'Airport'],
    );
    for (final raw in ['{}', '[]', '{"names":["a"],"types":[],"groups":[]}']) {
      expect(() => reputationProxyNames(raw), throwsFormatException);
    }
  });

  test('rejects invalid inputs before starting a request', () async {
    for (final port in [0, 65536]) {
      await expectLater(
        IpReputationClient().check(proxyPort: port, proxyName: 'Residential'),
        throwsFormatException,
      );
    }
    await expectLater(
      IpReputationClient().check(proxyPort: 1, proxyName: 'bad\r\n'),
      throwsFormatException,
    );
    await expectLater(
      IpReputationClient().check(
        proxyPort: 1,
        proxyName: 'R',
        apiKey: 'secret\r\n',
      ),
      throwsFormatException,
    );
    await expectLater(
      IpReputationClient().check(
        proxyPort: 1,
        proxyName: 'R',
        expectedIp: 'hostname',
      ),
      throwsFormatException,
    );
  });

  test('uses authenticated loopback CONNECT with exact node and never falls back on failure', () async {
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    final headers = <String?>[];
    final requests = <String>[];
    final subscription = server.listen((request) async {
      requests.add('${request.method} ${request.uri}');
      headers.add(request.headers.value(HttpHeaders.proxyAuthorizationHeader));
      if (headers.last == null) {
        request.response.statusCode = HttpStatus.proxyAuthenticationRequired;
        request.response.headers.set(
          HttpHeaders.proxyAuthenticateHeader,
          'Basic realm="toolbox"',
        );
      } else {
        request.response.statusCode = HttpStatus.badGateway;
      }
      await request.response.close();
    });
    try {
      await expectLater(
        IpReputationClient().check(
          proxyPort: server.port,
          proxyName: '住宅节点',
          apiKey: 'synthetic-key',
        ),
        throwsA(
          isA<HttpException>().having(
            (e) => e.message,
            'message',
            'IP reputation check failed',
          ),
        ),
      );
      expect(requests, isNotEmpty);
      expect(requests, everyElement('CONNECT api.ipapi.is:443'));
      final credential = utf8.decode(
        base64Decode(headers.whereType<String>().last.substring(6)),
      );
      expect(
        credential,
        '${utf8.encode('住宅节点').map((b) => b.toRadixString(16).padLeft(2, '0')).join()}:x',
      );
      expect(headers.join(), isNot(contains('synthetic-key')));
    } finally {
      await subscription.cancel();
      await server.close(force: true);
    }
  });

  test('overall deadline closes a stalled proxy', () async {
    final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    final sockets = <Socket>[];
    final closed = Completer<void>();
    final subscription = server.listen((socket) {
      sockets.add(socket);
      socket.listen(
        (_) {},
        onDone: () {
          if (!closed.isCompleted) closed.complete();
        },
      );
    });
    try {
      await expectLater(
        IpReputationClient().check(
          proxyPort: server.port,
          proxyName: 'Residential',
          timeout: const Duration(milliseconds: 200),
        ),
        throwsA(isA<HttpException>()),
      );
      await closed.future.timeout(const Duration(seconds: 3));
    } finally {
      for (final socket in sockets) {
        socket.destroy();
      }
      await subscription.cancel();
      await server.close();
    }
  });
}

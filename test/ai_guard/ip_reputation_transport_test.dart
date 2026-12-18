import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:bett_box/ai_guard/ip_reputation.dart';
import 'package:flutter_test/flutter_test.dart';

import 'ip_reputation_test.dart' show reputationFixture;

class TestHeaders implements HttpHeaders {
  final values = <String, Object>{};
  @override
  void set(String name, Object value, {bool preserveHeaderCase = false}) {
    values[name] = value;
  }

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

class TestResponse extends Stream<List<int>> implements HttpClientResponse {
  TestResponse(this.statusCode, this.body);
  @override
  final int statusCode;
  final List<int> body;
  @override
  StreamSubscription<List<int>> listen(
    void Function(List<int>)? onData, {
    Function? onError,
    void Function()? onDone,
    bool? cancelOnError,
  }) => Stream.value(body).listen(
    onData,
    onError: onError,
    onDone: onDone,
    cancelOnError: cancelOnError,
  );
  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

class TestRequest implements HttpClientRequest {
  TestRequest(this.response);
  final TestResponse response;
  @override
  bool followRedirects = true;
  @override
  final TestHeaders headers = TestHeaders();
  @override
  Future<HttpClientResponse> close() async => response;
  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

class TestClient implements HttpClient {
  TestClient(int code, List<int> body)
    : request = TestRequest(TestResponse(code, body));
  final TestRequest request;
  Uri? requested;
  bool forceClosed = false;
  @override
  Duration? connectionTimeout;
  @override
  String Function(Uri)? findProxy;
  @override
  Future<bool> Function(String, int, String, String?)? authenticateProxy;
  @override
  void addProxyCredentials(
    String host,
    int port,
    String realm,
    HttpClientCredentials credentials,
  ) {}
  @override
  Future<HttpClientRequest> getUrl(Uri url) async {
    requested = url;
    return request;
  }

  @override
  void close({bool force = false}) {
    forceClosed = force;
  }

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

void main() {
  test(
    'fixed HTTPS self lookup sends key only in Authorization and closes client',
    () async {
      final client = TestClient(
        200,
        utf8.encode(jsonEncode(reputationFixture())),
      );
      final report = await HttpOverrides.runZoned(
        () => IpReputationClient().check(
          proxyPort: 1234,
          proxyName: 'Residential',
          apiKey: 'synthetic-key',
          expectedIp: '198.51.100.10',
        ),
        createHttpClient: (_) => client,
      );
      expect(report.expectedMatches, isTrue);
      expect(client.requested.toString(), 'https://api.ipapi.is/');
      expect(client.requested!.query, isEmpty);
      expect(client.findProxy!(client.requested!), 'PROXY 127.0.0.1:1234');
      expect(client.request.followRedirects, isFalse);
      expect(
        client.request.headers.values[HttpHeaders.authorizationHeader],
        'Bearer synthetic-key',
      );
      expect(client.forceClosed, isTrue);
    },
  );

  for (final status in [302, 401, 429, 503]) {
    test(
      'rejects provider status $status without following a redirect',
      () async {
        final client = TestClient(
          status,
          utf8.encode('synthetic-private-error'),
        );
        await HttpOverrides.runZoned(() async {
          await expectLater(
            IpReputationClient().check(
              proxyPort: 1234,
              proxyName: 'Residential',
            ),
            throwsA(
              isA<HttpException>().having(
                (e) => e.message,
                'message',
                'IP reputation check failed',
              ),
            ),
          );
        }, createHttpClient: (_) => client);
        expect(client.request.followRedirects, isFalse);
        expect(client.forceClosed, isTrue);
      },
    );
  }

  for (final body in [
    'not-json',
    '[]',
    '{"error":"quota"}',
    'x' * (64 * 1024 + 1),
  ]) {
    test(
      'rejects malformed or excessive response (${body.length} bytes)',
      () async {
        final client = TestClient(200, utf8.encode(body));
        await HttpOverrides.runZoned(() async {
          await expectLater(
            IpReputationClient().check(
              proxyPort: 1234,
              proxyName: 'Residential',
            ),
            throwsA(isA<HttpException>()),
          );
        }, createHttpClient: (_) => client);
        expect(client.forceClosed, isTrue);
      },
    );
  }
}

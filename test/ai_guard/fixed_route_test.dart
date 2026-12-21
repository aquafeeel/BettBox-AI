import 'dart:convert';
import 'dart:io';

import 'package:bett_box/ai_guard/fixed_route.dart';
import 'package:flutter_test/flutter_test.dart';

Map<String, Object?> baseConfig() => {
  'mode': 'global',
  'proxies': [
    {
      'name': 'Airport',
      'type': 'ss',
      'server': '192.0.2.1',
      'port': 443,
      'cipher': 'aes-128-gcm',
      'password': 'airport',
    },
  ],
  'proxy-groups': [
    {
      'name': 'Default',
      'type': 'select',
      'proxies': ['Airport', 'DIRECT'],
    },
  ],
  'rules': ['MATCH,DIRECT'],
};
Map<String, Object?> build({
  Map<String, Object?>? base,
  String front = 'Airport',
  String server = '198.51.100.10',
  int port = 1080,
  String username = 'user',
  String password = ' secret ',
  List<String> names = const ['Claude.exe'],
}) => FixedResidentialRoute.build(
  base: base ?? baseConfig(),
  frontNode: front,
  server: server,
  port: port,
  username: username,
  password: password,
  processNames: names,
);

void main() {
  test('matches fixture parsed by the bundled Mihomo', () {
    final fixture = jsonDecode(
      File('core/testdata/ai_fixed_route.json').readAsStringSync(),
    );
    expect(build(), fixture);
  });
  test('isolated Windows chain fixture comes from the product generator', () {
    final base = <String, Object?>{
      'mixed-port': 7890,
      'allow-lan': false,
      'bind-address': '127.0.0.1',
      'log-level': 'debug',
      'ipv6': false,
      'dns': {'enable': false},
      'proxies': [
        {
          'name': 'Airport',
          'type': 'socks5',
          'server': '192.0.2.20',
          'port': 19080,
          'username': 'lab-airport',
          'password': 'airport-fixture',
          'udp': false,
        },
      ],
      'proxy-groups': [
        {
          'name': 'Default',
          'type': 'select',
          'proxies': ['Airport', 'DIRECT'],
        },
      ],
      'rules': ['MATCH,DIRECT'],
    };
    final actual = FixedResidentialRoute.build(
      base: base,
      frontNode: 'Airport',
      server: '192.0.2.20',
      port: 19081,
      username: 'lab-residential',
      password: 'residential-fixture',
      processNames: ['ProtectedProbe.exe'],
    );
    expect(
      actual,
      jsonDecode(File('core/testdata/ai_vm_chain.json').readAsStringSync()),
    );
  });
  test(
    'fixed chain precedes existing rules without changing base or credentials',
    () {
      final base = baseConfig();
      final original = jsonEncode(base);
      final result = build(
        base: base,
        names: ['Claude.exe', 'claude.exe', 'ChatGPT.exe'],
      );
      expect(jsonEncode(base), original);
      expect(result['mode'], 'rule');
      expect(result['find-process-mode'], 'always');
      final proxies = result['proxies']! as List;
      final residential = proxies.last as Map;
      expect(residential['dialer-proxy'], 'Airport');
      expect(residential['password'], ' secret ');
      expect(residential['udp'], false);
      expect(residential.containsKey('fallback'), false);
      expect(result['rules'], [
        'AND,((PROCESS-NAME,claude.exe),(NETWORK,UDP)),REJECT',
        'PROCESS-NAME,claude.exe,BettBox-AI-Residential',
        'AND,((PROCESS-NAME,chatgpt.exe),(NETWORK,UDP)),REJECT',
        'PROCESS-NAME,chatgpt.exe,BettBox-AI-Residential',
        'MATCH,DIRECT',
      ]);
      (proxies.first as Map)['server'] = 'changed';
      expect(jsonEncode(base), original);
    },
  );
  test('rejects missing, builtin, grouped and chained fronts', () {
    for (final front in [
      'missing',
      'DIRECT',
      'REJECT',
      'REJECT-DROP',
      'PASS-RULE',
      'Default',
      'bad,node',
    ]) {
      expect(() => build(front: front), throwsFormatException);
    }
    for (final mutation in [
      {'dialer-proxy': 'Default'},
      {'type': 'direct'},
      {'port': '443'},
      {'port': 0},
      {'port': 65536},
      {'server': ''},
    ]) {
      final base = baseConfig();
      ((base['proxies']! as List).first as Map).addAll(mutation);
      expect(() => build(base: base), throwsFormatException);
    }
  });
  test(
    'rejects invalid endpoint, credentials and rule injection without secrets',
    () {
      for (final server in [
        '',
        'https://secret',
        'host:1080',
        'example.com/path',
        ' host',
      ]) {
        expect(() => build(server: server), throwsFormatException);
      }
      for (final port in [-1, 0, 65536]) {
        expect(() => build(port: port), throwsFormatException);
      }
      for (final names in <List<String>>[
        [],
        ['../Claude.exe'],
        ['*'],
        ['Claude.exe\nMATCH,DIRECT'],
      ]) {
        expect(() => build(names: names), throwsFormatException);
      }
      expect(() => build(username: ''), throwsFormatException);
      expect(() => build(password: ''), throwsFormatException);
      expect(() => build(password: '密' * 100), throwsFormatException);
      try {
        build(server: 'https://secret');
      } on FormatException catch (error) {
        expect(error.toString(), isNot(contains('https://secret')));
      }
    },
  );
  test('rejects malformed collections, reserved and duplicate names', () {
    for (final key in ['proxies', 'proxy-groups', 'rules']) {
      final base = baseConfig()..[key] = 'invalid';
      expect(() => build(base: base), throwsFormatException);
    }
    final duplicate = baseConfig();
    (duplicate['proxies']! as List).add(
      Map<String, Object>.from((duplicate['proxies']! as List).first as Map),
    );
    expect(() => build(base: duplicate), throwsFormatException);
    final reserved = baseConfig();
    (reserved['proxy-groups']! as List).add(<String, Object>{
      'name': FixedResidentialRoute.proxyName,
    });
    expect(() => build(base: reserved), throwsFormatException);
    final once = build();
    expect(() => build(base: once), throwsFormatException);
  });
  test('rejects inbound bindings that may bypass process rules', () {
    for (final key in ['listeners', 'tunnels']) {
      for (final value in <Object>[
        'invalid',
        [
          {'proxy': 'DIRECT'},
        ],
      ]) {
        expect(
          () => build(base: baseConfig()..[key] = value),
          throwsFormatException,
        );
      }
      expect(
        build(base: baseConfig()..[key] = []),
        isA<Map<String, Object?>>(),
      );
    }
  });
  test('escapes Unicode and punctuation in selected executable names', () {
    final result = build(names: ['AI, Helper (CN).exe']);
    expect(result['rules'], [
      r'AND,((PROCESS-NAME-REGEX,^ai\x2c helper \x28cn\x29\.exe$),(NETWORK,UDP)),REJECT',
      r'PROCESS-NAME-REGEX,^ai\x2c helper \x28cn\x29\.exe$,BettBox-AI-Residential',
      'MATCH,DIRECT',
    ]);
  });
}

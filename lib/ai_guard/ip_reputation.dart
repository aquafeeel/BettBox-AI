import 'dart:async';
import 'dart:convert';
import 'dart:io';

enum ReputationFlag { datacenter, proxy, vpn, tor, abuse }

/// Third-party observations, never authorization to release protected apps.
final class IpReputationReport {
  IpReputationReport._({
    required this.ip,
    required this.checkedAt,
    required this.flags,
    required this.expectedMatches,
    this.country,
    this.organization,
    this.asn,
    this.networkType,
  });

  factory IpReputationReport.parse(
    Map<String, Object?> json, {
    String? expectedIp,
    DateTime? now,
  }) {
    final rawIp = json['ip'];
    final address = rawIp is String ? InternetAddress.tryParse(rawIp) : null;
    if (json['error'] != null ||
        rawIp is! String ||
        address == null ||
        rawIp.contains('%')) {
      throw const FormatException('Invalid reputation response');
    }
    final expected = expectedIp == null || expectedIp.isEmpty
        ? null
        : InternetAddress.tryParse(expectedIp);
    if (expectedIp != null &&
        expectedIp.isNotEmpty &&
        (expected == null || expectedIp.contains('%'))) {
      throw const FormatException('Invalid expected IP');
    }
    String? text(Object? value) {
      if (value is! String || value.isEmpty) return null;
      final clean = value.replaceAll(RegExp(r'[\x00-\x1f\x7f]'), '');
      return clean.substring(0, clean.length.clamp(0, 160));
    }

    final location = json['location'];
    final asn = json['asn'];
    final company = json['company'];
    const keys = {
      ReputationFlag.datacenter: 'is_datacenter',
      ReputationFlag.proxy: 'is_proxy',
      ReputationFlag.vpn: 'is_vpn',
      ReputationFlag.tor: 'is_tor',
      ReputationFlag.abuse: 'is_abuser',
    };
    return IpReputationReport._(
      ip: address.address,
      checkedAt: (now ?? DateTime.now()).toUtc(),
      expectedMatches: expected == null ? null : expected == address,
      flags: Map.unmodifiable({
        for (final entry in keys.entries)
          entry.key: json[entry.value] is bool
              ? json[entry.value] as bool
              : null,
      }),
      country: location is Map ? text(location['country_code']) : null,
      organization: company is Map ? text(company['name']) : null,
      asn: asn is Map && asn['asn'] is int ? asn['asn'] as int : null,
      networkType: asn is Map ? text(asn['type']) : null,
    );
  }

  final String ip;
  final DateTime checkedAt;
  final Map<ReputationFlag, bool?> flags;
  final bool? expectedMatches;
  final String? country;
  final String? organization;
  final int? asn;
  final String? networkType;

  bool get hasRisk => flags.values.any((value) => value == true);
  bool get complete => flags.values.every((value) => value != null);

  String get summary => expectedMatches == false
      ? '出口与预期 IP 不一致'
      : hasRisk
      ? '第三方数据库命中风险标记'
      : !complete
      ? '数据不完整，无法判断全部风险项'
      : '本次查询未命中所列风险标记';

  @override
  String toString() => 'IpReputationReport(<redacted>)';
}

/// Fixed HTTPS provider through a required loopback tool proxy. No DIRECT route,
/// redirects, retries, certificate exceptions or persistent cache.
final class IpReputationClient {
  static final endpoint = Uri.https('api.ipapi.is', '/');

  Future<IpReputationReport> check({
    required int proxyPort,
    required String proxyName,
    String? apiKey,
    String? expectedIp,
    Duration timeout = const Duration(seconds: 15),
  }) async {
    if (proxyPort < 1 ||
        proxyPort > 65535 ||
        proxyName.isEmpty ||
        proxyName.length > 512 ||
        RegExp(r'[\x00-\x1f\x7f]').hasMatch(proxyName) ||
        timeout <= Duration.zero ||
        (apiKey != null &&
            (apiKey.length > 512 ||
                !RegExp(r'^[\x21-\x7e]*$').hasMatch(apiKey))) ||
        (expectedIp != null &&
            expectedIp.isNotEmpty &&
            (InternetAddress.tryParse(expectedIp) == null ||
                expectedIp.contains('%')))) {
      throw const FormatException('Invalid reputation request');
    }
    final client = HttpClient()..connectionTimeout = timeout;
    final user = utf8
        .encode(proxyName)
        .map((byte) => byte.toRadixString(16).padLeft(2, '0'))
        .join();
    client.findProxy = (_) => 'PROXY 127.0.0.1:$proxyPort';
    client.addProxyCredentials(
      '127.0.0.1',
      proxyPort,
      'toolbox',
      HttpClientBasicCredentials(user, 'x'),
    );
    client.authenticateProxy = (host, port, scheme, realm) async {
      if (host != '127.0.0.1' ||
          port != proxyPort ||
          scheme.toLowerCase() != 'basic') {
        return false;
      }
      client.addProxyCredentials(
        host,
        port,
        realm ?? '',
        HttpClientBasicCredentials(user, 'x'),
      );
      return true;
    };
    Future<IpReputationReport> run() async {
      final request = await client.getUrl(endpoint);
      request.followRedirects = false;
      request.headers.set(HttpHeaders.acceptHeader, 'application/json');
      if (apiKey != null && apiKey.isNotEmpty) {
        request.headers.set(HttpHeaders.authorizationHeader, 'Bearer $apiKey');
      }
      final response = await request.close();
      if (response.statusCode != HttpStatus.ok) {
        throw const HttpException('Reputation provider unavailable');
      }
      final bytes = <int>[];
      await for (final chunk in response) {
        if (bytes.length + chunk.length > 64 * 1024) {
          throw const FormatException('Reputation response too large');
        }
        bytes.addAll(chunk);
      }
      final decoded = jsonDecode(utf8.decode(bytes));
      if (decoded is! Map<String, Object?>) {
        throw const FormatException('Invalid reputation response');
      }
      return IpReputationReport.parse(decoded, expectedIp: expectedIp);
    }

    try {
      return await run().timeout(timeout);
    } catch (_) {
      throw const HttpException('IP reputation check failed');
    } finally {
      client.close(force: true);
    }
  }
}

/// Reads the core's compact runtime inventory, excluding mutable groups and
/// built-in direct/reject routes. Does not load or execute subscription scripts.
List<String> reputationProxyNames(String raw) {
  final decoded = jsonDecode(raw);
  if (decoded is! Map) throw const FormatException('Invalid proxy inventory');
  final names = decoded['names'];
  final types = decoded['types'];
  final groups = decoded['groups'];
  if (names is! List ||
      types is! List ||
      names.length != types.length ||
      groups is! List) {
    throw const FormatException('Invalid proxy inventory');
  }
  final groupNames = groups
      .whereType<Map<dynamic, dynamic>>()
      .map((g) => g['name'])
      .toSet();
  const allowed = {
    'Shadowsocks',
    'ShadowsocksR',
    'Vmess',
    'Vless',
    'Trojan',
    'Hysteria',
    'Hysteria2',
    'Tuic',
    'WireGuard',
    'Socks5',
    'Http',
    'Mieru',
    'AnyTLS',
    'Ssh',
    'Snell',
  };
  return <String>{
    for (var i = 0; i < names.length; i++)
      if (names[i] is String &&
          (names[i] as String).isNotEmpty &&
          !groupNames.contains(names[i]) &&
          allowed.contains(types[i]))
        names[i] as String,
  }.toList();
}

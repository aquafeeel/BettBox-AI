import 'dart:convert';
import 'dart:io';

/// Produces an in-memory configuration only. The caller must keep applications
/// blocked until the service verifies the applied configuration and egress.
class FixedResidentialRoute {
  static const proxyName = 'BettBox-AI-Residential';

  static Map<String, Object?> build({
    required Map<String, Object?> base,
    required String frontNode,
    required String server,
    required int port,
    required String username,
    required String password,
    required List<String> processNames,
  }) {
    Never invalid() => throw const FormatException(
      'Invalid fixed residential route configuration',
    );
    bool safeName(String value) =>
        value.isNotEmpty && !RegExp(r'[\x00-\x1f\x7f,()]').hasMatch(value);
    if (!safeName(frontNode) ||
        frontNode == proxyName ||
        [
          'DIRECT',
          'REJECT',
          'REJECT-DROP',
          'PASS',
          'PASS-RULE',
          'COMPATIBLE',
          'GLOBAL',
        ].contains(frontNode.toUpperCase())) {
      invalid();
    }
    final address = InternetAddress.tryParse(server);
    final validHost =
        server.length <= 253 &&
        server
            .split('.')
            .every(
              (label) =>
                  RegExp(r'^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$')
                      .hasMatch(label),
            );
    if (server.isEmpty ||
        server != server.trim() ||
        (address == null && !validHost) ||
        port < 1 ||
        port > 65535 ||
        username.isEmpty ||
        utf8.encode(username).length > 255 ||
        password.isEmpty ||
        utf8.encode(password).length > 255 ||
        processNames.isEmpty ||
        processNames.length > 128 ||
        processNames.any(
          (name) =>
              name.length > 260 ||
              !name.toLowerCase().endsWith('.exe') ||
              name.contains(RegExp(r'[\\/:]')) ||
              RegExp(r'[\x00-\x1f\x7f]').hasMatch(name),
        )) {
      invalid();
    }
    // A JSON round trip creates a detached tree and rejects unsupported values.
    final Map<String, Object?> result;
    try {
      result = (jsonDecode(jsonEncode(base)) as Map).cast<String, Object?>();
    } catch (_) {
      invalid();
    }
    final rawProxies = result['proxies'];
    final rawGroups = result['proxy-groups'];
    final rawRules = result['rules'];
    // Explicit listener proxy bindings and tunnels can bypass top-level rules.
    // This initial generator supports the normal rule-based inbound path only.
    for (final key in ['listeners', 'tunnels']) {
      final value = result[key];
      if (value != null && (value is! List || value.isNotEmpty)) invalid();
    }
    if (rawProxies is! List ||
        (rawGroups != null && rawGroups is! List) ||
        (rawRules != null &&
            (rawRules is! List || rawRules.any((rule) => rule is! String)))) {
      invalid();
    }
    final proxies = <Map<String, Object?>>[];
    for (final entry in rawProxies) {
      if (entry is! Map<String, Object?> || entry['name'] is! String) {
        invalid();
      }
      proxies.add(entry);
    }
    final names = proxies.map((p) => p['name']).toList();
    if (names.toSet().length != names.length || names.contains(proxyName)) {
      invalid();
    }
    final fronts = proxies.where((p) => p['name'] == frontNode).toList();
    if (fronts.length != 1) {
      invalid();
    }
    final front = fronts.single;
    // Select a concrete airport node, never a mutable group or an existing chain.
    if (!{
          'ss',
          'ssr',
          'vmess',
          'vless',
          'trojan',
          'hysteria',
          'hysteria2',
          'tuic',
          'wireguard',
          'socks5',
          'http',
          'mieru',
          'anytls',
          'ssh',
          'snell',
        }.contains(front['type']) ||
        front['dialer-proxy'] != null ||
        front['server'] is! String ||
        (front['server'] as String).trim().isEmpty ||
        front['port'] is! int ||
        (front['port'] as int) < 1 ||
        (front['port'] as int) > 65535) {
      invalid();
    }
    if (rawGroups is List) {
      for (final group in rawGroups) {
        if (group is! Map ||
            group['name'] is! String ||
            group['name'] == proxyName ||
            group['name'] == frontNode) {
          invalid();
        }
      }
    }
    proxies.add({
      'name': proxyName,
      'type': 'socks5',
      'server': server,
      'port': port,
      'username': username,
      'password': password,
      'udp': false,
      'dialer-proxy': frontNode,
    });
    final protectedNames = processNames
        .map((name) => name.toLowerCase())
        .toSet();
    result['proxies'] = proxies;
    result['mode'] = 'rule';
    result['find-process-mode'] = 'always';
    String processMatcher(String name) {
      if (RegExp(
        r'^[a-zA-Z0-9_. -]+\.exe$',
        caseSensitive: false,
      ).hasMatch(name)) {
        return 'PROCESS-NAME,$name';
      }
      final pattern = RegExp.escape(name)
          .replaceAll(r'\(', r'\x28')
          .replaceAll(r'\)', r'\x29')
          .replaceAll(',', r'\x2c');
      return 'PROCESS-NAME-REGEX,^$pattern\$';
    }

    result['rules'] = [
      for (final name in protectedNames) ...[
        'AND,((${processMatcher(name)}),(NETWORK,UDP)),REJECT',
        '${processMatcher(name)},$proxyName',
      ],
      if (rawRules is List) ...rawRules,
    ];
    return result;
  }
}

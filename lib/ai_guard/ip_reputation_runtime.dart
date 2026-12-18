import 'package:bett_box/clash/clash.dart';

import 'ip_reputation.dart';

Future<List<String>> loadReputationNodes() async =>
    reputationProxyNames(await clashCore.clashInterface.getProxies());

Future<IpReputationReport> checkNodeReputation(
  String node,
  String apiKey,
  String expectedIp,
) async {
  // Reject removed nodes and mutable groups before opening the tool proxy.
  if (!(await loadReputationNodes()).contains(node)) {
    throw const FormatException('Selected node unavailable');
  }
  try {
    final port = await clashCore.startToolProxy();
    return await IpReputationClient().check(
      proxyPort: port,
      proxyName: node,
      apiKey: apiKey,
      expectedIp: expectedIp,
    );
  } finally {
    await clashCore.stopToolProxy();
  }
}

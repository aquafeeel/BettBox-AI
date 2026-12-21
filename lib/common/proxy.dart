import 'package:bett_box/common/system.dart';
import 'package:proxy/proxy.dart';

// The protection service owns its dedicated listener and WFP filters.
// Ordinary system-proxy settings continue to use the user's normal BettBox core.
final proxy = system.isDesktop ? Proxy() : null;

import 'dart:async';

import 'package:material_ui/material_ui.dart';
import 'package:bett_box/ai_guard/ai_guard.dart';
import 'package:bett_box/ai_guard/managed_bridge.dart';
import 'package:bett_box/ai_guard/ip_reputation_runtime.dart';

import 'residential_draft.dart';
import 'ip_reputation.dart';
import 'protection_scope_notice.dart';

class AiGuardView extends StatefulWidget {
  const AiGuardView({
    super.key,
    this.loadStatus,
    this.loadManagedStatus,
    this.loadBase,
    this.autoRefresh = true,
  });

  /// Kept for older snapshot-view tests and compatibility callers.
  final Future<AiGuardSnapshot> Function()? loadStatus;
  final Future<ManagedGuardSnapshot> Function()? loadManagedStatus;
  final Future<Map<String, Object?>> Function()? loadBase;
  final bool autoRefresh;

  @override
  State<AiGuardView> createState() => _AiGuardViewState();
}

class _AiGuardViewState extends State<AiGuardView> {
  late Future<ManagedGuardSnapshot> _managedStatus;
  late Future<AiGuardSnapshot>? _legacyStatus;
  Timer? _statusTimer;
  bool _managedLoading = false;

  @override
  void initState() {
    super.initState();
    _managedStatus = _loadManagedStatus();
    _legacyStatus = widget.loadStatus == null ? null : _loadLegacyStatus();
    if (widget.autoRefresh) {
      _statusTimer = Timer.periodic(const Duration(seconds: 4), (_) {
        _refreshManagedStatus();
      });
    }
  }

  @override
  void dispose() {
    _statusTimer?.cancel();
    super.dispose();
  }

  void _refreshManagedStatus() {
    if (!mounted || _managedLoading) return;
    final next = _loadManagedStatus();
    setState(() {
      _managedStatus = next;
    });
  }

  Future<ManagedGuardSnapshot> _loadManagedStatus() async {
    _managedLoading = true;
    try {
      return await (widget.loadManagedStatus ??
          ManagedGuardBridge().readStatus)();
    } catch (_) {
      return const ManagedGuardSnapshot();
    } finally {
      _managedLoading = false;
    }
  }

  Future<AiGuardSnapshot> _loadLegacyStatus() async {
    try {
      return await widget.loadStatus!();
    } catch (_) {
      return const AiGuardSnapshot(availability: AiGuardAvailability.failed);
    }
  }

  String _legacyMessage(AiGuardSnapshot? value) {
    if (value == null) return '无法确认保护状态';
    if (value.availability != AiGuardAvailability.online) {
      return switch (value.availability) {
        AiGuardAvailability.unsupported => '当前系统暂不支持 AI 保护服务',
        AiGuardAvailability.notInstalled => '尚未安装配套保护组件',
        AiGuardAvailability.timeout => '保护服务响应超时，请检查服务后重试',
        AiGuardAvailability.invalidResponse => '保护服务返回格式异常，请核对组件版本',
        AiGuardAvailability.failed => '读取保护状态失败，请检查服务后重试',
        _ => '保护服务不可用，无法确认状态',
      };
    }
    return value.passed ? '后台最近一次检查通过' : '保护尚未通过核验';
  }

  String _managedMessage(ManagedGuardSnapshot? value) {
    if (value == null || !value.online) {
      if (value?.enrolled == true) return '服务离线，当前阻断状态无法核验。请恢复服务后再启动已登记程序。';
      return '暂时无法读取保护服务状态。请刷新重试，开启保护时会检查安装并请求管理员确认。';
    }
    if (value.active) {
      return '已登记程序的固定出口已核验，出口 ${value.expectedIp}，共 ${value.programPaths.length} 个程序路径。';
    }
    if (value.enrolled && value.blockedVerified) {
      return '已阻断已登记程序的直接连接。恢复固定出口并完成核验后恢复指定代理连接。';
    }
    if (value.enrolled) return '尚无法核验已登记程序的阻断状态，请勿启动真实软件账号。';
    return '服务在线，尚未启用受保护软件。';
  }

  @override
  Widget build(BuildContext context) => ListView(
    padding: const EdgeInsets.all(24),
    children: [
      Text('住宅线路保护', style: Theme.of(context).textTheme.headlineMedium),
      const SizedBox(height: 8),
      const Text('为固定住宅出口设置断网保护，避免住宅链路故障时应用绕行到其他网络。'),
      const SizedBox(height: 12),
      const ProtectionScopeNotice(),
      const SizedBox(height: 16),
      FutureBuilder<ManagedGuardSnapshot>(
        future: _managedStatus,
        builder: (context, snapshot) => Card(
          child: Padding(
            padding: const EdgeInsets.all(20),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  snapshot.connectionState == ConnectionState.waiting
                      ? '正在读取服务状态…'
                      : _managedMessage(snapshot.data),
                  style: Theme.of(context).textTheme.titleMedium,
                ),
                if (snapshot.data case final status?
                    when status.online && status.enrolled) ...[
                  const SizedBox(height: 10),
                  Text('状态 ${status.phase} · 保护端口 ${status.proxyPort}'),
                  if (status.observedIp != null)
                    Text('最近实测出口 ${status.observedIp}'),
                  if (status.checkedAt != null)
                    Text('最近核验 ${status.checkedAt!.toLocal()}'),
                  if (status.labBuild) const Text('当前服务为隔离实验室构建，不能用于真实软件账号。'),
                ],
                const SizedBox(height: 12),
                OutlinedButton.icon(
                  onPressed: snapshot.connectionState == ConnectionState.waiting
                      ? null
                      : _refreshManagedStatus,
                  icon: const Icon(Icons.refresh),
                  label: const Text('刷新保护状态'),
                ),
              ],
            ),
          ),
        ),
      ),
      if (_legacyStatus case final legacy?) ...[
        const SizedBox(height: 8),
        FutureBuilder<AiGuardSnapshot>(
          future: legacy,
          builder: (context, snapshot) => Card(
            child: ListTile(
              title: Text(_legacyMessage(snapshot.data)),
              subtitle: const Text('兼容状态来源'),
              trailing: OutlinedButton.icon(
                onPressed: () {
                  setState(() {
                    _legacyStatus = _loadLegacyStatus();
                  });
                },
                icon: const Icon(Icons.refresh),
                label: const Text('刷新状态'),
              ),
            ),
          ),
        ),
      ],
      const SizedBox(height: 24),
      IpReputationView(
        loadNodes: loadReputationNodes,
        check: checkNodeReputation,
      ),
      const SizedBox(height: 24),
      if (widget.loadBase != null)
        ResidentialDraftView(
          loadBase: widget.loadBase!,
          showScopeNotice: false,
        ),
    ],
  );
}

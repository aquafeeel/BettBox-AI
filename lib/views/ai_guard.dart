import 'package:material_ui/material_ui.dart';
import 'package:bett_box/ai_guard/ai_guard.dart';
import 'package:bett_box/ai_guard/ip_reputation_runtime.dart';

import 'residential_draft.dart';
import 'ip_reputation.dart';

class AiGuardView extends StatefulWidget {
  const AiGuardView({super.key, this.loadStatus, this.loadBase});
  final Future<AiGuardSnapshot> Function()? loadStatus;
  final Future<Map<String, Object?>> Function()? loadBase;
  @override
  State<AiGuardView> createState() => _AiGuardViewState();
}

class _AiGuardViewState extends State<AiGuardView> {
  late Future<AiGuardSnapshot> _status;
  @override
  void initState() {
    super.initState();
    _status = _loadStatus();
  }

  Future<AiGuardSnapshot> _loadStatus() async {
    try {
      return await (widget.loadStatus ?? AiGuardBridge().readStatus)();
    } catch (_) {
      return const AiGuardSnapshot(availability: AiGuardAvailability.failed);
    }
  }

  String _message(AiGuardSnapshot? value) {
    if (value == null) return '无法确认保护状态';
    if (value.availability != AiGuardAvailability.online) {
      return switch (value.availability) {
        AiGuardAvailability.unsupported => '当前系统暂不支持 AI 保护服务',
        AiGuardAvailability.notInstalled => '尚未安装配套保护组件，请继续使用现有 ClaudeGuard',
        AiGuardAvailability.timeout => '保护服务响应超时，请检查服务后重试',
        AiGuardAvailability.invalidResponse => '保护服务返回格式异常，请核对组件版本',
        AiGuardAvailability.failed => '读取保护状态失败，请检查服务后重试',
        _ => '保护服务不可用，无法确认保护状态',
      };
    }
    return value.passed ? '后台报告最近一次检查通过' : '保护尚未通过核验';
  }

  @override
  Widget build(BuildContext context) => ListView(
    padding: const EdgeInsets.all(24),
    children: [
      Text('AI 保护', style: Theme.of(context).textTheme.headlineMedium),
      const SizedBox(height: 16),
      FutureBuilder<AiGuardSnapshot>(
        future: _status,
        builder: (context, snapshot) => Card(
          child: Padding(
            padding: const EdgeInsets.all(20),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  snapshot.connectionState == ConnectionState.waiting
                      ? '正在连接保护服务…'
                      : _message(snapshot.data),
                ),
                const SizedBox(height: 12),
                const Text('此处仅显示后台快照，不能作为自动放行应用的依据。'),
                const SizedBox(height: 12),
                OutlinedButton.icon(
                  onPressed: snapshot.connectionState == ConnectionState.waiting
                      ? null
                      : () => setState(() {
                          _status = _loadStatus();
                        }),
                  icon: const Icon(Icons.refresh),
                  label: const Text('刷新状态'),
                ),
              ],
            ),
          ),
        ),
      ),
      const SizedBox(height: 24),
      IpReputationView(
        loadNodes: loadReputationNodes,
        check: checkNodeReputation,
      ),
      const SizedBox(height: 24),
      Text('固定住宅 IP 设置流程', style: Theme.of(context).textTheme.titleLarge),
      const SizedBox(height: 12),
      const Text('1. 导入机场订阅\n2. 选择前置节点并填写住宅代理\n3. 选择需要保护的软件\n4. 核验实际出口后开启保护'),
      const SizedBox(height: 16),
      if (widget.loadBase != null) ...[
        ResidentialDraftView(loadBase: widget.loadBase!),
        const SizedBox(height: 16),
      ],
      const Text(
        '开发预览版目前接入只读状态。统一配置、后台安装和保护启停尚未接入，请继续使用现有 ClaudeGuard 管理保护。此页面不会修改代理或防火墙，也不会自动启动 AI 软件。',
      ),
    ],
  );
}

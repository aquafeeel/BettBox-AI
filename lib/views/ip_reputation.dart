import 'package:material_ui/material_ui.dart';
import 'package:bett_box/ai_guard/ip_reputation.dart';

typedef ReputationCheck = Future<IpReputationReport> Function(
  String node,
  String apiKey,
  String expectedIp,
);

class IpReputationView extends StatefulWidget {
  const IpReputationView({
    super.key,
    required this.loadNodes,
    required this.check,
  });
  final Future<List<String>> Function() loadNodes;
  final ReputationCheck check;

  @override
  State<IpReputationView> createState() => _IpReputationViewState();
}

class _IpReputationViewState extends State<IpReputationView> {
  final _key = TextEditingController();
  final _expected = TextEditingController();
  List<String> _nodes = [];
  String? _node;
  String? _message;
  IpReputationReport? _report;
  bool _busy = false;
  bool _consent = false;

  @override
  void dispose() {
    _key.dispose();
    _expected.dispose();
    super.dispose();
  }

  void _invalidate() => setState(() {
    _report = null;
    _message = null;
  });

  Future<void> _load() async {
    setState(() {
      _busy = true;
      _report = null;
      _message = null;
      _node = null;
      _nodes = [];
    });
    try {
      final nodes = await widget.loadNodes().timeout(
        const Duration(seconds: 10),
      );
      if (!mounted) return;
      setState(() {
        _nodes = nodes;
        // Explicit selection prevents accidentally testing an airport node as a residential exit.
        _message = nodes.isEmpty
            ? '没有已加载节点，请先启动核心并加载订阅。'
            : '请选择要检测的住宅节点。草稿中的未应用节点不在此列表。';
      });
    } catch (_) {
      if (mounted) {
        setState(() {
          _message = '读取运行节点失败，请确认核心已启动后重试。';
        });
      }
    } finally {
      if (mounted) {
        setState(() {
          _busy = false;
        });
      }
    }
  }

  Future<void> _check() async {
    if (_node == null || !_consent || _busy) return;
    final expected = _expected.text.trim();
    setState(() {
      _busy = true;
      _report = null;
      _message = null;
    });
    try {
      final report = await widget.check(_node!, _key.text.trim(), expected);
      if (mounted) {
        setState(() {
          _report = report;
        });
      }
    } catch (_) {
      if (mounted) {
        setState(() {
          _message = '检测未完成，请检查节点、预期 IP、API Key 或服务额度后重试。未获得结果不代表低风险。';
        });
      }
    } finally {
      if (mounted) {
        setState(() {
          _busy = false;
        });
      }
    }
  }

  @override
  Widget build(BuildContext context) => Column(
    crossAxisAlignment: CrossAxisAlignment.start,
    children: [
      Text('IP 纯净度检测', style: Theme.of(context).textTheme.titleLarge),
      const SizedBox(height: 8),
      const Text('手动查询已加载节点的出口及第三方风险标记。不会应用住宅草稿、切换节点或改变保护状态。'),
      const SizedBox(height: 8),
      OutlinedButton(
        onPressed: _busy ? null : _load,
        child: const Text('读取可检测节点'),
      ),
      if (_nodes.isNotEmpty) ...[
        const SizedBox(height: 12),
        DropdownButtonFormField<String>(
          key: ValueKey(_nodes.join('\n')),
          initialValue: _node,
          isExpanded: true,
          decoration: const InputDecoration(labelText: '本次检测节点'),
          items: [
            for (final node in _nodes)
              DropdownMenuItem(
                value: node,
                child: Text(node, overflow: TextOverflow.ellipsis),
              ),
          ],
          onChanged: _busy
              ? null
              : (value) {
                  _invalidate();
                  setState(() {
                    _node = value;
                  });
                },
        ),
        const SizedBox(height: 12),
        TextField(
          controller: _expected,
          enabled: !_busy,
          onChanged: (_) => _invalidate(),
          decoration: const InputDecoration(
            labelText: '预期固定出口 IP，可选',
            helperText: '填写公网 IP，不是住宅代理服务器地址',
          ),
        ),
        const SizedBox(height: 12),
        TextField(
          controller: _key,
          enabled: !_busy,
          obscureText: true,
          autocorrect: false,
          enableSuggestions: false,
          onChanged: (_) => _invalidate(),
          decoration: const InputDecoration(
            labelText: 'ipapi.is API Key，可选',
            helperText: '仅保留在此页面内存中。匿名查询可能缺少风险字段。',
          ),
        ),
        CheckboxListTile(
          contentPadding: EdgeInsets.zero,
          value: _consent,
          onChanged: _busy
              ? null
              : (value) {
                  _invalidate();
                  setState(() {
                    _consent = value ?? false;
                  });
                },
          title: const Text('同意通过所选节点连接 ipapi.is 查询'),
          subtitle: const Text(
            '第三方会看到该出口 IP，并收到填写的 API Key。不会发送住宅代理账号、密码或 Claude 账号信息。',
          ),
        ),
        FilledButton(
          onPressed: !_busy && _consent && _node != null ? _check : null,
          child: Text(_busy ? '正在检测…' : '检测所选出口'),
        ),
      ],
      if (_message != null)
        Padding(
          padding: const EdgeInsets.only(top: 12),
          child: Text(_message!),
        ),
      if (_report case final report?) ...[
        const SizedBox(height: 12),
        Text(report.summary, style: Theme.of(context).textTheme.titleMedium),
        SelectableText('本次出口 ${report.ip}'),
        Text(
          '预期 IP 对比 ${switch (report.expectedMatches) {
            true => '一致',
            false => '不一致',
            null => '未设置',
          }}',
        ),
        Text('国家 ${report.country ?? '未知'} · ASN ${report.asn ?? '未知'}'),
        Text('网络组织 ${report.organization ?? '未知'}'),
        Text('数据库网络类型 ${report.networkType ?? '未知'}'),
        for (final entry in const {
          ReputationFlag.datacenter: '机房',
          ReputationFlag.proxy: '代理',
          ReputationFlag.vpn: 'VPN',
          ReputationFlag.tor: 'Tor',
          ReputationFlag.abuse: '滥用记录',
        }.entries)
          Text(
            '${entry.value}标记 ${switch (report.flags[entry.key]) {
              true => '命中',
              false => '未命中',
              null => '未知／数据源未提供',
            }}',
          ),
        Text('查询时间 ${report.checkedAt.toLocal()} · 数据源 ipapi.is'),
      ],
      const SizedBox(height: 12),
      const Text(
        '仅供参考，未命中标记不能证明独享住宅、静态 IP 或账号安全。不生成 Claude 官方分数。DNS／WebRTC 泄漏尚未检测，也不代表 Claude 软件实际走相同出口。',
      ),
    ],
  );
}

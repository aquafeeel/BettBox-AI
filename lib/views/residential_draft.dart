import 'package:material_ui/material_ui.dart';
import 'package:bett_box/ai_guard/fixed_route.dart';

/// In-memory draft only. No persistence, proxy mutation or service commands.
class ResidentialDraftView extends StatefulWidget {
  const ResidentialDraftView({super.key, required this.loadBase});
  final Future<Map<String, Object?>> Function() loadBase;
  @override
  State<ResidentialDraftView> createState() => _ResidentialDraftViewState();
}

class _ResidentialDraftViewState extends State<ResidentialDraftView> {
  final _server = TextEditingController();
  final _port = TextEditingController(text: '1080');
  final _username = TextEditingController();
  final _password = TextEditingController();
  final _processes = TextEditingController(text: 'Claude.exe\nChatGPT.exe');
  Map<String, Object?>? _base;
  List<String> _nodes = [];
  String? _front;
  String? _message;
  bool _loading = false;

  @override
  void dispose() {
    for (final controller in [
      _server,
      _port,
      _username,
      _password,
      _processes,
    ]) {
      controller.dispose();
    }
    super.dispose();
  }

  Future<void> _load() async {
    setState(() {
      _loading = true;
      _base = null;
      _front = null;
      _nodes = [];
      _message = null;
    });
    try {
      final base = await widget.loadBase().timeout(const Duration(seconds: 15));
      final proxies = base['proxies'];
      final nodes = proxies is List
          ? proxies
                .whereType<Map<dynamic, dynamic>>()
                .where(
                  (p) =>
                      p['name'] is String &&
                      p['type'] != 'direct' &&
                      p['type'] != 'reject',
                )
                .map((p) => p['name'] as String)
                .toSet()
                .toList()
          : <String>[];
      if (!mounted) return;
      setState(() {
        _base = base;
        _nodes = nodes;
        _front = nodes.firstOrNull;
        _message = nodes.isEmpty
            ? '没有可用节点，请先在订阅页导入机场订阅。'
            : '请选择具体机场节点，草稿检查会继续核对节点类型。';
      });
    } catch (_) {
      if (mounted) {
        setState(() {
          _message = '读取节点失败，请确认已选择订阅后重试。';
        });
      }
    } finally {
      if (mounted) {
        setState(() {
          _loading = false;
        });
      }
    }
  }

  void _check() {
    try {
      FixedResidentialRoute.build(
        base: _base!,
        frontNode: _front!,
        server: _server.text.trim(),
        port: int.tryParse(_port.text) ?? 0,
        username: _username.text,
        password: _password.text,
        processNames: _processes.text
            .split(RegExp(r'[\r\n]+'))
            .map((v) => v.trim())
            .where((v) => v.isNotEmpty)
            .toList(),
      );
      setState(() {
        _message = '草稿格式检查通过。尚未应用配置、核验出口或开启保护。';
      });
    } catch (_) {
      setState(() {
        _message = '草稿检查未通过，请核对节点、地址、端口、账号和软件进程名。';
      });
    }
  }

  Widget _field(
    String label,
    TextEditingController controller, {
    bool secret = false,
    int lines = 1,
  }) => Padding(
    padding: const EdgeInsets.only(bottom: 12),
    child: TextField(
      controller: controller,
      obscureText: secret,
      maxLines: lines,
      autocorrect: false,
      enableSuggestions: false,
      onChanged: (_) => setState(() {
        _message = null;
      }),
      decoration: InputDecoration(
        labelText: label,
        border: const OutlineInputBorder(),
      ),
    ),
  );

  @override
  Widget build(BuildContext context) => Column(
    crossAxisAlignment: CrossAxisAlignment.start,
    children: [
      Text('住宅代理设置草稿', style: Theme.of(context).textTheme.titleLarge),
      const SizedBox(height: 12),
      const Text('草稿仅用于检查填写格式，不持久保存。不会连接住宅代理，也不会改变当前代理规则或防火墙。'),
      const SizedBox(height: 12),
      OutlinedButton(
        onPressed: _loading ? null : _load,
        child: Text(_loading ? '正在读取节点…' : '读取当前订阅节点'),
      ),
      if (_nodes.isNotEmpty) ...[
        const SizedBox(height: 12),
        DropdownButtonFormField<String>(
          initialValue: _front,
          key: ValueKey(_nodes.join('\n')),
          isExpanded: true,
          decoration: const InputDecoration(labelText: '前置机场节点'),
          items: [
            for (final node in _nodes)
              DropdownMenuItem(
                value: node,
                child: Text(node, overflow: TextOverflow.ellipsis),
              ),
          ],
          onChanged: (value) => setState(() {
            _front = value;
            _message = null;
          }),
        ),
        const SizedBox(height: 16),
        _field('住宅代理地址', _server),
        _field('住宅代理端口', _port),
        _field('住宅代理账号', _username),
        _field('住宅代理密码', _password, secret: true),
        _field('受保护软件进程名，每行一个 .exe', _processes, lines: 3),
        FilledButton(
          onPressed: _front == null ? null : _check,
          child: const Text('检查草稿格式'),
        ),
      ],
      if (_message != null)
        Padding(
          padding: const EdgeInsets.only(top: 12),
          child: Text(_message!),
        ),
    ],
  );
}

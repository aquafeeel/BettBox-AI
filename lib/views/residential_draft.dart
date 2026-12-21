import 'dart:async';
import 'dart:io';

import 'package:file_picker/file_picker.dart';
import 'package:material_ui/material_ui.dart';
import 'package:path/path.dart' as path;
import 'package:bett_box/ai_guard/config_transaction.dart';
import 'package:bett_box/ai_guard/fixed_route.dart';
import 'package:bett_box/ai_guard/managed_bridge.dart';
import 'package:bett_box/ai_guard/managed_lock.dart';
import 'package:bett_box/ai_guard/managed_service_installer.dart';

import 'protection_scope_notice.dart';

typedef ProtectedExecutablePicker = Future<List<String>?> Function();

/// Residential configuration form. Credentials remain in memory until the
/// user explicitly applies the route, then the service encrypts its durable
/// record. No process is launched by this widget.
class ResidentialDraftView extends StatefulWidget {
  const ResidentialDraftView({
    super.key,
    required this.loadBase,
    this.bridge,
    this.installer,
    this.pickExecutables,
    this.autoRefresh = true,
    this.showScopeNotice = true,
  });

  final Future<Map<String, Object?>> Function() loadBase;
  final ManagedGuardBridge? bridge;
  final ManagedServiceInstaller? installer;
  final ProtectedExecutablePicker? pickExecutables;
  final bool autoRefresh;
  final bool showScopeNotice;

  @override
  State<ResidentialDraftView> createState() => _ResidentialDraftViewState();
}

class _ResidentialDraftViewState extends State<ResidentialDraftView> {
  final _server = TextEditingController();
  final _port = TextEditingController(text: '1080');
  final _username = TextEditingController();
  final _password = TextEditingController();
  final _expectedIp = TextEditingController();
  final _webhook = TextEditingController();
  final _secret = TextEditingController();
  final _bridge = ManagedGuardBridge();
  Map<String, Object?>? _base;
  List<String> _nodes = [];
  List<String> _programPaths = [];
  String? _front;
  String? _message;
  ManagedGuardSnapshot _status = const ManagedGuardSnapshot();
  bool _loading = false;
  bool _applying = false;
  bool _feishuEnabled = false;
  bool _notificationDraftChanged = false;
  int _statusRequest = 0;
  Timer? _statusTimer;

  ManagedGuardBridge get _backend => widget.bridge ?? _bridge;

  @override
  void initState() {
    super.initState();
    unawaited(_refreshStatus());
    if (widget.autoRefresh) {
      _statusTimer = Timer.periodic(const Duration(seconds: 4), (_) {
        unawaited(_refreshStatus());
      });
    }
  }

  @override
  void dispose() {
    _statusTimer?.cancel();
    for (final controller in [
      _server,
      _port,
      _username,
      _password,
      _expectedIp,
      _webhook,
      _secret,
    ]) {
      controller.dispose();
    }
    super.dispose();
  }

  Future<void> _refreshStatus() async {
    final request = ++_statusRequest;
    final value = await _backend.readStatus();
    if (!mounted || request != _statusRequest) return;
    if (value.enrolled) managedProtectionLock.retain();
    setState(() {
      _status = value;
      if (value.online && !_notificationDraftChanged) {
        _feishuEnabled = value.notificationEnabled;
      }
    });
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
            : '已读取机场节点。下一步填写住宅出口地址、预期公网 IP 并选择软件。';
      });
    } catch (_) {
      if (mounted) {
        setState(() => _message = '读取节点失败，请确认已选择订阅后重试。');
      }
    } finally {
      if (mounted) setState(() => _loading = false);
    }
  }

  Future<List<String>?> _pickExecutables() async {
    if (widget.pickExecutables != null) return widget.pickExecutables!();
    final picked = await FilePicker.pickFiles(
      type: FileType.custom,
      allowedExtensions: const ['exe'],
      windowsOptions: const WindowsOptions(lockParentWindow: true),
    );
    return picked
        .map((file) => file.path)
        .whereType<String>()
        .where((value) => value.isNotEmpty)
        .toList();
  }

  Future<void> _chooseExecutables() async {
    try {
      final selected = await _pickExecutables();
      if (selected == null || !mounted) return;
      final paths = <String>{..._programPaths};
      for (final value in selected) {
        final normalized = path.windows.normalize(value);
        if (path.windows.isAbsolute(normalized) &&
            normalized.toLowerCase().endsWith('.exe')) {
          paths.add(normalized);
        }
      }
      setState(() {
        _programPaths = paths.toList();
        _message = null;
      });
    } catch (_) {
      if (mounted) setState(() => _message = '无法读取所选文件，请重新选择软件的 .exe 文件。');
    }
  }

  void _removePath(String value) => setState(() {
    // Existing service scopes are intentionally additive. Removing a path from
    // the form cannot silently weaken an already-installed WFP policy.
    _programPaths.remove(value);
    _message = '已从本次选择中移除。此前已保护的软件仍会保留保护规则。';
  });

  Future<void> _apply() async {
    if (_applying) return;
    setState(() {
      _applying = true;
      _message = '正在安装并核验保护服务…';
    });
    try {
      if (!Platform.isWindows) throw const FormatException();
      final paths = List<String>.unmodifiable(_programPaths);
      if (paths.isEmpty || _base == null || _front == null) {
        throw const FormatException();
      }
      final candidate = FixedResidentialRoute.build(
        base: _base!,
        frontNode: _front!,
        server: _server.text.trim(),
        port: int.tryParse(_port.text) ?? 0,
        username: _username.text,
        password: _password.text,
        processNames: paths.map(path.windows.basename).toSet().toList(),
      );
      final request = GuardedConfigRequest(
        candidate: candidate,
        expectedIp: _expectedIp.text.trim(),
        programPaths: paths,
      );
      if (!_status.online) {
        final installer =
            widget.installer ?? ManagedServiceInstaller(bridge: _backend);
        final ready = await installer.installAndWait();
        if (!ready) {
          throw const _ApplyMessage(
            '服务没有上线。请确认 BettBox 安装在 Program Files，并完成管理员确认。受保护软件会继续保持断网。',
          );
        }
      }
      if (mounted) setState(() => _message = '请完成 Windows 管理员确认，随后核验固定出口…');
      final result = await _backend.configure(request);
      switch (result) {
        case GuardedConfigOutcome.committed:
          managedProtectionLock.retain();
          _message =
              '配置已核验，固定代理线路已启用。所选程序的直连受限。子进程和系统 DNS 的完整隔离仍须使用经验证的隔离启动入口。';
        case GuardedConfigOutcome.held:
          managedProtectionLock.retain();
          _message = '配置未能通过核验，所选软件已保持断网。请检查前置节点和住宅代理后再试。';
        case GuardedConfigOutcome.unknown:
          managedProtectionLock.retain();
          _message = '管理员确认未完成，或服务未能确认最终结果。请保持软件关闭并刷新服务状态，确认阻断后再使用。';
        case GuardedConfigOutcome.busy:
          _message = '另一个配置任务正在运行，请稍后再试。';
      }
      await _refreshStatus();
    } on _ApplyMessage catch (error) {
      _message = error.message;
    } catch (_) {
      _message = '配置未应用。请检查出口 IP、代理地址、账号、密码和所选软件。未核验成功的规则会继续阻断软件联网。';
    } finally {
      _password.clear();
      if (mounted) setState(() => _applying = false);
    }
  }

  Future<void> _saveFeishu() async {
    if (_applying) return;
    setState(() {
      _applying = true;
      _message = '请完成 Windows 管理员确认，正在保存通知设置…';
    });
    try {
      await _backend.saveFeishu(
        enabled: _feishuEnabled,
        webhook: _webhook.text.trim().isEmpty ? null : _webhook.text.trim(),
        secret: _secret.text.trim().isEmpty ? null : _secret.text,
      );
      _webhook.clear();
      _secret.clear();
      _notificationDraftChanged = false;
      await _refreshStatus();
      if (mounted) setState(() => _message = '飞书通知设置已安全保存。');
    } catch (_) {
      if (mounted) {
        setState(() => _message = '飞书设置未保存。请完成管理员确认并核对官方机器人 Webhook 地址。');
      }
    } finally {
      if (mounted) setState(() => _applying = false);
    }
  }

  Future<void> _testFeishu() async {
    if (_applying) return;
    setState(() {
      _applying = true;
      _message = '请完成 Windows 管理员确认，随后发送飞书测试消息…';
    });
    try {
      await _backend.testFeishu();
      if (mounted) setState(() => _message = '测试消息已收到成功回执。');
    } catch (_) {
      if (mounted) {
        setState(
          () => _message = '飞书未确认测试消息。请完成管理员确认并核对 Webhook、签名密钥及机器人安全设置。',
        );
      }
    } finally {
      if (mounted) setState(() => _applying = false);
    }
  }

  Widget _field(
    String label,
    TextEditingController controller, {
    bool secret = false,
    String? helper,
  }) => Padding(
    padding: const EdgeInsets.only(bottom: 12),
    child: TextField(
      enabled: !_applying,
      controller: controller,
      obscureText: secret,
      autocorrect: false,
      enableSuggestions: false,
      onChanged: (_) => setState(() => _message = null),
      decoration: InputDecoration(
        labelText: label,
        helperText: helper,
        border: const OutlineInputBorder(),
      ),
    ),
  );

  @override
  Widget build(BuildContext context) => Column(
    crossAxisAlignment: CrossAxisAlignment.start,
    children: [
      Text('住宅线路保护', style: Theme.of(context).textTheme.titleLarge),
      const SizedBox(height: 8),
      Text(_statusText(), style: Theme.of(context).textTheme.bodyMedium),
      const SizedBox(height: 8),
      const Text(
        '选择一个机场节点、填写固定住宅代理并指定程序。服务会核验住宅出口，故障时阻断已登记程序的直接连接。其他应用保持原网络配置。',
      ),
      if (widget.showScopeNotice) ...[
        const SizedBox(height: 8),
        const ProtectionScopeNotice(),
      ],
      const SizedBox(height: 12),
      OutlinedButton(
        onPressed: _loading || _applying ? null : _load,
        child: Text(_loading ? '正在读取节点…' : '读取 BettBox 机场节点'),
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
          onChanged: _applying
              ? null
              : (value) => setState(() => _front = value),
        ),
        const SizedBox(height: 16),
        _field('住宅代理服务器', _server, helper: '域名或 IP，例如供应商提供的住宅 SOCKS5 地址'),
        _field('住宅代理端口', _port),
        _field('住宅代理用户名', _username),
        _field('住宅代理密码', _password, secret: true),
        _field('预期固定公网 IPv4', _expectedIp, helper: '填写住宅代理健康时应显示的公网 IPv4 地址'),
        const SizedBox(height: 4),
        Row(
          children: [
            FilledButton.tonalIcon(
              onPressed: _applying ? null : _chooseExecutables,
              icon: const Icon(Icons.add),
              label: const Text('选择受保护软件'),
            ),
            const SizedBox(width: 12),
            Text('已选 ${_programPaths.length} 个程序'),
          ],
        ),
        for (final executable in _programPaths)
          ListTile(
            dense: true,
            contentPadding: EdgeInsets.zero,
            leading: const Icon(Icons.shield_outlined),
            title: Text(path.windows.basename(executable)),
            subtitle: Text(
              executable,
              maxLines: 2,
              overflow: TextOverflow.ellipsis,
            ),
            trailing: IconButton(
              tooltip: '从本次选择中移除',
              onPressed: _applying ? null : () => _removePath(executable),
              icon: const Icon(Icons.close),
            ),
          ),
        const SizedBox(height: 8),
        FilledButton.icon(
          onPressed: _applying || _front == null ? null : _apply,
          icon: _applying
              ? const SizedBox.square(
                  dimension: 18,
                  child: CircularProgressIndicator(strokeWidth: 2),
                )
              : const Icon(Icons.shield),
          label: Text(_applying ? '正在处理…' : '核验线路并开启保护'),
        ),
      ],
      if (_message != null) ...[
        const SizedBox(height: 12),
        Semantics(liveRegion: true, child: Text(_message!)),
      ],
      const SizedBox(height: 24),
      ExpansionTile(
        tilePadding: EdgeInsets.zero,
        title: const Text('故障通知（飞书）'),
        subtitle: Text(
          _status.notificationConfigured ? '已配置 Webhook' : '可选，默认关闭',
        ),
        children: [
          SwitchListTile(
            contentPadding: EdgeInsets.zero,
            title: const Text('发生隔离或恢复时发送通知'),
            value: _feishuEnabled,
            onChanged: _applying
                ? null
                : (value) => setState(() {
                    _feishuEnabled = value;
                    _notificationDraftChanged = true;
                  }),
          ),
          _field('飞书自定义机器人 Webhook', _webhook),
          _field('签名密钥（机器人启用签名时填写）', _secret, secret: true),
          Wrap(
            spacing: 12,
            runSpacing: 8,
            children: [
              OutlinedButton(
                onPressed: _applying ? null : _saveFeishu,
                child: const Text('保存通知设置'),
              ),
              OutlinedButton(
                onPressed: _applying || !_status.notificationConfigured
                    ? null
                    : _testFeishu,
                child: const Text('发送测试消息'),
              ),
            ],
          ),
          const SizedBox(height: 8),
          const Text('保存时凭据由 Windows 服务加密。测试消息只有点击“发送测试消息”后才会发出。'),
        ],
      ),
      const SizedBox(height: 8),
      const Text('保护范围只会增加。已登记的软件从本次选择中移除后，Windows 仍保留它的拦截规则，避免意外解除隔离。'),
    ],
  );

  String _statusText() {
    if (!_status.online) {
      return _status.enrolled
          ? '保护服务离线。已登记软件应保持断网，请先恢复保护服务。'
          : '服务尚未安装。首次开启时会请求管理员确认。';
    }
    if (_status.phase == 'active' && _status.active) {
      return '已登记程序的固定出口已核验 · ${_status.expectedIp} · ${_status.programPaths.length} 个程序路径';
    }
    if (_status.enrolled && _status.blockedVerified) {
      return '已阻断已登记程序的直接连接，等待固定住宅出口恢复。';
    }
    if (_status.enrolled) return '尚无法核验已登记程序的阻断状态，请勿启动真实软件账号。';
    return '服务在线 · 尚未完成住宅线路核验。';
  }
}

final class _ApplyMessage implements Exception {
  const _ApplyMessage(this.message);
  final String message;
}

import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'bridge.dart' show AiGuardProcessStarter;
import 'config_transaction.dart';

typedef ManagedGuardTransport = Future<Map<String, Object?>> Function(
  Map<String, Object?> request,
);

/// A display snapshot never authorizes traffic. The service owns that decision.
final class ManagedGuardSnapshot {
  const ManagedGuardSnapshot({
    this.online = false,
    this.enrolled = false,
    this.phase = 'offline',
    this.blockedVerified = false,
    this.coreVerified = false,
    this.fresh = false,
    this.serviceBootId = '',
    this.generation = 0,
    this.proxyPort = 17890,
    this.expectedIp,
    this.observedIp,
    this.checkedAt,
    this.programPaths = const [],
    this.labBuild = false,
    this.notificationEnabled = false,
    this.notificationConfigured = false,
    this.notificationQueued = 0,
    this.notificationFailed = 0,
  });

  factory ManagedGuardSnapshot.fromJson(
    Map<String, Object?> json, {
    DateTime? now,
  }) {
    final raw = json['state'];
    if (raw is! Map<String, Object?>) return const ManagedGuardSnapshot();
    final paths = raw['program_paths'];
    final seconds = raw['checked_at'];
    final checked = seconds is int && seconds > 0 && seconds < 8640000000000
        ? DateTime.fromMillisecondsSinceEpoch(seconds * 1000, isUtc: true)
        : null;
    final age = checked == null
        ? null
        : (now ?? DateTime.now()).difference(checked);
    final notification = raw['notification'];
    final n = notification is Map<String, Object?>
        ? notification
        : <String, Object?>{};
    String? ipv4(Object? value) {
      if (value is! String) return null;
      final ip = InternetAddress.tryParse(value);
      return ip?.type == InternetAddressType.IPv4 && ip?.address == value
          ? value
          : null;
    }

    return ManagedGuardSnapshot(
      online: json['daemon_online'] == true,
      enrolled: json['machine_enrolled'] == true || raw['enrolled'] == true,
      phase: raw['phase'] is String ? raw['phase']! as String : 'unknown',
      blockedVerified: raw['blocked_verified'] == true,
      coreVerified: raw['core_verified'] == true,
      fresh:
          age != null && !age.isNegative && age <= const Duration(seconds: 30),
      serviceBootId: raw['service_boot_id'] is String
          ? raw['service_boot_id']! as String
          : '',
      generation: raw['generation'] is int ? raw['generation']! as int : 0,
      proxyPort: raw['proxy_port'] is int ? raw['proxy_port']! as int : 0,
      expectedIp: ipv4(raw['expected_ip']),
      observedIp: ipv4(raw['observed_ip']),
      checkedAt: checked,
      programPaths: List.unmodifiable(
        paths is List && paths.every((p) => p is String)
            ? paths.cast<String>()
            : <String>[],
      ),
      labBuild: raw['lab_build'] == true,
      notificationEnabled: n['enabled'] == true,
      notificationConfigured: n['hasWebhook'] == true,
      notificationQueued: n['queued'] is int ? n['queued']! as int : 0,
      notificationFailed: n['failed'] is int ? n['failed']! as int : 0,
    );
  }

  final bool online, enrolled, blockedVerified, coreVerified, fresh, labBuild;
  final String phase, serviceBootId;
  final int generation, proxyPort;
  final String? expectedIp, observedIp;
  final DateTime? checkedAt;
  final List<String> programPaths;
  final bool notificationEnabled, notificationConfigured;
  final int notificationQueued, notificationFailed;

  bool get active =>
      online &&
      enrolled &&
      phase == 'active' &&
      coreVerified &&
      !blockedVerified &&
      fresh &&
      serviceBootId.isNotEmpty &&
      generation > 0 &&
      proxyPort == 17890 &&
      expectedIp != null &&
      expectedIp == observedIp &&
      programPaths.isNotEmpty;

  @override
  String toString() => 'ManagedGuardSnapshot($phase)';
}

final class ManagedGuardException implements Exception {
  const ManagedGuardException();
  @override
  String toString() => '保护服务未确认操作，请保持受保护软件断网并重试。';
}

/// Fixed bundled executable, bounded private stdin and no shell or PATH lookup.
class ManagedGuardBridge implements GuardedConfigBackend {
  ManagedGuardBridge({
    String? applicationExecutable,
    bool? isWindows,
    AiGuardProcessStarter? startProcess,
    Future<bool> Function(String)? fileExists,
    this._transport,
    this.timeout = const Duration(seconds: 20),
    this.approvalTimeout = const Duration(minutes: 2),
    this.maxOutputBytes = 256 * 1024,
  }) : _applicationExecutable =
           applicationExecutable ?? Platform.resolvedExecutable,
       _isWindows = isWindows ?? Platform.isWindows,
       _startProcess = startProcess ?? _start,
       _fileExists = fileExists ?? ((path) => File(path).exists());

  final String _applicationExecutable;
  final bool _isWindows;
  final AiGuardProcessStarter _startProcess;
  final Future<bool> Function(String) _fileExists;
  final ManagedGuardTransport? _transport;
  final Duration timeout;
  final Duration approvalTimeout;
  final int maxOutputBytes;
  bool _configuring = false;

  /// The elevated helper owns the complete transaction after one UAC prompt.
  /// Missing or mismatched proof leaves the display uncertain and never active.
  Future<GuardedConfigOutcome> configure(GuardedConfigRequest request) async {
    if (_configuring) return GuardedConfigOutcome.busy;
    _configuring = true;
    try {
      final json = await _invoke(
        {'op': 'guarded_begin', 'request': request.toJson()},
        approval: true,
        configure: true,
      );
      if (json['status'] == 'guarded_receipt') {
        final receipt = _receipt(json);
        if (receipt.requestId == request.id &&
            receipt.digest == request.digest &&
            receipt.serviceBootId.isNotEmpty &&
            receipt.generation > 0 &&
            receipt.phase == GuardedConfigPhase.committed) {
          return GuardedConfigOutcome.committed;
        }
      } else if (json['status'] == 'guarded_hold') {
        final r = json['receipt'];
        if (r is Map<String, Object?> &&
            r['request_id'] == request.id &&
            r['service_boot_id'] is String &&
            (r['service_boot_id']! as String).isNotEmpty &&
            r['cancelled'] == true &&
            r['blocked'] == true) {
          return GuardedConfigOutcome.held;
        }
      }
    } catch (_) {
      // UAC cancellation and lost responses do not establish a verified hold.
    } finally {
      _configuring = false;
    }
    return GuardedConfigOutcome.unknown;
  }

  Future<ManagedGuardSnapshot> readStatus() async {
    try {
      final json = await _invoke(const {
        'op': 'get_managed_status',
      }, readOnly: true);
      if (json['status'] == 'managed_status') {
        return ManagedGuardSnapshot.fromJson({
          'daemon_online': true,
          'state': json['state'],
        });
      }
      return ManagedGuardSnapshot.fromJson(json);
    } catch (_) {
      return const ManagedGuardSnapshot();
    }
  }

  @override
  Future<GuardedConfigReceipt> beginBlocked(
    GuardedConfigRequest request,
  ) async => _receipt(
    await _invoke({'op': 'guarded_begin', 'request': request.toJson()}),
  );

  @override
  Future<GuardedConfigReceipt> apply(GuardedConfigReceipt blocked) async =>
      _receipt(
        await _invoke({
          'op': 'guarded_apply',
          'receipt': _receiptJson(blocked),
        }),
      );

  @override
  Future<GuardedConfigReceipt> verifyAndCommit(
    GuardedConfigReceipt applied,
  ) async => _receipt(
    await _invoke({'op': 'guarded_commit', 'receipt': _receiptJson(applied)}),
  );

  @override
  Future<GuardedConfigHoldReceipt> cancelAndKeepBlocked(
    String requestId,
  ) async {
    final json = await _invoke({
      'op': 'guarded_cancel',
      'request_id': requestId,
    });
    final r = json['receipt'];
    if (json['status'] != 'guarded_hold' ||
        r is! Map<String, Object?> ||
        r['request_id'] is! String ||
        r['service_boot_id'] is! String ||
        r['cancelled'] is! bool ||
        r['blocked'] is! bool) {
      throw const ManagedGuardException();
    }
    return GuardedConfigHoldReceipt(
      requestId: r['request_id']! as String,
      serviceBootId: r['service_boot_id']! as String,
      cancelled: r['cancelled']! as bool,
      blocked: r['blocked']! as bool,
    );
  }

  Future<void> saveFeishu({
    required bool enabled,
    String? webhook,
    String? secret,
    bool clearSecret = false,
  }) async {
    final json = await _invoke({
      'op': 'save_feishu_config',
      'enabled': enabled,
      'webhook': webhook,
      'secret': secret,
      'clear_secret': clearSecret,
    }, approval: true);
    if (json['status'] != 'ack') throw const ManagedGuardException();
  }

  /// Call only after the user explicitly chooses to send a test message.
  Future<void> testFeishu() async {
    final json = await _invoke(const {'op': 'test_feishu'}, approval: true);
    if (json['status'] != 'ack') throw const ManagedGuardException();
  }

  static GuardedConfigReceipt _receipt(Map<String, Object?> json) {
    final r = json['receipt'];
    if (json['status'] != 'guarded_receipt' ||
        r is! Map<String, Object?> ||
        r['request_id'] is! String ||
        r['digest'] is! String ||
        r['service_boot_id'] is! String ||
        r['generation'] is! int) {
      throw const ManagedGuardException();
    }
    final phase = GuardedConfigPhase.values
        .where((p) => p.name == r['phase'])
        .firstOrNull;
    if (phase == null) throw const ManagedGuardException();
    return GuardedConfigReceipt(
      requestId: r['request_id']! as String,
      digest: r['digest']! as String,
      serviceBootId: r['service_boot_id']! as String,
      generation: r['generation']! as int,
      phase: phase,
    );
  }

  static Map<String, Object?> _receiptJson(GuardedConfigReceipt r) => {
    'request_id': r.requestId,
    'digest': r.digest,
    'service_boot_id': r.serviceBootId,
    'generation': r.generation,
    'phase': r.phase.name,
  };

  Future<Map<String, Object?>> _invoke(
    Map<String, Object?> request, {
    bool readOnly = false,
    bool approval = false,
    bool configure = false,
  }) async {
    Process? process;
    StreamSubscription<List<int>>? outSub, errSub;
    var expired = false;
    final budget = approval
        ? approvalTimeout
        : readOnly && timeout > const Duration(seconds: 5)
        ? const Duration(seconds: 5)
        : timeout;
    try {
      if (_transport != null) return await _transport(request).timeout(budget);
      if (!_isWindows ||
          !File(_applicationExecutable).isAbsolute ||
          budget <= Duration.zero ||
          maxOutputBytes <= 0) {
        throw const ManagedGuardException();
      }
      final payload = readOnly ? <int>[] : utf8.encode(jsonEncode(request));
      if (payload.length > 256 * 1024) throw const ManagedGuardException();
      final executable =
          '${File(_applicationExecutable).parent.path}${Platform.pathSeparator}claudeguard${Platform.pathSeparator}claudeguard-cli.exe';
      final operation = () async {
        if (!await _fileExists(executable)) throw const ManagedGuardException();
        final child = await _startProcess(executable, [
          readOnly
              ? '--managed-status'
              : configure
              ? '--managed-configure'
              : approval
              ? '--managed-admin-request'
              : '--managed-request',
          '--timeout-ms',
          '3000',
        ]);
        process = child;
        if (expired) {
          child.kill();
          throw const ManagedGuardException();
        }
        final output = <int>[];
        var seen = 0, closed = 0;
        final drained = Completer<void>();
        void done() {
          if (++closed == 2 && !drained.isCompleted) drained.complete();
        }

        void failed(Object _, StackTrace stack) {
          if (!drained.isCompleted) {
            drained.completeError(const ManagedGuardException(), stack);
          }
        }

        void consume(List<int> chunk, bool retain) {
          seen += chunk.length;
          if (seen > maxOutputBytes) {
            child.kill();
            failed(const ManagedGuardException(), StackTrace.current);
          } else if (retain) {
            output.addAll(chunk);
          }
        }

        outSub = child.stdout.listen(
          (c) => consume(c, true),
          onDone: done,
          onError: failed,
        );
        errSub = child.stderr.listen(
          (c) => consume(c, false),
          onDone: done,
          onError: failed,
        );
        final finished = Future.wait<Object?>([
          child.exitCode,
          drained.future,
        ], eagerError: true);
        child.stdin.add(payload);
        await child.stdin.close();
        final result = await finished;
        if (result.first != 0 && !(readOnly && result.first == 2)) {
          throw const ManagedGuardException();
        }
        final json = jsonDecode(utf8.decode(output));
        if (json is! Map<String, Object?> || json['status'] == 'error') {
          throw const ManagedGuardException();
        }
        return json;
      }();
      return await operation.timeout(
        budget,
        onTimeout: () {
          expired = true;
          throw const ManagedGuardException();
        },
      );
    } catch (_) {
      throw const ManagedGuardException();
    } finally {
      expired = true;
      process?.kill();
      await outSub?.cancel();
      await errSub?.cancel();
    }
  }

  static Future<Process> _start(String file, List<String> args) =>
      Process.start(
        file,
        args,
        runInShell: false,
        includeParentEnvironment: false,
        mode: ProcessStartMode.normal,
      );
}

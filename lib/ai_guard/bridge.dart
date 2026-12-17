import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'model.dart';

/// Injectable process boundary for tests. Production always uses an absolute
/// executable beside BettBox and invokes the fixed read-only --check command.
typedef AiGuardProcessStarter = Future<Process> Function(
  String executable,
  List<String> arguments,
);

class AiGuardBridge {
  AiGuardBridge({
    String? applicationExecutable,
    bool? isWindows,
    AiGuardProcessStarter? startProcess,
    Future<bool> Function(String)? fileExists,
    this.timeout = const Duration(seconds: 5),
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
  final Duration timeout;
  final int maxOutputBytes;

  Future<AiGuardSnapshot> readStatus() async {
    if (!_isWindows) return _unavailable(AiGuardAvailability.unsupported);
    // No environment override, current-directory search, or PATH lookup.
    final application = File(_applicationExecutable);
    if (!application.isAbsolute ||
        timeout <= Duration.zero ||
        maxOutputBytes <= 0) {
      return _unavailable(AiGuardAvailability.failed);
    }
    final executable =
        '${application.parent.path}${Platform.pathSeparator}'
        'claudeguard${Platform.pathSeparator}claudeguard-cli.exe';
    Process? process;
    StreamSubscription<List<int>>? stdoutSubscription;
    StreamSubscription<List<int>>? stderrSubscription;
    try {
      if (!await _fileExists(executable).timeout(timeout)) {
        return _unavailable(AiGuardAvailability.notInstalled);
      }
      // Keep startup inside the deadline, and kill a process that arrives after
      // that deadline instead of leaving an unobserved child behind.
      var startupTimedOut = false;
      final starting =
          _startProcess(executable, const [
            '--check',
            '--timeout-ms',
            '2000',
          ]).then((child) {
            if (startupTimedOut) child.kill();
            return child;
          });
      process = await starting.timeout(
        timeout,
        onTimeout: () {
          startupTimedOut = true;
          throw TimeoutException('ClaudeGuard startup timed out');
        },
      );
      final child = process;
      final output = <int>[];
      var bytesSeen = 0;
      final completed = Completer<void>();
      var streamsDone = 0;
      void finishStream() {
        streamsDone++;
        if (streamsDone == 2 && !completed.isCompleted) completed.complete();
      }

      void consume(List<int> chunk, {required bool retain}) {
        bytesSeen += chunk.length;
        if (bytesSeen > maxOutputBytes) {
          child.kill();
          if (!completed.isCompleted) {
            completed.completeError(const _OutputLimit());
          }
        } else if (retain) {
          output.addAll(chunk);
        }
      }

      void streamError(Object error, StackTrace stack) {
        if (!completed.isCompleted) completed.completeError(error, stack);
      }

      stdoutSubscription = child.stdout.listen(
        (chunk) => consume(chunk, retain: true),
        onDone: finishStream,
        onError: streamError,
      );
      stderrSubscription = child.stderr.listen(
        (chunk) => consume(chunk, retain: false),
        onDone: finishStream,
        onError: streamError,
      );
      final results = await Future.wait<Object?>([
        child.exitCode,
        completed.future,
      ], eagerError: true).timeout(timeout);
      final exitCode = results.first! as int;
      if (exitCode != 0 && exitCode != 2) {
        return _unavailable(AiGuardAvailability.failed);
      }
      final decoded = jsonDecode(utf8.decode(output));
      if (decoded is! Map<String, Object?>) {
        return _unavailable(AiGuardAvailability.invalidResponse);
      }
      return AiGuardSnapshot.fromCheckJson(decoded, exitCode: exitCode);
    } on TimeoutException {
      return _unavailable(AiGuardAvailability.timeout);
    } on FormatException {
      return _unavailable(AiGuardAvailability.invalidResponse);
    } on _OutputLimit {
      return _unavailable(AiGuardAvailability.invalidResponse);
    } catch (_) {
      // Exception text and child stderr may contain credentials or local paths.
      return _unavailable(AiGuardAvailability.failed);
    } finally {
      process?.kill();
      await stdoutSubscription?.cancel();
      await stderrSubscription?.cancel();
    }
  }

  static Future<Process> _start(String executable, List<String> arguments) =>
      Process.start(
        executable,
        arguments,
        runInShell: false,
        includeParentEnvironment: false,
        mode: ProcessStartMode.normal,
      );

  static AiGuardSnapshot _unavailable(AiGuardAvailability availability) =>
      AiGuardSnapshot(availability: availability);
}

class _OutputLimit implements Exception {
  const _OutputLimit();
}

import 'dart:async';
import 'dart:ffi';
import 'dart:io';

import 'package:ffi/ffi.dart';

import 'managed_bridge.dart';

typedef ManagedElevationRequest = Future<bool> Function(
  String executable,
  List<String> arguments,
);
typedef ManagedServiceProcess = Future<ProcessResult> Function(
  String executable,
  List<String> arguments,
);

/// Installs the bundled service through one fixed command and waits for the
/// service's read-only status response. The daemon independently enforces its
/// Program Files and complete-bundle checks before registering with SCM.
final class ManagedServiceInstaller {
  ManagedServiceInstaller({
    required this.bridge,
    String? applicationExecutable,
    bool? isWindows,
    bool Function()? isAdministrator,
    ManagedElevationRequest? requestElevation,
    ManagedServiceProcess? runElevated,
    Future<bool> Function(String)? fileExists,
    Future<void> Function(Duration)? delay,
    this.timeout = const Duration(seconds: 30),
    this.pollInterval = const Duration(milliseconds: 500),
  }) : applicationExecutable =
           applicationExecutable ?? Platform.resolvedExecutable,
       isWindows = isWindows ?? Platform.isWindows,
       _isAdministrator = isAdministrator ?? _defaultIsAdministrator,
       _requestElevation = requestElevation ?? _defaultElevation,
       _runElevated = runElevated ?? _defaultRun,
       _fileExists = fileExists ?? ((path) => File(path).exists()),
       _delay = delay ?? ((duration) => Future<void>.delayed(duration));

  final ManagedGuardBridge bridge;
  final String applicationExecutable;
  final bool isWindows;
  final bool Function() _isAdministrator;
  final ManagedElevationRequest _requestElevation;
  final ManagedServiceProcess _runElevated;
  final Future<bool> Function(String) _fileExists;
  final Future<void> Function(Duration) _delay;
  final Duration timeout;
  final Duration pollInterval;

  Future<bool> installAndWait() async {
    if (!isWindows ||
        timeout <= Duration.zero ||
        pollInterval <= Duration.zero) {
      return false;
    }
    final app = File(applicationExecutable);
    if (!app.isAbsolute) return false;
    final daemon =
        '${app.parent.path}${Platform.pathSeparator}claudeguard'
        '${Platform.pathSeparator}claudeguard-daemon.exe';
    if (!await _fileExists(daemon)) return false;

    final current = await bridge.readStatus();
    if (current.online) return true;
    try {
      if (_isAdministrator()) {
        final result = await _runElevated(daemon, const [
          '--install-managed-service',
        ]).timeout(timeout);
        if (result.exitCode != 0) return false;
      } else if (!await _requestElevation(daemon, const [
        '--install-managed-service',
      ])) {
        return false;
      }

      final deadline = DateTime.now().add(timeout);
      while (DateTime.now().isBefore(deadline)) {
        await _delay(pollInterval);
        if ((await bridge.readStatus()).online) return true;
      }
    } catch (_) {
      // Installer output can contain machine paths. Keep it out of the UI.
    }
    return false;
  }

  static bool _defaultIsAdministrator() {
    try {
      final shell = DynamicLibrary.open('shell32.dll');
      return shell.lookupFunction<Int32 Function(), int Function()>(
            'IsUserAnAdmin',
          )() !=
          0;
    } catch (_) {
      return false;
    }
  }

  static Future<bool> _defaultElevation(
    String executable,
    List<String> arguments,
  ) async {
    if (!Platform.isWindows ||
        arguments.length != 1 ||
        arguments.single != '--install-managed-service') {
      return false;
    }
    final shell = DynamicLibrary.open('shell32.dll');
    final execute = shell
        .lookupFunction<
          IntPtr Function(
            Pointer<Utf16>,
            Pointer<Utf16>,
            Pointer<Utf16>,
            Pointer<Utf16>,
            Pointer<Utf16>,
            Int32,
          ),
          int Function(
            Pointer<Utf16>,
            Pointer<Utf16>,
            Pointer<Utf16>,
            Pointer<Utf16>,
            Pointer<Utf16>,
            int,
          )
        >('ShellExecuteW');
    final verb = 'runas'.toNativeUtf16();
    final file = executable.toNativeUtf16();
    final params = arguments.join(' ').toNativeUtf16();
    try {
      return execute(
            nullptr.cast<Utf16>(),
            verb,
            file,
            params,
            nullptr.cast<Utf16>(),
            0,
          ) >
          32;
    } finally {
      malloc.free(verb);
      malloc.free(file);
      malloc.free(params);
    }
  }

  static Future<ProcessResult> _defaultRun(
    String executable,
    List<String> arguments,
  ) => Process.run(
    executable,
    arguments,
    runInShell: false,
    includeParentEnvironment: false,
  );
}

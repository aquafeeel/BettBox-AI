import 'dart:io';

// An empty environment block can fail with Win32 ERROR_INVALID_PARAMETER.
// A fixed inert entry keeps the block valid without inheriting proxy settings,
// pipe/data-directory overrides, search paths, or credentials from the UI.
const _childEnvironment = <String, String>{'BETTBOX_AI_CHILD': '1'};

/// Starts only a caller-selected absolute executable without inherited settings.
Future<Process> startAiGuardChild(String executable, List<String> arguments) =>
    Process.start(
      executable,
      arguments,
      runInShell: false,
      includeParentEnvironment: false,
      environment: _childEnvironment,
      mode: ProcessStartMode.normal,
    );

Future<ProcessResult> runAiGuardChild(
  String executable,
  List<String> arguments,
) => Process.run(
  executable,
  arguments,
  runInShell: false,
  includeParentEnvironment: false,
  environment: _childEnvironment,
);

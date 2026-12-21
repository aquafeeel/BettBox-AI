import 'dart:convert';
import 'dart:io';

import 'package:bett_box/ai_guard/child_process.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  // Exercise the real Windows process boundary. Mocks cannot detect Win32
  // ERROR_INVALID_PARAMETER from an empty environment block.
  final command = '${Platform.environment['SystemRoot']}\\System32\\cmd.exe';
  const arguments = ['/D', '/C', 'set BETTBOX_AI_'];

  test('streaming child starts with only the fixed guard marker', () async {
    final child = await startAiGuardChild(command, arguments);
    final output = child.stdout.transform(utf8.decoder).join();
    final errors = child.stderr.drain<void>();
    await child.stdin.close();
    expect(await child.exitCode.timeout(const Duration(seconds: 5)), 0);
    expect((await output).trim(), 'BETTBOX_AI_CHILD=1');
    await errors;
  }, skip: !Platform.isWindows);

  test('completed child starts with only the fixed guard marker', () async {
    final result = await runAiGuardChild(
      command,
      arguments,
    ).timeout(const Duration(seconds: 5));
    expect(result.exitCode, 0);
    expect((result.stdout as String).trim(), 'BETTBOX_AI_CHILD=1');
  }, skip: !Platform.isWindows);
}

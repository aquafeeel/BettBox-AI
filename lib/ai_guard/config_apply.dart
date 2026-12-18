/// Safe presentation error. Raw script/core failures can contain credentials.
final class ConfigApplyFailure implements Exception {
  const ConfigApplyFailure(this.stage);

  final ConfigApplyFailureStage stage;

  @override
  String toString() => switch (stage) {
    ConfigApplyFailureStage.script => '配置脚本生成失败，已停止应用，未自动使用替代配置',
    ConfigApplyFailureStage.core => '代理核心未确认配置应用成功，已停止，未自动使用替代配置',
  };
}

enum ConfigApplyFailureStage { script, core }

/// Called only for a profile that requires a script. Empty output is a failure,
/// never permission to apply the original profile without its generated rules.
Future<String> requireScriptedConfig(Future<String> Function() generate) async {
  try {
    final path = await generate();
    if (path.trim().isEmpty) {
      throw const ConfigApplyFailure(ConfigApplyFailureStage.script);
    }
    return path;
  } catch (_) {
    throw const ConfigApplyFailure(ConfigApplyFailureStage.script);
  }
}

/// One core application attempt. This does not provide rollback or OS blocking.
/// The caller must not mark success or retry a different config after failure.
Future<T> applyConfigOnce<T>({
  required Future<T> Function() apply,
  required String Function(T) errorMessage,
}) async {
  try {
    final result = await apply();
    if (errorMessage(result).isNotEmpty) {
      throw const ConfigApplyFailure(ConfigApplyFailureStage.core);
    }
    return result;
  } catch (_) {
    throw const ConfigApplyFailure(ConfigApplyFailureStage.core);
  }
}

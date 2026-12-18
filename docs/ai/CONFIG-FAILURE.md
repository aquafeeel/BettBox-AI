# 配置失败时停止回退

## 已修改行为

此开发分支尚未接入可信的保护启用标记，因此统一禁止以下自动回退，适用于所有脚本配置。

- 自定义托管脚本已被选择，但文件缺失时，不再改用内置脚本。
- 活跃脚本生成失败或返回空路径时，不再继续使用无脚本的原配置，也不尝试内置脚本或上次托管缓存。
- 核心拒绝配置或调用异常时，仅尝试一次，不再用其他配置重试，不执行后续的成功标记及冷启动提交。

未启用脚本的配置继续走原配置入口。正常情况下与输入摘要匹配的脚本缓存仍可使用，未删除正常缓存机制。普通托管配置仍使用内置脚本，用户主动修正脚本后可以重试。

新增的错误类型仅提供阶段提示，不附带原始脚本、核心报错或凭证。此处只覆盖新增边界，其他日志与诊断仍需全面脱敏审计。

## 验证

新增 14 项测试，其中 11 项验证脚本非空输出、失败不重试、异常脱敏及失败不进入后续成功步骤，3 项验证托管脚本来源选择。

```powershell
flutter test --no-pub test/ai_guard test/common/managed_script_test.dart test/plugins/code_forge/script_test.dart
flutter analyze --no-pub lib/controller.dart lib/state.dart lib/state/global_scripts.dart lib/common/managed_script.dart lib/ai_guard/config_apply.dart test/ai_guard
flutter build windows --debug --no-pub
```

上述测试共 97 项通过。原生脚本测试需要 `plugins/code_forge/rust/target/release/code_forge.dll`，本轮使用已有 Windows 开发构建中的同名库补齐忽略目录，未提交二进制。

扩展执行 `test/models/script_test.dart` 时，已有测试 `script ids cannot escape the scripts directory` 因预期 `/`、实际 Windows `\` 分隔符而失败。该测试文件和被测路径实现均未改动，问题留待独立处理。

## 保护边界

停止自动回退不代表应用已被系统阻断。核心调用报错或超时时，配置可能部分生效，旧连接也可能仍然存在。界面只是在当前调用中不再重试或标记成功，不保证回滚，也没有增加服务端截止时间或阻断规则。

冷启动缓存的持久化及同步仍有独立错误处理路径。其他模式切换、TUN、订阅、节点选择及外部控制器修改也尚未统一到后台事务。后续应由后台确认阻断后统一应用、核验实际配置及相同出口，再决定恢复。

设置草稿继续保持不可应用。当前开发构建不用于真实账号保护，本轮没有安装服务或修改本机网络。

# 保护后台开发构建

## 已接入范围

`services/ai_guard` 导入 ClaudeGuard-Bettbox 的固定提交 `dedeef3a5f78c8cd46e3be2c19697e191e741d71`，包含协议、核心、平台实现及后台，不包含原 GUI 和安装程序。原 MIT 许可证和来源说明随源码及开发构建保留。

本地调整将服务命名为 `BettBoxAIGuardService`，通信管道为 `\\.\pipe\BettBoxAIGuardV1`，默认数据目录为 `%ProgramData%\BettBoxAI-Guard`。主防火墙规则使用 `BettBoxAI-Guard` 前缀，严格出口规则使用 `BettBoxAI-StrictEgress-` 前缀。环境覆盖变量为 `BETTBOX_AI_GUARD_PIPE_NAME` 与 `BETTBOX_AI_GUARD_DATA_DIR`。

这些默认资源与旧版分离，不迁移旧服务或规则。命令行仍支持显式路径覆盖，尚未作为生产安全边界收紧。可执行文件暂时保留 `claudeguard-cli.exe` 和 `claudeguard-daemon.exe` 名称，以兼容现有只读桥接路径。来源版本号保留 4.5.0。

上游工作区各 crate 版本尚未统一。`cg-daemon` 为 4.5.0，快照的 `version` 字段来自 4.2.0 的 `cg-core`。来宾已观察到该差异。部署来源应结合构建记录和文件哈希核对，发行版本整理仍待完成。

默认服务停止和系统关机策略改为保留阻断。启动检查已改为保留规则与日志，发现残留或未知状态就拒绝启动，详见 [启动恢复策略](STARTUP-RECOVERY.md)。显式恢复命令仍然存在。隔离来宾已验证三条严格出口规则在重启后继续阻断测试程序，服务因残留规则保持停止。自动核验出口后恢复尚未实现。

## 构建与打包

在仓库根目录运行以下命令，需要 Rust MSVC 工具链及 Windows SDK。

```powershell
& ./services/ai_guard/build-windows.ps1
flutter build windows --debug --no-pub
```

Cargo 使用锁定依赖，输出到忽略目录 `.dart_tool/ai_guard_target`。脚本将两项开发二进制、许可证、来源及构建记录复制到 `libclash/windows/claudeguard`。记录包含来源提交、工作区是否有后台改动、构建时间及二进制 SHA256。

Windows 后台与 CLI 静态链接 MSVC 运行库，构建记录标记 `crt_linkage=static`。两项程序放在独立子目录时，仍可在未安装 VC++ Redistributable 的测试系统运行。构建脚本保留已有 Rust 编译参数，并在成功或失败后恢复进程环境变量。

CMake 仅在该记录存在时将后台复制进 Debug 目录。Release 和 Profile 不打包该后台。脚本和打包过程均不会注册、启动服务或执行恢复命令。

`build/windows/x64/runner/Debug/claudeguard` 是界面只读桥接查找的位置。后台尚未安装时应显示离线，不能显示已保护。当前构建不是安装包。

## 已验证范围

- 核心与协议纯测试共 120 项。
- 独立服务、管道和规则命名及默认停止策略测试共 3 项。
- 真实 CLI 连接临时 Windows 管道并读取内存快照测试 1 项。使用模拟 actor，没有启动真实后台，没有调用系统防火墙。未配置状态返回检查不通过。
- Flutter 的 79 项 AI 功能测试及定向静态检查。
- 干净 Windows 来宾显式运行两项恢复及真实后台管道集成测试，均通过。
- 两台私有网络来宾完成 IPv4 HTTP 故障注入、服务进程终止和重启持久阻断验收，范围见 [虚拟机验收环境](VM-LAB.md)。

以下命令仅执行上述后台测试。两项会执行系统恢复的上游集成测试已标记忽略，必须在一次性 Windows 虚拟机中显式运行。其他后台与平台测试也需按副作用审查后选择。

```powershell
cargo test --locked --manifest-path services/ai_guard/Cargo.toml --target-dir .dart_tool/ai_guard_target -p cg-protocol -p cg-core
cargo test --locked --manifest-path services/ai_guard/Cargo.toml --target-dir .dart_tool/ai_guard_target -p cg-daemon --test bettbox_namespace --test readonly_cli --test cli_integration
```

## 发布前缺项

尚未接入生产 `GuardedConfigBackend`，也未将全部配置修改交由后台串行处理。管道写操作仍继承上游认证用户及会话鉴权，需要强化权限与可信调用者边界，不能向 Agent 开放写操作。

凭证安全保存、自动恢复核验、真实住宅链、通知及统一安装升级仍未完成。服务安装和防火墙故障注入仅在隔离来宾执行，宿主机正在使用的代理与防火墙不参与测试。

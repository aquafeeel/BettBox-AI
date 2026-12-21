# 保护后台开发构建

## 已接入范围

`services/ai_guard` 导入 ClaudeGuard-Bettbox 的固定提交 `dedeef3a5f78c8cd46e3be2c19697e191e741d71`，包含协议、核心、平台实现及后台，不包含原 GUI 和安装程序。原 MIT 许可证和来源说明随源码及开发构建保留。

本地调整将服务命名为 `BettBoxAIGuardService`，通信管道为 `\\.\pipe\BettBoxAIGuardV1`，默认数据目录为 `%ProgramData%\BettBoxAI-Guard`。主防火墙规则使用 `BettBoxAI-Guard` 前缀，严格出口规则使用 `BettBoxAI-StrictEgress-` 前缀。环境覆盖变量为 `BETTBOX_AI_GUARD_PIPE_NAME` 与 `BETTBOX_AI_GUARD_DATA_DIR`。

这些默认资源与旧版分离，不迁移旧服务或规则。可执行文件暂时保留 `claudeguard-cli.exe` 和 `claudeguard-daemon.exe` 名称。来源版本号保留 4.5.0。受管模式使用固定数据与通信位置，拒绝旧式路由和撤防写命令。旧后台的开发覆盖参数不能视作生产安全边界。

上游工作区各 crate 版本尚未统一。`cg-daemon` 为 4.5.0，快照的 `version` 字段来自 4.2.0 的 `cg-core`。来宾已观察到该差异。部署来源应结合构建记录和文件哈希核对，发行版本整理仍待完成。

默认服务停止和系统关机策略保留阻断。旧式后台的残留规则处理见 [启动恢复策略](STARTUP-RECOVERY.md)。新的受管模式拥有独立加密状态与 WFP 策略，启动先阻断，再核验相同完整出口并恢复。`d31cb88` 和 `b537c4a` 已在隔离来宾验证该恢复流程。未登记子进程和 Windows 代发 DNS 仍有缺口，详见 [保护边界与发布阻塞项](KNOWN-LIMITATIONS.md)。

## 构建与打包

在仓库根目录运行以下命令，需要 Rust MSVC 工具链及 Windows SDK。

```powershell
& ./services/ai_guard/build-windows.ps1
flutter build windows --debug --no-pub
```

Cargo 使用锁定依赖，默认显式选择优化后的 `release` 配置，输出到忽略目录 `.dart_tool/ai_guard_target/release`。需要调试版本时传入 `-Profile dev`，该版本从 `debug` 目录暂存。后台配置独立于 Flutter 的 Debug、Profile 或 Release 选择。脚本还使用 Go 构建服务拥有的代理核心，将 CLI、服务、受管核心、四份规则数据、许可证、来源及构建记录复制到 `libclash/windows/claudeguard`。服务编译时绑定受管核心和数据哈希。记录包含 `backend_profile`、来源提交、工作区是否有后台改动、构建时间及七份受管文件的 SHA256。

此前实验包隐式使用 Cargo 的 `dev` 配置。两次首次安装验收在 25 秒内未收到服务上线状态，随后只读诊断发现服务可以上线。一次记录显示服务启动约 24 秒后完成 53 MB 核心文件写入。当前改动优化实际后台构建，保留核心和规则数据的哈希校验及写入回读，保留原有 25 秒验收期限。是否解决首次启动超时，以新构建的隔离来宾验收为准。旧失败记录继续保留。

Windows 后台与 CLI 静态链接 MSVC 运行库，构建记录标记 `crt_linkage=static`。两项程序放在独立子目录时，仍可在未安装 VC++ Redistributable 的测试系统运行。构建脚本保留已有 Rust 编译参数，并在成功或失败后恢复进程环境变量。

CMake 在该记录存在时将后台复制进 Debug、Profile 和 Release。构建脚本不会注册、启动服务或执行恢复命令。独立实验安装包仍需明确构建，并且只适用于指定的无默认路由来宾。

界面使用自身目录下固定的 `claudeguard` 子目录查找 CLI。后台尚未安装时显示离线，不能显示已保护。用户明确开启时由受限服务安装入口请求管理员确认。

独立实验安装包位于 Program Files，普通用户没有该目录的写权限。界面识别同目录下有大小上限的明确实验构建记录后，将配置和运行数据保存到普通用户应用支持目录旁的 `BettBox-AI Lab Acceptance` 子目录。实验包保留便携模式的直接启动核心和禁用自动更新等行为，安装目录中的 `portable` 不再用于实验界面的可写配置。普通便携包和常规构建的数据位置保持原样。该标记只选择界面数据目录，不授予后台操作权限。服务的固定安装路径、身份核验和管理员授权仍独立执行。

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

真实 `GuardedConfigBackend` 已接入向导，受管服务串行执行配置事务。管道写操作要求提升权限，Agent 不能使用只读状态接口撤防。完整界面、全部旧入口与普通用户权限体验仍需独立验收。

凭证使用 DPAPI 加密保存，自动恢复核验和独立实验安装包已有来宾实测。协议扩展检查已实际发现两项发布阻塞，暂勿用于真实账号。真实住宅链、飞书真实送达、休眠及普通用户安装升级卸载仍未完成。服务安装和防火墙故障注入仅在隔离来宾执行，宿主机正在使用的代理与防火墙不参与测试。

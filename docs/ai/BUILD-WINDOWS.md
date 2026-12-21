# Windows 开发构建

本说明适用于开发预览。可以按下述步骤包含独立命名的 CLI 与后台，但未安装服务，不能替代现有保护安装。后台来源、权限边界和测试范围见 [后台构建说明](BACKEND-BUILD.md)。

## 已验证环境

- Windows x64 与 Visual Studio C++ 桌面工具链。
- Flutter 3.47.9，版本由 `.fvmrc` 固定。
- Go 1.26.0，Rust MSVC 工具链及 Cargo。
- Flutter 插件需要 Windows 符号链接能力。执行 `flutter doctor -v` 检查本机环境。

## 构建步骤

在仓库根目录通过 PowerShell 执行。以下构建使用精简核心功能集，关闭 EasyTier、Tailscale、ZeroTier 和 fake TCP，仅用于验证首阶段界面和通信代码的可构建性。

```powershell
flutter pub get
dart run setup.dart assets
if ($LASTEXITCODE -ne 0) { throw 'Required asset download failed' }
foreach ($asset in 'GeoSite.dat', 'geoip.metadb', 'ASN.mmdb', 'BundleMRS.7z') {
    $file = Get-Item -LiteralPath "assets/data/$asset" -ErrorAction Stop
    if ($file.Length -eq 0) { throw "Required asset is empty $asset" }
}
flutter test test/ai_guard
flutter analyze lib/ai_guard lib/views/ai_guard.dart test/ai_guard

New-Item -ItemType Directory -Force libclash/windows | Out-Null
Push-Location core
try {
    $env:GOOS = 'windows'
    $env:GOARCH = 'amd64'
    $env:GOAMD64 = 'v1'
    $env:CGO_ENABLED = '0'
    $env:GOEXPERIMENT = 'nogreenteagc'
    go build -trimpath -tags 'no_easytier,no_tailscale,no_zerotier,no_fake_tcp,with_low_memory' -o ../libclash/windows/BettboxDevCore.exe .
    if ($LASTEXITCODE -ne 0) { throw 'Core build failed' }
} finally { Pop-Location }

Push-Location services/helper
try {
    cargo build --features windows-service
    if ($LASTEXITCODE -ne 0) { throw 'Helper build failed' }
} finally { Pop-Location }
Copy-Item services/helper/target/debug/helper.exe libclash/windows/BettboxDevHelperService.exe
& ./services/ai_guard/build-windows.ps1
flutter build windows --debug --no-pub
```

输出目录为 `build/windows/x64/runner/Debug`。必须保留完整目录，单独复制 EXE 无法运行。

`setup.dart assets` 从上游 `appshubcc/bett-rules` 发布下载四份必需数据，并可能刷新 Telegram 地址列表。直接运行 Flutter 构建会跳过这一步，当前程序在首次初始化缺失数据时会退出。构建完成后，确认 `data/flutter_assets/assets/data` 包含上述四份非空文件。受限网络中可使用已有代理下载 `setup.dart` 列出的相同官方资源，并核对发布记录中的文件大小与 SHA-256，避免把错误页面当作数据打包。

Debug 界面和部分原生插件依赖 `MSVCP140D.dll`、`VCRUNTIME140D.dll` 和 `ucrtbased.dll` 等调试运行库。干净 Windows 来宾通常没有这些文件，复制 Debug 目录可能无法启动。后台的静态运行库处理不覆盖 Flutter 界面和插件。

### 隔离来宾的 Profile 界面

需要在未安装开发工具的来宾查看界面时，可使用 Profile 构建。以下文件来自前面的本地开发构建，只用于隔离测试。

```powershell
Copy-Item libclash/windows/BettboxDevCore.exe libclash/windows/BettboxCore.exe
Copy-Item libclash/windows/BettboxDevHelperService.exe libclash/windows/BettboxHelperService.exe
flutter build windows --profile --no-pub
New-Item -ItemType Directory -Force build/windows/x64/runner/Profile/portable | Out-Null
```

保留完整的 `build/windows/x64/runner/Profile` 目录，包括随插件打包的普通 VC++ 运行库。`portable` 子目录启用上游自带的便携模式，预览时不依赖辅助服务安装。Profile 默认不包含 AI 后台。如需验证只读桥接，另外将 `libclash/windows/claudeguard` 整个目录复制到来宾应用目录下，保持子目录名称不变。

该组合使用精简开发核心和手工暂存的后台，不是统一安装包，也不应作为生产发行版分发。

## 服务管理的住宅出口测试包

`88165fb` 增加了服务拥有的固定住宅链、WFP 应用阻断和真实配置事务适配器。`build-windows.ps1 -LabAcceptance` 会生成带有 `development_only=true` 和 `lab_acceptance=true` 的后端。它的出口探测固定访问隔离接收器，不能用于生产或真实账号。

从干净源码目录构建后端，准备四份规则数据。将输出目录内容复制到 `libclash/windows/claudeguard` 后，构建 Windows Release。确认 Release 目录内的 `claudeguard/build-info.json` 为 `source_dirty=false`。实验包要求静态链接的后端与清单 SHA256 完全一致。

### 独立实验室安装包

安装包构建需要明确提供 Inno Setup 的 `ISCC.exe` 路径。编译工具应从其官方发布取得并校验。本机本轮使用官方 Inno Setup 6.7.4 的便携编译器，没有将其加入项目或安装至 C 盘。

```powershell
& ./services/ai_guard/lab/Test-LabInstaller.ps1
& ./services/ai_guard/package-lab-windows.ps1 `
    -SourceDirectory ./build/windows/x64/runner/Release `
    -Compiler 'D:\Tools\Inno Setup 6\ISCC.exe' `
    -OutputDirectory 'D:\Temp\BettBox-AI-LabInstaller-NewRun'
```

输出目录必须是新目录，并且位于应用目录之外。脚本核对后端文件列表、构建标记、源码提交和逐文件 SHA256，拒绝重解析点、已有 portable 配置和额外后端文件，避免误打包个人配置。输出包括安装 EXE、SHA256、生成的 Inno 脚本、GPLv3 许可证和测试说明。

该安装包具有以下限定。

- 使用独立 AppId、开始菜单名称和 `Program Files\BettBox-AI Lab Acceptance` 目录。
- 只允许计算机名为 `AI-GUARD-PRO`、唯一非回环 IPv4 为 `192.0.2.10/24` 且没有 IPv4/IPv6 默认路由的来宾安装。检查只用于减少误操作，不能抵御来宾管理员主动修改实验环境。
- 已有保护服务、保护登记或目标目录时拒绝安装，保留原状态。命令行 `/DIR` 也不能改变安装位置。
- 不自动启动应用、注册服务、终止进程、更改代理或清理网络规则。保护服务仍由界面中的明确操作安装。
- 创建独立 portable 配置目录。因为目录位于 Program Files，实验界面需在来宾内以管理员身份运行。
- 保护服务或登记存在时拒绝卸载。故障测试后的主要复原方式为恢复一次性实验来宾检查点。

安装包未签名，界面仍沿用上游 Bettbox 名称。编译成功及脚本检查通过均不能代替来宾安装、界面向导和故障闭环实测。普通用户发行版的身份、升级、卸载和非管理员体验仍需单独完成。

## 验证边界

测试覆盖只读进程调用、结构化输出校验及界面失败状态。原生构建成功不代表服务安装、实际出口锁定或故障断网已经通过验收。

开发构建未签名，构建过程不会安装服务或修改系统代理、防火墙。服务安装及故障注入只在 [隔离虚拟机](VM-LAB.md) 中单独执行。当前不要用于承载真实 AI 账号业务。

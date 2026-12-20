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

## 验证边界

测试覆盖只读进程调用、结构化输出校验及界面失败状态。原生构建成功不代表服务安装、实际出口锁定或故障断网已经通过验收。

开发构建未签名，构建过程不会安装服务或修改系统代理、防火墙。服务安装及故障注入只在 [隔离虚拟机](VM-LAB.md) 中单独执行。当前不要用于承载真实 AI 账号业务。

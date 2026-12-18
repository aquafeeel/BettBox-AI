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

## 验证边界

测试覆盖只读进程调用、结构化输出校验及界面失败状态。原生构建成功不代表服务安装、实际出口锁定或故障断网已经通过验收。

开发构建未签名，未安装服务，未修改系统代理或防火墙。当前不要用于承载真实 AI 账号业务。

# 当前状态

2026-12-18 创建 aquafeeel/BettBox-AI fork，基线 a5944ba。
任务分支为 功能/20261218-AI保护集成。
当前实现 Windows 工具页入口、只读 CLI 桥接和失败状态测试。
统一配置、服务打包、权限强化和真实故障验收尚待实现。
Flutter 3.47.9 位于 D:/CodexHome/packages/flutter-3.47.9。
pub get、Go 核心、Rust 辅助服务和 Windows x64 debug 构建已通过。
核心采用精简功能集，具体步骤见 docs/ai/BUILD-WINDOWS.md。
未安装或启动新版本，未修改系统代理、防火墙或开发者模式。
构建不包含配套 ClaudeGuard 后台，尚无可安装发行版。
验收清单见 docs/ai/ACCEPTANCE.md，未完成项不得当作已实现功能。
Desktop attach_worktree 返回 Worker 'git' is suspended during update preparation，工作目录已存在但界面关联尚未成功。

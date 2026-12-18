# 当前状态

2026-12-18 创建 aquafeeel/BettBox-AI fork，基线 a5944ba。
当前任务分支为 功能/20261218-IP纯净度检测，继承配置保护事务、固定住宅路由及 AI保护集成。
当前实现 Windows 工具页入口、只读 CLI 桥接、固定住宅代理内存配置生成及设置草稿。
设置草稿可读取当前订阅节点并检查填写格式，不保存或应用配置，不核验真实出口。
初版住宅代理使用 SOCKS5 用户名密码认证，受保护软件按 Windows 进程名填写。
固定链配置包含具体前置节点、住宅 SOCKS5 代理和优先匹配的进程规则，不生成备用出口。
受保护进程 UDP 规则为 REJECT，其他进程保留原有路由。仅覆盖规则匹配测试，尚无系统级保护保证。
64 项 Flutter 测试通过，包含 22 项事务模拟后台测试及 22 项 IP 风险查询测试，定向静态检查通过。共享配置样例通过捆绑 Mihomo 实际解析与 TCP/UDP 路由匹配测试。
事务协调器完成不可变候选、预期 IP 摘要绑定、分阶段回执校验、失败保持阻断请求及 unknown 锁定逻辑。没有生产后台适配器，未接入真实配置变更，不产生系统阻断效果。
设置草稿读取配置时关闭脚本执行，脚本动态节点暂不可选。
统一配置、服务打包、权限强化和真实故障验收尚待实现。
Flutter 3.47.9 位于 D:/CodexHome/packages/flutter-3.47.9。
pub get、Go 核心、Rust 辅助服务和 Windows x64 debug 构建已通过。
核心采用精简功能集，具体步骤见 docs/ai/BUILD-WINDOWS.md。
未安装或启动新版本，未修改系统代理、防火墙或开发者模式。
构建不包含配套 ClaudeGuard 后台，尚无可安装发行版。
下一步实现 GuardedConfigBackend 的持久化后台及通信，并整合所有配置变更入口。确认阻断后才能应用配置，核验实际配置与出口后才允许恢复。
需要复用 ClaudeGuard 后台并补充凭证保护、异常重启恢复、订阅更新协调和端到端故障测试。
新增 IP 纯净度检测页面，按已加载具体节点调用 ipapi.is 来源 IP 查询。用户显式同意后才发起请求，Key 可选且不持久保存，未知字段不推定为无风险。
本次不新增评分、DNS/WebRTC 或指纹检测，不自动切换节点或撤防。真实住宅链路与第三方 API 尚未联调。详见 docs/ai/IP-REPUTATION.md。
验收清单见 docs/ai/ACCEPTANCE.md，未完成项不得当作已实现功能。
Desktop attach_worktree 返回 Worker 'git' is suspended during update preparation，工作目录已存在但界面关联尚未成功。

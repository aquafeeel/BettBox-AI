# 启动时保留阻断

## 启动策略

后台启动不再自动回滚恢复日志，也不再清理孤立防火墙规则。`heal_on_startup` 保留兼容名称，行为改为只读检查。

只有恢复日志不存在，且主阻断、防漏及严格出口规则的查询均成功且结果为空时，才继续初始化。已提交和未提交的日志、损坏或不可读的日志、现有规则、查询失败和不支持查询的执行器，都会使启动返回错误。

检查在配置迁移、环境恢复、代理探测、规则同步和工作线程启动之前执行。初始化通过 `Result` 传播错误，不创建协调器工作线程、命名管道或后台监视器。Windows 服务入口只报告启动失败，控制台入口只返回错误，不补做清理。

此策略会阻止有持续保护规则的后台自动重启，当前采用保守的人工恢复流程。界面只读检查会显示后台离线，尚无专门的恢复向导。显式恢复命令保留，它可能解除阻断，需要由知情用户操作，不能作为自动重试或健康检查的一部分。

## 已验证

新增 8 项无系统网络副作用测试，覆盖以下情形。

- 无日志且规则查询核验为空时允许继续。
- 已提交和未提交日志逐字节保留。
- 损坏、不可读日志保留。
- 主规则、防漏规则和严格出口规则均不自动删除。
- 规则查询失败或不支持查询时不按空结果处理。
- 服务入口遇到残留或未知状态时，在初始化前返回错误。
- 协调器初始化错误正常传播。

原有 8 项恢复日志测试改为验证显式恢复，仍使用模拟执行器。服务运行测试覆盖阻断保留、重启被拒绝、显式模拟恢复后再次启动。

```powershell
cargo test --locked --manifest-path services/ai_guard/Cargo.toml --target-dir .dart_tool/ai_guard_target -p cg-daemon --test startup_hold --test bettbox_namespace --test readonly_cli --test cli_integration
cargo test --locked --manifest-path services/ai_guard/Cargo.toml --target-dir .dart_tool/ai_guard_target -p cg-daemon --lib journal::tests::
cargo test --locked --manifest-path services/ai_guard/Cargo.toml --target-dir .dart_tool/ai_guard_target -p cg-daemon --lib service_win::tests::daemon_runtime_holds_residue_until_explicit_recovery_and_honors_stop_policies
```

两项真实恢复集成测试仍被忽略，本机未执行。测试不等于真实重启与抓包验收。

## 仍需完成

保留已有规则不能补齐此前未安装或缺失的规则，也不验证阻断范围或规则有效性。不能据此承诺系统启动期间无泄漏，或故障后的第一条请求一定被拦截。

下一阶段应由独立后台保存保护意图和配置事务，启动先重新建立并核验所需阻断，再核验实际代理配置及同一出口，最后按明确策略恢复。还需防止多个后台实例、管理员并发修改规则及配置入口绕过。通知与恢复向导需接入保留状态。

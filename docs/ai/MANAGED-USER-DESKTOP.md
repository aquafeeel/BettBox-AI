# 普通用户的隔离桌面

## 实机发现

`managed-user-launch-20261221T171207Z` 使用新建的非管理员账户和安装包 `b3fa5e6`。普通用户已通过服务身份核验，未受管软件的 TCP、UDP 和系统 DNS 三项正向检查均通过。产品启动器在创建窗口站时返回 `0x80070005`，受管测试进程尚未启动。收尾已核验服务保持断网，临时账户已禁用。

Windows 的 `CreateWindowStationW` 只允许管理员指定窗口站名称。实验启动器要求普通权限，先前使用自定义名称的实现与这一要求冲突。

## 修正

- 使用空名称，由 Windows 根据当前登录会话分配窗口站名称。
- 使用 `CWF_CREATE_ONLY`。名称已存在时拒绝启动，避免打开或修改其他窗口站。
- 读取系统实际分配的名称，生成启动参数中的完整桌面路径。
- 在新窗口站内创建本次运行独有的桌面，保留原有受限 DACL 和低完整性标签。
- 保留启动前后的服务身份、配置代次、WFP 策略和实际 AppContainer 令牌核验。

该方案可能在同一登录会话并发启动时拒绝新任务。严格模式接受这种启动失败，后续并发支持必须另外验证。此修复没有开放交互桌面，也没有修改 `WinSta0` 的访问控制。

## 验证范围

已加入系统名称和桌面路径的输入检查测试。普通及实验构建检查、单元测试和新的虚拟机安装包验收结果需分别记录。源码测试通过不能代替普通用户实际启动验收。

## 依据

[Microsoft 的 CreateWindowStationW 文档](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-createwindowstationw) 说明了名称限制、系统分配名称和 `CWF_CREATE_ONLY` 的行为。[窗口站权限文档](https://learn.microsoft.com/en-us/windows/win32/winstation/window-station-security-and-access-rights) 说明了独立窗口站的访问控制。

下一步是在离线虚拟机中重新安装本提交构建的包，以新建非管理员账户验证原生进程、Node 及其子进程。

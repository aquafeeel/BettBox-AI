# 受管服务连接身份核验

界面的受管状态与配置命令通过安装目录中的 `claudeguard-cli.exe` 连接本机保护服务。普通命名管道可由其他本机进程创建，仅仅连接成功不足以确认服务身份。

## 核验步骤

受管命令仅接受固定的 `\\.\pipe\BettBoxAIGuardV1`，拒绝环境变量或参数重定向到其他端点。开发使用的通用 IPC 接口保持原行为。

连接后、发送第一条请求前，客户端完成以下检查。

1. 读取当前管道实例的服务端 PID。
2. 使用只读 SCM 权限查询固定的 `BettBoxAIGuardService`，要求为正在运行的独立服务进程，PID 非零且与管道相同。
3. 打开仅含查询权限的服务进程句柄，并保持至本次连接结束。进程必须仍在运行。
4. 查询实际进程映像，要求与客户端同目录下的 `claudeguard-daemon.exe` 一致，拒绝重解析路径。
5. 再次核对管道 PID、SCM PID 和进程状态。任一读取失败或不一致均拒绝发送请求。

`--managed-status` 核验失败时返回离线和未核验保护状态。`--managed-request` 核验失败时返回失败，不把其他进程的答复当成保护服务确认。

这里的信任边界包含 Windows SCM、管理员与 SYSTEM。该检查不替代安装目录完整性、二进制签名、网络策略回读或应用容器身份核验。安装包仍为未签名实验构建。

## 验证状态

回归先观察到新增接口缺失导致测试失败，再完成实现。后台 86 项测试在普通和 `lab-acceptance` 两种编译配置通过。

新增检查覆盖端点重定向拒绝、服务状态及类型拒绝、同目录服务映像约束，以及真实本机测试管道缺少 SCM 服务身份时被拒绝。测试只创建独立测试端点与临时文件，没有改变宿主机 WFP 或服务。

普通权限客户端连接实际 LocalSystem 服务的来宾验证尚待完成，不计入当前通过项。

## Windows API 依据

- [GetNamedPipeServerProcessId](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-getnamedpipeserverprocessid) 读取当前命名管道实例的服务端进程号。
- [QueryServiceStatusEx](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-queryservicestatusex) 读取 SCM 最近收到的状态。启动和停止待定阶段的 PID 不能作为已就绪身份使用，本实现只接受运行状态。

## 隔离启动前核验

`prepare_managed_launch` 只接受一个已登记的程序路径，不接受命令参数、任意容器名称、SID 或可执行的服务端命令。调用方必须属于当前交互会话。此接口允许普通权限调用，配置事务和通知凭证修改仍须管理员批准。

服务要求当前事务为已核验的 active 状态，再检查核心身份及 WFP 基础规则，为固定的 `BettBoxAI.Guarded.v1` 身份添加本机回环例外，随后重新检查核心、规则和固定住宅出口。任何阶段失败或超过 12 秒预算都进入故障阻断并停止旧核心。此操作不会解除整机、其他程序或其他容器的规则。

启动器接入后，服务还为已登记程序的目录准备固定包 SID 的读取和执行权限，祖先目录只准备不继承的属性读取权限。路径来自已核对的当前配置，接口不能指定另一 SID，也不能要求服务授予项目写入权限。目录授权持久性和共享边界见 [隔离启动实验入口](MANAGED-LAUNCH.md)。

回环例外通过系统目录的 `CheckNetIsolation.exe` 按固定 SID 单独添加，并用 `NetworkIsolationGetAppContainerConfig` 读回。它不会提交替换整张例外列表的请求。Windows 将此机制标为调试用途，真实应用兼容性仍须验收。

该接口只完成服务端准备，不能把一个已经运行的普通进程转换为应用容器。新增用户会话启动器还需要普通权限及实际服务联合验证，退出清理和应用兼容性未验收，当前不作为生产隔离启动入口交付。

- [NetworkIsolationGetAppContainerConfig](https://learn.microsoft.com/en-us/windows/win32/api/networkisolation/nf-networkisolation-networkisolationgetappcontainerconfig) 用于读取回环例外。实现按文档释放每个 SID 和返回数组。

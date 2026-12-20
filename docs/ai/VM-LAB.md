# 无真实账号的 Windows 验收环境

## 目标与边界

使用两台一次性 Hyper-V 虚拟机验证进程级出口阻断。测试不安装或登录真实 AI 客户端，不访问公网服务器，不使用住宅代理凭证。

本轮将服务安装与管道读取、平台防火墙真实流量测试分开执行。流量测试直接调用产品的 `apply_strict_egress` 和 `verify_strict_egress`，服务保持未配置状态。该结果不能视为设置向导、代理链和守护进程已经完成生产闭环。

| 项目 | 保护测试机 | 接收测试机 |
| --- | --- | --- |
| Hyper-V 名称 | `BettBox-AI-Test-Pro` | `BettBox-AI-Receiver` |
| Windows 计算机名 | `AI-GUARD-PRO` | `AI-GUARD-RCV` |
| 测试地址 | `192.0.2.10/24` | `192.0.2.20/24` |
| 角色 | 两份 curl、回环测试代理、保护服务 | HTTP 接收器与请求日志 |
| 网络 | `BettBox-AI-Isolated-Lab` 私有交换机 | 同一私有交换机 |

私有交换机不创建宿主机网卡，两台来宾均不设置默认网关。管理和文件复制使用 PowerShell Direct。宿主机正在使用的代理、系统代理设置和防火墙规则不参与测试。

## 前置状态

- 两台虚拟机均已完成 Windows 初始化，可以使用管理员凭据通过 PowerShell Direct 连接。
- 保护测试机的服务 `BettBoxAIGuardService` 正在运行，当前没有 `BettBoxAI*` 防火墙规则。
- 服务安装完成后保存 `Service-Installed-Unconfigured-Offline` 检查点。
- 保护测试机工具目录固定为 `C:\BettBox-AI-Test-Pro\Tools`。
- 不在宿主机显式执行忽略的防火墙或恢复测试。

本机原评估版镜像已过期，Windows 许可服务会自动关机，因此保留为故障证据并停用。替代环境使用已有 Windows 11 专业版 22H2 镜像，版本较旧，仅用于隔离实验。没有修改时间、重置评估期或绕过激活。

两台活动系统盘放在 `D:\VirtualMachines` SSD 目录，减少机械硬盘首次初始化的随机读写耗时。原保护测试机的失败安装盘保留在 F 盘，不作为活动系统盘使用。凭据、系统镜像、来宾磁盘和原始诊断日志均留在仓库之外。

## 构建可复制的测试程序

使用 Rust MSVC 工具链和 Windows SDK，从仓库根目录构建。静态链接保证测试程序能在未安装开发运行库的来宾系统启动。

```powershell
$previous = $env:RUSTFLAGS
try {
    $env:RUSTFLAGS = "$previous -C target-feature=+crt-static".Trim()
    cargo test --locked --manifest-path services/ai_guard/Cargo.toml --target-dir .dart_tool/ai_guard_target -p cg-daemon --test cli_integration --test vm_strict_egress --no-run
} finally {
    $env:RUSTFLAGS = $previous
}
```

如果环境设置了 `CARGO_ENCODED_RUSTFLAGS`，需在该变量中追加等效参数，因为 Cargo 优先采用编码参数。Cargo 输出的 `Executable` 行给出实际测试程序路径，不应假定其目录结构。

`cli_integration` 支持环境变量 `BETTBOX_AI_TEST_BIN_DIR`，让来宾使用自身目录中的 CLI 和 daemon。两项恢复测试仍默认忽略，必须在干净的一次性来宾中显式执行。先运行它们，再安装正式服务，防止实例之间互相影响。

`vm_strict_egress` 仅在以下条件全部满足时写入规则。

- 显式运行 `--ignored`。
- `BETTBOX_AI_DISPOSABLE_VM` 等于 `BettBox-AI-Test-Pro`。
- 来宾计算机名等于 `AI-GUARD-PRO`。
- 固定工具路径的 `ProtectedProbe.exe` 存在，当前进程已提权。

这些检查用于防止误操作。它们不能抵御拥有来宾管理员权限的恶意程序。

## 执行私有网络测试

在宿主机管理员 PowerShell 中，将两台来宾凭据、已构建的测试程序和仓库外证据目录传给脚本。

```powershell
& ./services/ai_guard/lab/Invoke-PrivateNetworkAcceptance.ps1 `
    -ProtectedCredential $protectedCredential `
    -ReceiverCredential $receiverCredential `
    -FirewallTestBinary $firewallTestBinary `
    -OutputDirectory $evidenceDirectory
```

脚本限定上述虚拟机名称和计算机名，要求每台机器只有一块网卡。发现现有保护规则时退出，保留这些规则。每次运行创建独立时间戳证据目录。

测试程序由 Windows 自带的 `curl.exe` 复制为 `ProtectedProbe.exe` 和 `UnprotectedProbe.exe`。只有第一份加入产品严格出口规则。回环代理仅处理发往固定接收器的 HTTP GET，不实现通用代理或 HTTPS CONNECT。

### 验证步骤

1. 安装规则前，两份 curl 均可直接访问接收器，受保护 curl 也能通过回环代理访问。
2. 调用产品防火墙 API 安装并回读持久规则。
3. 受保护 curl 通过代理成功，直接访问接收器失败。
4. 停止回环代理，立即发出第一条代理请求，要求失败。再尝试直连，仍要求失败。
5. 未保护 curl 继续直接访问成功。
6. 终止保护服务进程，受保护 curl 直连仍失败，未保护 curl 继续成功。
7. 接收器必须记录全部六条预期成功请求，且没有四条应阻断请求。
8. 保存 `pktmon` 抓包、测试程序输出、每次 curl 的标准输出和错误，以及结果 JSON。

测试保留防火墙规则，服务崩溃注入后保持停止。重复测试前，应在收集证据后恢复干净检查点。脚本不会自动解除保护。

## 结果解释

响应中的 `198.51.100.10`、`US` 和 `LAB` 是固定测试数据，不是出口 IP、地理位置或住宅属性测量结果。

“第一条请求失败”仅指本轮停止本地测试代理后的请求。它不能证明住宅服务商在连接不中断的情况下改变公网出口时，首条异常出口请求一定被拦截。

以下项目仍需独立验收。

- 真实 Mihomo 前置节点与住宅链的故障、配置替换及无备用出口行为。
- IPv6、UDP、QUIC、DNS、已有连接、子进程和系统重启。
- 可信回环监听者隔离。Windows Firewall COM 对回环存在限制，其他本机代理属于尚未收紧的信任边界。
- 服务状态机与实际配置的完整协作、恢复核验、通知送达和安装升级。

不得据本实验承诺账号不会触发风控或保证任意故障时序下的首条请求均被拦截。

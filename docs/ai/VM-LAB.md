# 无真实账号的 Windows 验收环境

## 目标与边界

使用两台一次性 Hyper-V 虚拟机验证进程级出口阻断。测试不安装或登录真实 AI 客户端，不访问公网服务器，不使用住宅代理凭证。

初期将服务安装与管道读取、平台防火墙真实流量测试、实际代理核心双跳测试分开执行。初期流量测试直接调用产品的 `apply_strict_egress` 和 `verify_strict_egress`，服务保持未配置状态。后续受管服务验收通过实际服务执行配置事务、专用核心、故障检测和恢复，下文按时间记录结果。完整设置向导和应用隔离仍需独立验证。

| 项目 | 保护测试机 | 接收测试机 |
| --- | --- | --- |
| Hyper-V 名称 | `BettBox-AI-Test-Pro` | `BettBox-AI-Receiver` |
| Windows 计算机名 | `AI-GUARD-PRO` | `AI-GUARD-RCV` |
| 测试地址 | `192.0.2.10/24` | `192.0.2.20/24` |
| 角色 | 两份 curl、回环代理或实际代理核心、保护服务 | HTTP 接收器、前置与住宅模拟节点、请求日志 |
| 网络 | `BettBox-AI-Isolated-Lab` 私有交换机 | 同一私有交换机 |

私有交换机不创建宿主机网卡，两台来宾均不设置默认网关。管理和文件复制使用 PowerShell Direct。宿主机正在使用的代理、系统代理设置和防火墙规则不参与测试。

## 前置状态

本节记录初期检查点的状态，后续已登记的受管验收会保留服务和持久阻断。不要把初期的零规则状态当成当前运行状态。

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

来宾管理会话仅将当前 PowerShell 进程的执行策略设为 `RemoteSigned`，用于加载仓库中的本地测试脚本。不会修改计算机或用户级执行策略。测试进程使用 .NET 捕获退出码、UTF-8 输出和超时，避免 Windows PowerShell 的 `Start-Process -PassThru` 在部分场景返回空退出码。

`Test-LabProcess.ps1` 提供七项无网络回归检查，覆盖非零退出码、UTF-8 输出、证据文件、参数拒绝与超时。已在 Windows PowerShell 5.1 和 PowerShell 7.7 各通过一次。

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

## 执行重启持久性测试

先完成上一节验收，保留三条严格出口规则，并将所有证据复制到宿主机。建议保存包含当前阻断状态的标准检查点，便于测试完成后恢复已登录的实验桌面。

```powershell
& ./services/ai_guard/lab/Invoke-RebootPersistenceAcceptance.ps1 `
    -ProtectedCredential $protectedCredential `
    -ReceiverCredential $receiverCredential `
    -OutputDirectory $evidenceDirectory
```

脚本核对私有交换机、来宾身份、默认路由和已有规则。在重启前后分别要求受保护 curl 直连失败、未保护 curl 直连成功，同时检查系统启动时间确实发生变化，以及规则名称、启用和阻断状态保持一致。接收器日志必须包含两条未保护请求，并且没有受保护请求。

重启后自动启动服务因发现孤立规则而保持停止，这是当前后台的启动保留策略。测试不执行解除保护或自动恢复。该脚本只重启保护来宾，不重启或注销宿主机，也不改变来宾的登录设置。

## 执行实际核心双跳测试

保留前面生成的三条严格出口规则，确认测试代理已经停止。使用 [开发构建](BUILD-WINDOWS.md) 生成的 `BettboxCore.exe`，无需额外下载代理程序。以下脚本把同一文件复制到两台来宾并校验 SHA-256，通过核心原有的回环管理协议分别启动客户端、前置节点和住宅节点三个独立实例。

```powershell
& ./services/ai_guard/lab/Invoke-MihomoChainAcceptance.ps1 `
    -ProtectedCredential $protectedCredential `
    -ReceiverCredential $receiverCredential `
    -ProductCoreBinary ./build/windows/x64/runner/Profile/BettboxCore.exe `
    -OutputDirectory $evidenceDirectory
```

客户端监听 `127.0.0.1:7890`，连接 `192.0.2.20:19080` 的认证 SOCKS5 前置节点，再连接同机 `19081` 的认证 SOCKS5 住宅模拟节点，最后访问 `18765` 的 HTTP 接收器。配置中的账户和密码是固定实验数据，没有对应真实服务。接收机临时放行的 `19080` 入站仅限保护测试机地址及测试核心程序，结束时删除本轮创建的放行规则。原有严格阻断规则保留。

`core/testdata/ai_vm_chain.json` 与 Dart 产品配置生成器的输出比对。脚本不使用通用命令执行接口，也不调用保护后台的写管道。`Invoke-LabCore.ps1` 仅允许两个固定来宾、有限的核心管理方法和固定实验目录。每次运行前后均核对没有默认路由。

十四项请求检查覆盖以下情形。

- 正常双跳成功，受保护程序直连失败，未保护程序直连成功。
- 核心拒绝缺失配置，原固定链路仍可用。把无关的 `Default` 组切换为 `DIRECT`，受保护进程仍匹配住宅规则。
- 分别终止住宅节点、前置节点和客户端核心，要求各次故障后的第一条测试请求失败，未保护程序继续成功。
- 恢复原住宅节点和原前置节点，要求固定链路重新可用。
- 接收器恰好收到八条正向请求，六条阻断请求均未到达。受保护请求来源必须是接收机地址，未保护请求来源必须是保护机地址。
- 核心日志分别显示受保护进程命中住宅规则、前置节点访问住宅端口、住宅节点访问接收器端口。
- 临时核心、监听器和接收作业退出，临时放行规则清除，三条严格规则继续启用。

脚本收集逐次退出码、输出、配置、三实例日志和清理结果。失败运行写入 `error.json` 并保留证据，不计为通过。管理脚本已在 Windows PowerShell 5.1 执行实测，`Test-LabCore.ps1` 的八项帧读取、主机拒绝、语法和保留变量检查在 PowerShell 5.1 与 7.7 各通过一次。

## 已完成的实测

### 服务管理闭环的新验收入口

`88165fb` 接入了服务拥有的代理核心、配置事务、WFP 和加密恢复状态。旧版实测与下面的新入口分别记录，不能互相替代。

`Invoke-ManagedServiceAcceptance.ps1` 为有限的一次性宿主机管理员流程，不创建计划任务或常驻管理接口。它固定核对两台来宾的 VM ID、名称、私有交换机、地址与默认路由。传入的安装包必须具有明确 SHA256，后端清单必须标记为干净实验构建。

该流程需要显式传入 `-ResetDisposableGuest`。它先为保护来宾创建并核验 `Managed-Before-时间戳` 检查点，保存恢复标识，然后恢复现有 `Clean-Windows-Offline-Test-Binaries` 检查点。只恢复及重启指定的一次性保护来宾，宿主机保持运行。接收来宾已有端口或核心占用时退出，不批量清理旧进程。

干净基线中的网卡尚未连接交换机，也未配置固定 IPv4。恢复后只把指定 MAC 的唯一网卡接回该私有交换机，在确认来宾身份及无默认路由后，将其 APIPA 自动地址替换为 `192.0.2.10/24`。不添加默认网关，也不修改宿主机网卡。重试可以显式传入已核验的 `-PreservationCheckpoint Managed-Before-时间戳`，复用最初保存点，避免重复占用磁盘。

```powershell
& ./services/ai_guard/lab/Test-ManagedLabHelpers.ps1
& ./services/ai_guard/lab/Test-ManagedServiceAcceptance.ps1
& ./services/ai_guard/lab/Invoke-ManagedServiceAcceptance.ps1 `
    -Installer $labInstaller `
    -InstallerSha256 $verifiedInstallerSha256 `
    -ApplicationDirectory ./build/windows/x64/runner/Release `
    -ProtectedCredential $protectedCredential `
    -ReceiverCredential $receiverCredential `
    -OutputDirectory $evidenceDirectory `
    -ResetDisposableGuest
```

新入口执行以下检查。

- 静默安装独立实验包，逐文件校验后端，确认安装程序未自动注册服务，再调用产品的受限服务安装入口。
- 通过真实 CLI 与服务管道执行阻断、应用、核验和提交，检查事务回执的请求、摘要、代次和服务启动标识。
- 提交前受保护探针不能直连或访问回环代理，未保护探针可直连。提交后受保护探针只能通过固定双跳访问。
- 分别停止住宅和前置模拟节点，检查故障后的首条测试请求失败、状态转为已核验阻断、未保护探针继续成功。恢复原节点后等待服务核验再放行。
- 接收器把合成 trace 从 `8.8.8.8` 改为 `1.1.1.1`，确认服务识别出口不符并保持阻断。恢复原合成值后重新核验。两个地址仅出现在 HTTP 响应文本中，没有访问它们。
- 分别终止指定路径的受管核心和保护服务，检查首条请求、直连阻断、普通程序对照和自动恢复。只重启保护来宾，核对启动时间变化与持久保护。
- 最后取消当前事务并实测完整阻断，保留保护服务、WFP 和加密状态。只清理本轮拥有的接收作业、核心与入站放行规则。
- 接收器日志必须逐条支持所有正向请求、来源地址和阻断请求。证据包括安装日志、逐次 curl 输出、服务状态、核心日志及 `result.json`。

运行器的辅助及结构检查已在 PowerShell 7.7 与 Windows PowerShell 5.1 通过。辅助检查包含模拟 Hyper-V 检查点延迟可见的情况。管理员实测已处理检查点延迟、离线基线网卡未连接、恢复后虚拟机处于 `Saved` 状态，以及接收器目录变量与 PowerShell 自动变量冲突。结构检查只验证运行器约束，实际保护效果按下面的来宾流量记录判定。

### 2026-12-21 管理服务实测

11:00 至 11:05 UTC，干净源码 `d31cb8864a96f9066c151a17e60f7fb72a83e5c6` 的实验安装包完成一次完整运行。后端构建标记为 `source_dirty=false`，安装包 SHA256 为 `6cf24a96bd4605a0f22c28a246ad3c48490ba1115bc85a1baf3f3fad3e4b5c4a`。证据目录为仓库外的 `acceptance/managed-20261221T110037Z`。

- 34 项请求检查均符合预期，接收器证据核验通过。
- 通过真实服务管道完成阻断、应用和提交，提交前代理与直连均失败，提交后仅固定代理链成功。
- 分别停止住宅节点、前置节点、受管核心和服务，首条测试请求失败，未保护请求成功，随后自动核验恢复。
- 把合成响应改为 `1.1.1.1` 时保持阻断，恢复为 `8.8.8.8` 后重新核验再放行。
- 只重启保护来宾。服务自动启动并恢复相同合成出口，受保护直连继续失败，固定代理与普通程序对照成功。
- 最终取消事务后，受保护代理与直连均失败。服务保持 `held` 与 `blocked_verified=true`，接收端临时进程及放行规则清理完成。

前一轮发现服务在系统启动早期返回 1066。`d31cb88` 增加 BFE 服务依赖，并启用非崩溃错误的 SCM 恢复动作。后续只读回读确认服务为 Auto、LocalSystem，依赖 `BFE`，非崩溃恢复标记为 TRUE，重启延迟依次配置为 5、15、30 秒。证据为同目录下的 `native-service-verification.json`。

这次运行使用此前已验证的界面组合，重新构建并替换后端和受管核心。它完成后台事务与限定流量验收，首次界面向导、完整协议、已有连接、休眠恢复及飞书真实送达仍需单独验证。

11:34 至 11:39 UTC，`b537c4a` 的实验包再次完成相同 34 项检查，全部符合预期。该构建修复了 Mixed 监听器在 UDP 绑定失败后仍报告就绪的问题。安装包 SHA256 为 `653cc074541372e0fc38091f345c337a6678a258eeebd8e305c6e9bbca51c73b`，证据目录为 `acceptance/managed-20261221T113455Z`。它仍使用此前的界面组合，不能替代新界面构建的验收。

11:55 至 12:00 UTC，`e919258` 的全新 Windows Release 界面及受管后端通过扩展的 40 项检查，包括 TCP/UDP 监听冲突后保持阻断的六项新增检查。证据目录为 `acceptance/managed-20261221T115521Z`，`receiver_evidence_verified=true`，最终 `held` 且 `blocked_verified=true`。安装包位于宿主机仓库外的 `build/BettBox-AI-LabInstaller-e919258`，SHA256 为 `1e49a148da5ba3b06c90f044805d4aeb113a711b1b94f55fb0b99fa9a807b64a`。界面、受管核心、CLI 和后台重新构建，普通代理核心与辅助文件复用此前校验组合。这是实验包，不能安装到日常使用的宿主机。

12:49 至 12:54 UTC，`2ecfa3e616a3a9768afdc8739eb945ff2fb39201` 的干净 Release 实验包通过 45 项检查，接收端及清理核验通过，最终保持已核验阻断。它包含 `e40c1d5` 的故障清空旧核心修复，并增加两类节点故障中的 CONNECT 请求与实例创建时间核验。住宅故障前后核心 PID 为 `1160` 与 `1728`，机场故障前后为 `1728` 与 `8832`，创建时间均不同，阻断阶段旧核心不存在。本轮被阻断的请求没有在恢复后出现在接收器日志中。

证据目录为 `acceptance/managed-20261221T124922Z`，安装包位于 `build/BettBox-AI-LabInstaller-2ecfa3e`，SHA256 为 `b46ef3828fa713d8472c7dd00e36d58516c45d5c9a0cea845c896591ba281ae7`。保护来宾当前状态在恢复干净基线前保存为 `Managed-Before-20261221T124922Z`。界面、受管后端和核心重新构建，普通代理核心及辅助资源复用此前校验组合。仍未使用真实账号，协议验收的两项发布阻塞没有因此消除。

### 专用入口与实验存储恢复

`70f50ac` 的干净 Release 实验包于 2026-12-21 13:34 UTC 开始 55 项运行。首轮完成住宅、机场两类故障及恢复检查后，保护来宾因宿主机 D 盘耗尽暂停。Hyper-V Worker 事件明确记录虚拟硬盘 `Disk Full`。虚拟机配置目录位于 F 盘，不代表虚拟硬盘和检查点也已迁移，实际活动 AVHDX 当时仍在 D 盘。

仅转存本项目旧 Rust 编译缓存到 F 盘，逐文件 SHA256 核对后释放源空间，随后恢复保护来宾。运行器因阶段等待超时判定失败，最终阻断及接收端核验仍完成。证据目录为 `acceptance/managed-20261221T133412Z`，41 项请求符合预期，整体 `success=false`。未把环境中断计为防护成功。

本轮安装包位于 `build/BettBox-AI-LabInstaller-70f50ac`，SHA256 为 `e4c2ae4291e78da9fe61eb39c636be0d1e66b6fa9770b2b55b1f4a959e314e57`。普通核心和辅助资源沿用已校验组合，界面、受管核心与后端重新构建。两项既有协议发布阻塞保持未完成。

13:44 至 14:18 UTC，通过 Hyper-V 的 `Move-VMStorage` 把两台来宾的虚拟硬盘、检查点、配置和智能分页位置迁到 `F:\VirtualMachines\BettBox-AI-LabStorage`。保护来宾的十个检查点和接收端的一个检查点 ID 均保持一致，迁移后两机正常运行，当前活动 VHD 的完整父链均位于对应的 F 盘目录。迁移记录保存在仓库外的 `managed-lab-storage-migration-20261221.json`。没有删除检查点，没有注销或重启宿主机。D 盘恢复约 71 GiB 可用空间。

另外归档本项目两组旧编译缓存，总计 5,083,968,941 字节，逐文件 SHA256 核对后释放源缓存。归档保存在实验根目录的 `build/preserved-native-cache-20261221` 和 `build/preserved-static-cache-20261221`，没有移动用户代理配置或凭据。

### 完整服务及端口验收

`104616b` 首次事务准备修复后的运行完成 49 项请求，但四分钟的重启会话等待耗尽，整体为失败。证据为 `acceptance/managed-20261221T143936Z`。没有把重启前的部分通过计为整轮通过。

`54a45734a06a2800b65d1b5562c13f3b9e4ba047` 的干净实验包于 2026-12-21 15:03 至 15:14 UTC 完成整轮，证据为 `acceptance/managed-20261221T150322Z`。55 项请求、32 项端口检查、接收端、三项接收器清理和最终已核验阻断均通过。重启后的 PowerShell Direct 连接用了 256,183 毫秒和七次尝试，已验证新的启动时间。

端口检查在最初和最终阻断阶段分别执行 16 项，覆盖 TCP、UDP、IPv4、IPv6、回环与通配地址。非可信程序绑定专用 `17890` 得到拒绝，普通 `17891` 绑定成功。服务事务包含 HTTP、CONNECT、节点故障、旧核心终止及新实例恢复、核心和服务崩溃、合成出口改变和来宾重启。没有使用真实账号。

安装包 SHA256 为 `41eae178ec3d87ea384dc1138e8f22224e7fff3b963dfba8f3cbd0ae2680cbf7`。后端来自干净 `54a4573` 源码，Rust 构建配置仍为 dev。Release 界面、普通核心及辅助资源复用已校验的 `70f50ac`，安装包未签名。此结果不覆盖未登记子进程、系统 DNS 或真实软件兼容性。

随后 `c0603c9` 接入固定包 SID 的服务策略，首轮在第一次事务即停止，网络检查数为零。证据为 `acceptance/managed-20261221T151557Z`。独立诊断发现 Windows 为过滤器自动返回 `INDEXED` 标记，完整相等检查误拒并回滚，服务没有报告已核验阻断。`bc9811f` 修复这一读回兼容问题，并通过固定离线来宾的仅阻断诊断。完整新版服务及隔离启动联合验收仍在进行，不能借用旧版通过结果。

### 2026-12-21 协议及进程实测

`Invoke-ManagedProtocolAcceptance.ps1` 以一次成功且最终保持阻断的服务验收结果为前提，核对已安装后端提交及逐文件 SHA256。运行前保存并核验保护来宾检查点。新增地址限于 `fd00:be77:b0a1::/64`，临时 DNS 只指向私有接收器。结束时恢复 DNS、移除本轮新增 IPv6 地址、停止本轮进程并移除本轮入站规则。服务和 WFP 保持阻断。

固定 C# 探针使用系统 .NET Framework，没有第三方运行库。它只接受固定实验来宾、保留目的地址、保留域名、固定操作和有限运行时长。宿主机直接执行时拒绝运行。两条已有 TCP 连接分别跨越加入保护和取消事务，接收端检查后续标记是否到达。

| 构建 | 证据目录 | 检查数 | 符合预期 | 失败 | 整体 |
| --- | --- | --- | --- | --- | --- |
| `d31cb88` | `acceptance/protocol-20261221T112937Z` | 38 | 34 | 4 | 失败 |
| `b537c4a` | `acceptance/protocol-20261221T114022Z` | 38 | 34 | 4 | 失败 |

两轮失败均为正常阶段和已阻断阶段的未登记子进程直连，以及 Windows 代发系统 DNS。接收日志确认流量实际到达。受保护代理请求来源为接收机，其他受保护直接 TCP、IPv6、UDP/443、直接 DNS 和其他回环端口未到达。普通程序正向对照成功，两个已有连接的后续标记未到达。清理通过，最终服务为 `held` 且 `blocked_verified=true`。

UDP/443 只测试数据报，不能记为 QUIC 会话通过。`powercfg /a` 表明当前 Hyper-V 来宾没有可用的睡眠状态，因此没有模拟或声称完成休眠恢复。两项缺口及后续原则见 [保护边界与发布阻塞项](KNOWN-LIMITATIONS.md)。

### AppContainer 持久隔离原型

`a74197c` 增加有限的持久规则及重启验收。2026-12-21 13:10 至 13:13 UTC，`acceptance/appcontainer-20261221T131006Z` 通过 105 项检查，接收端证据和精确清理通过。它使用独立原型、固定 Node.js 脚本及合成双跳，没有运行真实 Agent 或登录账号。

写规则进程退出后由另一个进程回读。放行事务未提交时终止写入进程，原阻断仍在。只重启保护来宾后，在写入任何规则之前回读原五条持久规则。随后重新初始化私有测试 DNS，完成普通 IPv4/IPv6 TCP、UDP、系统 DNS 和回环正向对照，以及容器父子进程的阻断、显式恢复和再次阻断。原始 DNS 重启对照失败也予以保留，具体边界见 [AppContainer 隔离原型验收](APPCONTAINER-LAB.md)。

这套原型尚未接入已安装产品。产品服务继续保持 `held`，路径保护规则没有被原型移除。此结果不能消除现有产品的两项发布阻塞。

2026-12-20 在上述两台来宾执行，原始证据保存在本机仓库外的 `F:\VirtualMachines\BettBox-AI-Setup`。

| 验收 | 结果 | 证据 |
| --- | --- | --- |
| 两项恢复及真实后台管道集成测试 | 2 项通过，进程退出码 0 | `pro-live-integration.json` |
| 安装服务并读取未配置状态 | 服务运行，零保护规则，保护状态待配置 | `pro-service-ready.json` |
| 产品防火墙平台测试 | 1 项通过，创建并回读三条严格出口规则 | `acceptance/20261220T152614Z/guest/strict-rule-test.out` |
| 代理故障和服务终止 | 六条正向请求全部到达，四条阻断请求全部未到达 | `acceptance/20261220T152614Z/result.json` 与 `receiver.jsonl` |
| 来宾抓包 | 保存 25,206 字节的 ETL 文件 | `acceptance/20261220T152614Z/guest/private-network.etl` |
| 系统重启 | 规则保持启用，保护请求失败，两条未保护请求成功 | `acceptance/reboot-20261220T153340Z/result.json` 与 `receiver.jsonl` |
| 实际核心双跳与三个节点故障 | 十四项请求检查通过，八条正向请求到达，六条阻断请求未到达，清理核验通过 | `acceptance/chain-20261220T161422Z/result.json` 与三实例日志 |

测试中的 curl 故障退出码包括 `7` 和 `28`，分别表示连接失败和超时。判定同时使用接收器日志和正向对照，避免把接收器本身不可用误判为防护成功。

原始证据、凭据文件和系统磁盘不提交到 Git。文档只记录测试方法、合成地址和汇总结果。已验证系统重启保留规则，休眠恢复和真实住宅链的恢复策略仍待验收。

### 界面预览环境

干净来宾缺少 Debug 界面需要的调试运行库。实验使用 [Windows 开发构建](BUILD-WINDOWS.md) 中的 Profile 便携组合，应用目录为 `C:\BettBox-AI-Test-Pro\ProfileApp`。已手工暂存静态链接后台，并创建桌面快捷方式。该目录不作为安装包发布。

已补齐四份上游地理规则数据，核对 GitHub 发布记录的文件大小与 SHA-256，重新构建并在来宾逐份校验。此前缺失数据会导致程序首次初始化退出，已在构建步骤明确下载与检查要求。主界面及核心已持续运行，并通过原生虚拟机画面确认没有首次声明弹窗阻挡。界面截图保存在仓库外的 `Ready-Profile-UI.png`。

实验配置没有订阅、住宅凭证或真实账号。为完成无人值守预览，测试配置预先确认了程序声明，并关闭自动启动、自动运行代理和自动更新。发行默认值未改动，普通用户首次设置的易用性仍需单独验证。

VMConnect 使用管理员权限的单个基本会话窗口。当前宿主机旧登录令牌尚未包含新加入的 Hyper-V 管理员组，因此普通权限新窗口仍可能报权限不足。基本会话连接期间临时关闭过宿主机增强会话功能，连接后已恢复原设置。宿主机没有注销或重启。

宿主机桌面的 `BettBox-AI 测试虚拟机` 快捷方式以管理员权限调用仓库外的基本会话连接脚本，已实际启动验证。脚本只关闭记录中且标题匹配本测试机的旧连接窗口，保留来宾运行状态，并在结束时恢复增强会话原设置。没有更改 UAC，也没有留下自动登录密码或临时启动任务。

已保存标准检查点 `Ready-Profile-UI-Validated-Chain`，包含登录后的 Profile 界面、完整数据和三条测试程序严格规则。最后的 `lab-final-ready.json` 于 2026-12-20 16:21 UTC 通过，确认界面及核心响应、四份打包和展开数据哈希一致、两机无默认路由、临时实例与放行规则已清理。当前保护服务因测试保留规则而停止，三条规则仅绑定 `ProtectedProbe.exe`，没有给真实 AI 软件启用保护。

## 结果解释

响应中的 `198.51.100.10`、`US` 和 `LAB` 是固定测试数据，不是出口 IP、地理位置或住宅属性测量结果。

“第一条请求失败”仅指本轮停止本地测试代理后的请求。它不能证明住宅服务商在连接不中断的情况下改变公网出口时，首条异常出口请求一定被拦截。

以下项目仍需独立验收。上文 2026-12-21 的受管 WFP 结果更新了部分旧式 COM 策略边界。

- 真实住宅服务商链路、公网出口变化、恢复时的相同出口核验，以及语法有效却移除保护规则的配置替换。
- 真实 QUIC、系统代发 DNS、未登记子进程和休眠恢复。直接 IPv6、UDP、DNS 及两个已有 TCP 时序已有受限实测，不能扩大为全覆盖。
- 可信监听者与更多真实应用的兼容性。`54a4573` 已验证专用端口预留及服务持有核心的监听者核验，仍不能据此认证任意本地转发服务。
- 完整界面向导与实际服务的协作、真实通知送达和普通用户安装升级。

不得据本实验承诺账号不会触发风控或保证任意故障时序下的首条请求均被拦截。

# 普通用户核验服务身份

普通用户的受管状态和启动入口必须先核验固定管道对应的进程。客户端读取管道服务端 PID，与 SCM 中处于 Running 的独立服务进程比对，保留进程句柄，并核验同一安装目录中的后台程序路径。请求发送前再次比对服务和管道身份。

## 已复现的问题

2026-12-21 的离线来宾中，一次性普通用户能够打开固定管道并查询 SCM。以 `PROCESS_QUERY_LIMITED_INFORMATION` 打开 LocalSystem 后台进程时，Windows 返回 `Access denied`，错误码为 `5`。产品因此正确拒绝使用未核验服务，但普通用户无法查看或启动受保护应用。

这项问题由 `acceptance/managed-user-launch-20261221T165025Z/result.json` 暴露。它发生在网络检查开始前，该轮验收保持失败。最后确认服务保持已核验阻断，没有使用真实账号。

## 修复范围

服务在完成初始阻断准备后、发布管道前，仅为自身进程添加 Authenticated Users 的 `PROCESS_QUERY_LIMITED_INFORMATION` 权限，掩码为 `0x1000`。新条目不继承。已有其他身份的条目必须原样保留，新增 ACL 及实际进程 ACL 都须回读。

该权限支持读取进程映像和退出状态。它不包含读取内存、修改内存、复制句柄、创建线程、终止进程或修改进程 ACL 的权限。服务不修改其他进程，不向普通用户授予服务配置权限。配置写入仍要求管理员调用者。

无法完成权限准备或回读时，服务不会发布管道。客户端原有的 SCM、PID、程序路径及存活检查全部保留。ACL 构造测试覆盖最小新增条目、已有条目保留、重复准备、显式拒绝及过宽权限拒绝。测试只处理内存中的描述符，不修改宿主机进程权限。

实际普通用户启动、重启后的权限恢复和接收端证据仍需用新安装包验证。该变更不能替代完整产品验收。

Windows 权限定义和 API 行为参见 [进程安全与访问权限](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights)及 [SetSecurityInfo](https://learn.microsoft.com/en-us/windows/win32/api/aclapi/nf-aclapi-setsecurityinfo)。

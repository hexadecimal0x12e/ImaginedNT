# 虚拟 Windows 会话

FullTrustApp 默认使用 `D:\code\playground\ImaginedNT\OSRoot` 中的 Windows 10 LTSC 2021。旧配置首次加载时切换到此源；随后仍可在沙盒页面选择其他根目录。根目录包含 Windows 安装时启用真实映像启动路径，否则使用下述托管模拟模式。

安装模式由托管 SMSS/CSRSS 边界初始化会话，再通过 PE 加载器启动真实 `wininit.exe`、`services.exe`、`lsass.exe`、`winlogon.exe` 和 `LogonUI.exe`。登录界面来自镜像中的真实组件：`LogonUI.exe` 通过 COM 激活 `logoncontroller.dll`，不经过宿主 XAML 面板，也不使用托管控制台 TUI。桌面由宿主的 XAML 合成器呈现来宾 USER32/GDI 窗口，不启动真实 DWM。

当前启动链已能走到 `winlogon` 加载 `uxinit.dll`/`dwminit.dll` 并拉起 `fontdrvhost.exe`。仍在补齐的边界是 LSM（`svchost -k DcomLaunch -s LSM`）的启动：它对 `\RPC Control\lsasspirpc` 的 LSA policy 查询在来宾 LSASS 中返回 `STATUS_NOT_SUPPORTED`，LSM 因此注销 `\RPC Control\LSMApi` 并退出；winlogon 随后收到 `RPC_S_UNKNOWN_IF`，走 `DwmpTerminateSessionProcess` 结束会话，LogonUI 随之退出。`LsaPolicyApis`/`LsaLookupApis` 已在运行时侧提供托管策略与名称查询，但 LSM 仍通过 guest sechost 的内部路径发起 RPC，下一步需要让这些请求命中托管策略实现（或补齐该 RPC 服务），LSM 才能完成启动并让 LogonUI 建窗。

系统 DLL、API Set v6 映射及 ntdll/win32u 系统调用编号取自源安装，不为缺失的系统接口回退到宿主。系统注册表加载 `Windows\System32\config` 中的 SYSTEM、SOFTWARE、SAM、SECURITY、DEFAULT；修改写入应用本地目录 `Windows/<源路径哈希>/registry`，用户 hive 按 ProfileList 加载。`CurrentControlSet` 跟随 SYSTEM 的 Select\Current。组件导入清单位于同目录上一级的 `windows-images.json`，包含延迟导入及托管绑定标记；未被托管实现覆盖的导入不等于缺失，也不代表其原生实现可以正常运行。

已实现按会话分配的 USER CSR 共享区、LTSC AMD64 的 0x240 连接数据、登录进程登记和 UserpLogon。USER32 的 PEB 访问按已验证的映像哈希重定向到进程私有块，GDI 初始化连接现有虚拟合成器。RPC 命名管道使用运行时独立的宿主名称。

来宾 Windows 原生登录链路仍缺少完整的 LSM/LSA policy RPC 服务面和来宾 XAML/DirectComposition 呈现。未知 CSR API 会返回失败并记录日志。连接数据布局只支持已核对的 LTSC USER32。托管 SAMLIB 和 LSA 登录入口共用来宾 SAM，管理员可以从会话窗口创建普通账户。启停、改密和分组通过来宾账户管理 API 写入 SAM 覆盖层。

诊断文件在应用 LocalState 的 `app.jsonl` 和 `runtime.jsonl`；重新打开日志时，上一次内容保留为 `.previous`。日志记录宿主 PID、托管线程 ID、事件序号、启动配置、DLL/TLS 初始化开始与结束、模块 RVA 和耗时；库/进程 API 记录进入与返回。托管未处理异常及启动失败会追加进程、线程、活动调用和模块映射快照。原生崩溃时，最后一条没有对应 completed/leave 的记录可帮助确定故障边界，完整原因仍需结合转储。`artifacts/boot-loop/trace.cjs` 可按 pid/seq/kind/关键字流式查看 jsonl。

`StopWithBugCheck` 写完运行时快照后，宿主记录退出原因，完成会话清理并自动退出，退出码为 1。

若离线安装的 config 目录不可读，可由管理员运行 `scripts/grant-windows-root-read.ps1 -Root <OSRoot> -ReaderSid <运行身份SID>`；此脚本仅授予 config 目录及五个系统 hive 的读取权限。

`VirtualWindowsSystem` 使用托管 ImaginedProcess 启动以下组件，不依赖这些组件的真实 PE 文件：

```text
smss（系统根进程）
├─ smss（Session 0 初始化，随后退出）
│  ├─ csrss
│  └─ wininit → services、lsass、lsm
└─ smss（每个交互会话初始化，随后退出）
   ├─ csrss
   └─ winlogon → dwm、LogonUI
                 └─ userinit → explorer
```

启动后由真实 `LogonUI.exe` 在 `WinSta0\Winlogon` 上创建登录界面；登录成功后切换到用户桌面并启动 Shell。`LsaPolicyApis`/`LsaLookupApis` 提供运行时账户、内置组和会话虚拟账户（`Window Manager\DWM-n`、`Font Driver Host\UMFD-n`）的本地策略/名称解析。

`VirtualWindowsSession.xaml` 是独立 Window，提供桌面合成、程序启动、新建/切换会话、锁定、解锁、注销和停止运行时。关闭桌面窗口后，可从主窗口的“窗口桌面”重新打开；关闭主窗口会停止所有组件。安装模式从来宾 Windows 镜像启动 conhost.exe。登录控制台在 Winlogon 桌面接入来宾 conhost，已登录桌面的“启动系统控制台”入口启动来宾 cmd.exe。两个控制台窗口均通过 DwmCompositor 的来宾窗口链路呈现。

每个交互会话拥有 `WinSta0\Default`、`Winlogon`、`Disconnect` 桌面；登录和锁定使用 Winlogon 桌面，用户程序使用 Default 桌面。Session 0 的服务组件使用非交互窗口站。

桌面操作调用已注册的 USER32 VirtualAPI；`imagined.session.dll` 提供 CSRSS 初始化入口。登录请求通过会话命令宿主串行执行，并由 `runtime.Security.Logon` 校验密码、账户是否存在和是否启用。解锁要求认证结果的 SID 与当前登录用户一致。管理员登录后，可从工具栏创建普通用户。系统组件使用 SYSTEM，userinit、explorer 和用户子进程使用登录用户令牌；用户名和配置目录由令牌初始化。

普通桌面和窗口站仅授权 SYSTEM 与当前登录用户，Winlogon 和 Disconnect 桌面仅授权 SYSTEM。锁定时，用户进程不能切走安全桌面。用户程序启动、锁定和注销通过同一会话队列串行处理；未登录或已锁定时不能从宿主启动用户程序。注销结束用户进程后清除会话令牌和用户桌面授权。存储方式详见 [用户和权限](../../../docs/SECURITY.md)。

Explorer/DWM 意外退出会尝试重启；SMSS、CSRSS、Wininit 等关键组件意外退出会触发运行时 BugCheck。启动阶段、状态切换和异常通过运行时 `TraceLog` 记录。

流程参考：[Windows 启动进程](https://techcommunity.microsoft.com/blog/askperf/ws2008-startup-processes-and-delayed-automatic-start/372692)、[Winlogon 初始化](https://learn.microsoft.com/en-us/windows/win32/secauthn/initializing-winlogon)。

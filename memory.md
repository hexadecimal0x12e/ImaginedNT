# 项目约定

- round-85/86 核心根因已修：源 RPCRT4 0xF288 查询对象目录安全描述符，再 RtlNewSecurityObjectEx 合并父 ACL 与 BA20 构造的 AN-only 子 ACL。虚拟 RPC Control 的 ACE 没有继承位，NtQuerySecurityObject 又总返回 AceFlags.None，导致合并只剩 AN。AccessRule 新增 Flags、跳过 INHERIT_ONLY 的自身访问检查，RPC Control ACE 设 OI|CI，查询返回真实 Flags，SetSecurity/ALPC descriptor 读取保存 Flags。round-86 已真实连接 lsapolicylookup、接受连接、完成第一个请求/回复。
- round-86 下一阻点为发送属性 allocated=0x7E000000、含未支持的 ValidAttributes；已加 Valid 位及属性数据日志，下一轮87核对后补转换。接收时预留 FA000000 不等于有效传入；AlpcMessageApis 目前向内核请求 CONTEXT 属性，把上下文复制回完整 guest header 的正确偏移。Source/host AlpcGetHeaderSize 静态核对一致（SECURITY24/VIEW32/CONTEXT32/HANDLE24/TOKEN24/DIRECT8/WORK8）。其他属性尚待完整转换，不能称整个 ALPC 完成。
- 已下载源 ntkrnlmp.pdb（CA8E2F01B822EDE6357898BFBF8629971）到 artifacts/symbols，用 cdb -z 源 ntoskrnl.exe + -cf 可读取源内核符号及反汇编。源 AlpcpCheckConnectionSecurity 是 MAXIMUM_ALLOWED 后检查映射 PORT_CONNECT；RequiredServerSid 严格比较 primary token User SID，并拒绝 AppContainer；因此已撤销此前按 token groups 匹配的扩展。内核证据 kernel-security.txt。

- round-84：ALPC listener 创建身份为 SYSTEM；源 RPC 属性为 72 字节 `000008020C000000000000000101000000100000000000000000000000000000FFFFFFFF00000000FFFFFFFF00000000FFFFFFFF00000000FFFFFFFF00000000FD0F000000000000`（Flags 0x02080000，QoS Anonymous、动态跟踪、EffectiveOnly）。相同属性 Native probe 仍对 AN-only requirements 返回 C00002A0，不能把 QoS 等同于匿名服务端身份。LSASS 没有 NtSetInformationThread 的执行日志。宿主 LsaLookupOpenLocalPolicy 对照本身成功，cdb 捕获的宿主 Win11 RPCRT4 默认 SD 自相对、5 ACE；探针 !sd 无符号失败后改原始字节采集。Native probes 位于 alpc-probe/Rpc.cs、LsaLookup.cs、capture-lsa.cdb。

- round-80/81/83：宿主退出码 1，来宾仍未完成启动。round-82 被诊断读取脚本占用 runtime.jsonl 导致轮转失败，未进入来宾，不计验证。后续启动前必须结束旧文件读取，使用固定大小快照，避免占用文件阻止 File.Move。
- SCM 精确退出检查点：services.exe RVA 0xA0328 = 0x47；失败分支为 main RVA 0x2C6B9 调 0x2D75C，后者调用 0x2E26C -> sechost!LsaLookupOpenLocalPolicy（延迟 IAT 0xA7088），然后本应 LsaLookupGetDomainInfo(class5/12)。因此 LSA lookup 连接是该初始化步骤的实际失败，不只是清理日志。临时 TraceTermination 记录检查点用于诊断，布局仅对应当前源映像。
- Native ALPC 对照实验：artifacts/boot-loop/alpc-probe，AN-only requirements 对当前宿主用户返回 C00002A0，用户/Everyone PORT_CONNECT 返回成功，只有 READ_CONTROL 返回 C00002A0；将 QoS 设 Anonymous 仍不匹配。来宾 RPC 默认描述符由源 RPCRT4 RVA 0xBA20 显式构造 AN-only（并非解析错误），0x114150 保存该描述符。来宾连接 flags=0x20000，连接消息/长度为0，incoming attributes Allocated=0。宿主 LsaLookupOpenLocalPolicy 调用成功，但捕获到的宿主 Win11 RPC 默认 SD 含5 ACE，不能直接套给源 Win10。不能通过增加匿名组或忽略服务端身份检查伪造连接。

- round-77：BugCheck 时刷新应用日志后以退出码 1 直接退出，避开关闭 WinUI 窗口时 CoreMessagingXP 的 0xC000027B FailFast。`dotnet run -p:WinAppRunDevTools=off` 验证退出码 1、无新转储。真实登录仍未完成：`lsapolicylookup` 的 NtAlpcConnectPortEx 所需服务端 DACL 仅允许 S-1-5-7，虚拟 LSASS 为 S-1-5-18，返回 0xC00002A0；随后 60 秒内无 LSMApi 端点。不能伪造连接成功。round-76 转储分析在 `artifacts/boot-loop/round-76/cdb.txt`。
- round-78：`collect.cjs` 归档 round-77 日志；追踪发现 services.exe 在启动约 10 秒后主动调用 `TerminateProcess(自身, 0)`，先于 LSMApi 超时。其退出前 scesrv.dll 已执行初始化、随后调用 `ScesrvTerminateServer`；临时注册表缺失日志显示 `HardwareConfig\Current`、SeCEdit 的 PolicyDebugLevel/PolicyLogSize/Notifications 等缺失，尚未证实哪个导致退出，已撤销高频临时日志。`OSRoot\Windows\ServiceState` 连 `icacls` 也报告 Access is denied，来宾 FindFirstFileW 同样被拒绝。round-78 无本应用新转储，退出码 1。
- round-79：经用户授权，UAC 提权后对 `OSRoot\Windows\ServiceState` 及其子项取管理员所有权，给当前用户加 RX ACL；7 个目标成功、0 失败。来宾 FindFirstFileW 现成功创建 FileSearch，但 services.exe 仍调用 lsapolicylookup 时收到 STATUS_SERVER_SID_MISMATCH，仍无 LSMApi，60 秒后 BugCheck，宿主退出码 1、无新转储。权限问题不是唯一根因。UAC 脚本及结果在 `artifacts/boot-loop/grant-servicestate-read*`。

- round-69–73：原生异常边界只对已登记的来宾映像捕获访问违例；宿主/JIT 地址不在该路径内。映像加载/回滚/退出维护范围表，主 EXE 退出也撤销。原生线程池的缓存 PEB 读取（已校验 ntdll RVA 0x52B4B）改到私有 PEB，TppWorkerpList +0x390 自环，正常 worker 退出解除自身栈节点，避免宿主线程池访问失效栈。
- round-69/70 的宿主退出异常涉及 RPCRT4 消费来宾 TEB.ReservedForNtRpc (+0x1698)。InvokeGuest 与 IAT/系统调用托管边界切换 RPC 线程状态，最后恢复宿主；round-71/72 退出码 1、无新致命转储。round-73 等待 LSMApi 60 秒后仍失败，关闭产生 CoreMessaging 0xC000027B（分析提示 HRESULT 0x800705B4）；尚未修完。
- NtPrivilegeCheck 按真实启用权限与 PRIVILEGE_SET 标志检查并回写 USED_FOR_ACCESS；SYSTEM 按标准账户补全已有和默认禁用的权限。SCM 已越过 RtlNewSecurityObject；\DriverStores 为虚拟驱动存储目录，NtQueryDirectoryObject 枚举真实虚拟对象。SCM 后续连接 lsapolicylookup 被 required server DACL 拒绝，round-74 加细化拒绝规则日志验证。LSASS 事件就绪后，启动器还等待真实 LSMApi 端点，不能伪造端点就绪。

- 2026-11-15 继续修复（round-53 起）：CMApi 设备句柄和明确失败的 IOCTL 路由；源 NLS locale.nls 的独立只读映射、默认/安装语言；GetSystemWindowsDirectoryW、控制台代码页和每进程控制台处理器登记。LPC 端口按运行时 GUID 隔离；SRM/LSA 的双向连接、共享回调区及关闭状态已实现，未知 SRM 命令仍返回失败，未实现完整审计/登录协议。
- 关键修复：延迟导入在首次调用前初始化已映射但尚未执行 DllMain 的依赖 DLL，解决 ncrypt 调 NTASN1 #5 的空全局表崩溃。ExitThread 不再因为退出的是主线程就关闭整个原生进程；进程在最后一个托管来宾线程退出后发出退出通知，Run 等待进程退出事件，显式 ExitProcess 仍终止全部线程。round-64 已出现 Windows security services ready，LSASS 主线程退出后进程仍存活。
- SCM 的 NtDuplicateToken 权限应按原令牌 DACL 检查新请求，不能要求新权限是旧句柄 GrantedAccess 的子集；已补 NtAdjustPrivilegesToken 及 ThreadImpersonationToken 设置。状态 NOT_ALL_ASSIGNED=0x106、SOME_NOT_MAPPED=0x107。round-66 尚有 fontdrvhost 原生崩溃；NtGdiExtEscape 的失败值应为 0，不能返回 STATUS_NOT_IMPLEMENTED 被误解为成功结果（round-67 正在验证）。
- 新转储：round-61 kernelbase 的未初始化控制台临界区导致宿主 ntdll 写 0x24，已用进程内控制台处理器登记隔离；round-62 NTASN1+0x3B67 读取空全局表（延迟导入初始化）；round-66 fontdrvhost 读取 0x39C。保存在指定 CrashDumps，cdb 分析在对应轮次。另有未关联本轮日志的 PID 34720 / 0xC000027B WER 转储，不能直接当成当前模块根因。
- 从 round-59 使用 dotnet run -p:WinAppRunDevTools=off，避免 DevTools 注入干扰。cdb 必须自动继续预期异常（包含严格句柄检查的 0xC0000008）；若在控制台 EOF 前停住，会由调试器退出造成 STATUS_DEBUGGER_INACTIVE (0xC0000354)，不能当成来宾自身崩溃。捕获 first chance 时需结合最终退出状态判断，不能把 Windows CFG 的受处理 first chance 自动当成致命错误。

- 2026-11-15 CSR/USER32 轮次：`artifacts/boot-loop/round-31` 起。已补按会话 USER shared section、0x240 USERCONNECT/0x238 SHAREDINFO、server 3、UserpLogon (0x30402)、登录进程及窗口站用户登记；USER32 初始化已通过。仅支持 SHA-256 为 A1331A9B4C8CCA6CCDDA97EFA7B57FE249CB1753B0EE9C212A41856866C21B23 的 USER32，PEB 访问改到进程私有低地址块；该补丁必须在导出断点安装前应用。
- 本轮原生转储：round-33 的 0x62C 读取来自 GetUserDefaultLCID 的未初始化 NLS 缓存；round-40 的 0xC000071C 来自来宾 worker 留下的 TEB.ThreadPoolData (AMD64 +0x1778)，已在 NativeWorkerFactory 返回宿主前恢复原值。round-47/49 的 0x24 访问来自临界区混用及未初始化的 RtlpEnvironmentLock；Rtl 临界区操作桥接宿主，同一已校验 ntdll 的环境锁 RVA 0x16A0E0 由加载器初始化。SpinCount 入口须调用同名宿主函数，不能把旧入口的高位标志直接传给 Ex。
- 已补 NT 注册表打开、值查询、键查询/枚举及无数据缓冲区的异步变更事件；事件在修改成功或键句柄关闭后完成。RPC 命名管道按运行时 GUID 隔离名称，支持 NT 创建/打开、基础读写、完成端口关联及部分 FSCTL；APC、客户端 Win32 ReadFile/WriteFile 及完整管道协议仍未覆盖。完成包等待进程/线程时使用虚拟退出事件，不能把它当作宿主进程句柄。
- GetModuleFileName 应返回来宾盘符路径；GetSystemDirectoryW/GetWindowsDirectoryW 的参数顺序是 buffer、size。NLS 默认区域从来宾 hive 读取，CompareStringOrdinal 使用宿主无状态比较。NTSTATUS 转 Win32 错误码不能取低 16 位，否则 BufferTooSmall 被错转成 35，RPC 不重试。
- round-50、51、52 已无新原生转储，但仍有来宾 BugCheck，未完成真实登录。后续阻点为 services/cfgmgr32 打开 `\Device\DeviceApi\CMApi` 失败、NtCreateUserProcess 未实现，以及 Winlogon 的 NtAlpcConnectPortEx/RPC 0x6BA。保留这些明确失败，不能以伪造成功跳过设备、LSASS 或登录协议。转储清单及诊断见 `artifacts/boot-loop/csr-user32-diagnosis.md`。

- 应用宿主使用 `AppRuntime.Log`，来宾运行时使用 `ImaginedRuntime.Trace`（`TraceLog`）。记录启动、状态变化、失败；避免逐帧、逐像素日志。
- 诊断文件为应用 LocalState 的 app.jsonl、runtime.jsonl，重新打开时保留同名 .previous。初始化日志带 begin/completed/failed、模块 RVA、耗时；托管异常会附进程/线程/模块快照。原生致命崩溃仍需转储。
- 注册 API 时同时检查名字重复及真实 PE 的同 RVA 导出别名；同地址别名必须绑定同一托管方法。LTSC 的 RtlCopyMemory/memcpy/RtlMoveMemory/memmove、ExitProcess/FatalExit 分别共用入口。
- 转储分析按用户要求直接使用 cdb，不使用 WinDbg MCP。LTSC 的 RtlRandomEx 初始化依赖 NtQueryInformationProcess(ProcessCookie=36)；缺失时会进入 RtlRaiseStatus 递归，最后可能在托管 memset 处栈溢出。
- 用户已授权持续修改、运行、收集转储并诊断。启动方式是在 `src\ImaginedNT.FullTrustApp` 中执行无参数 `dotnet run`；调试终端若缺失 PROCESSOR_ARCHITECTURE，先在当前 shell 设置为 AMD64。
- UCRT 初始化会调用 LoadLibraryExW(LOAD_LIBRARY_SEARCH_SYSTEM32)。必须交给虚拟加载器；执行来宾 ntdll 的 LdrLoadDll 会访问未初始化的加载器链表，造成 0x98 空指针读取并可能触发 CLR 致命退出。
- 宿主 Task.Run 中的映像加载不属于来宾线程；进程清理必须等待 _moduleGate，禁止加载/导出修补与映像释放并发。创建和启动线程与清理请求共用生命周期锁，防止清理后重新启动。
- UCRT 的环境初始化依赖 GetACP/WideCharToMultiByte。来宾 NLS 表尚未初始化时使用宿主无状态字符转换，默认 ACP/OEMCP 来自 OSRoot 的 `SYSTEM\CurrentControlSet\Control\Nls\CodePage`。
- UCRT 后续还依赖 GetStringTypeW、LCMapStringEx；也要桥接到已初始化的宿主 NLS。GetComputerNameEx 从来宾安装注册表查询。
- 安装模式强制接管主映像及 DLL 的 syscall/int 2Eh，未实现调用返回 NTSTATUS。原生异常分派与展开使用直接跳转到宿主 SEH 的入口，不能经过托管回调。
- cdb 附加时必须把来宾 INT3 交还 VEH（`sxe -c "gn" bpe`）。异常自动捕获命令中的转储路径使用正斜杠，避免引号内的反斜杠被 cdb 当作转义。
- 此份 ntdll 的线程池 NUMA 计数位于 RVA 0x16B210，由虚拟加载器补上；内部布局必须通过完整文件 SHA-256 校验，不可套用到其他构建。
- 原生 worker factory 的入口必须先进入托管包装，登记来宾线程并设置退出跳板；禁止让内核直接启动来宾函数。进程退出时先关闭 factory，唤醒等待线程，再释放映像。
- 0xC0000374 转储显示共享宿主堆记录不能用于退出时批量 HeapFree：原生组件可能绕过钩子释放或接管这些块。共享分配退出时仅撤销记账；来宾私有堆仍由 GuestHeap 销毁。
- FullTrustApp 在 StopWithBugCheck 的 BugChecked 通知后刷新日志、关闭窗口并以退出码 1 自动退出。其他错误不触发这条退出路径。
- 程序化 Window.Close 不走完整的 AppWindow.Closing 路径；自动退出应调用 MainWindow.CloseHostAsync，同时关闭桌面窗口。round-21 已用无参数 dotnet run 验证退出码 1、日志完整、无新原生转储。
- 旧 0x400 根因是 wininit!0x29C14 的 SetPriorityClass/SetThreadPriority 缺失；随后出现的 ALPC Connect 属于错误处理流程，不能据此判断启动根因。已补进程/线程逻辑优先级及查询，再补 NtAllocateLocallyUniqueId，启动已进入 RPC 服务端注册。
- 已实现来宾 ALPC 端点创建、完成端口关联、基本/会话查询及断开。宿主端点名使用运行时 GUID 和来宾名称哈希，保存在 Runtime.AlpcPorts；关闭最后一个来宾句柄移除名称，进程退出先断开端口。连接和消息收发仍待实现。
- WNF 注册及 ACL 来自源 SYSTEM Control\\Notifications 和 SOFTWARE Notifications/VolatileNotifications。支持非持久状态查询、更新、通知事件、订阅、退订及投递确认；未实现临时名称创建、持久数据及显式跨 scope 查询。round-28 已通过订阅掩码 0x11，进入 wininitext 的延迟加载。
- 宿主内核临时 WNF 实验确认：订阅掩码 0x11 有效、初始 stamp=0 无通知，更新后投递 mask=1；空投递返回 0x8000001A。该实验用独立 PowerShell 进程创建临时状态并删除。
- 最新堆损坏转储为 ImaginedNT.FullTrustApp.exe_1a2c_2026-11-14_23-41-21-672_1338.dmp，cdb 栈指向旧 FreeHostAllocations。
- round-28 转储 ImaginedNT.FullTrustApp.exe_5244_2026-11-15_00-25-42-716_9754.dmp：wininitext/USER32 初始化失败后加载事务回滚，但 msvcrt 的 atexit/FLS 回调还指向已释放映像。CRT 和 FLS 注册保存 PeMappedImage 身份，执行前核对同一实例，避免地址复用后执行旧回调。随后 WER 转储 ImaginedNT.FullTrustApp.exe.20188.dmp 的 cdb 栈也确认 RunExitCallbacks 调入已释放地址后 CLR FailFast。round-29、round-30 连续两轮日志确认两种失效回调被丢弃，无新原生转储，BugCheck 后宿主自动退出码 1；诊断归档于 artifacts/boot-loop 对应目录。
- 当前 Windows 启动阻点是 USER32 的 CsrClientConnectToServer(server=3, dataLength=0x240) 返回 STATUS_NOT_SUPPORTED，导致 wininitext 延迟导入失败、wininit 退出 0xC0000139。后续 RPC 0x6BA 和 WER 输出属于错误处理，不是该轮启动根因。CRT 退出清理前记录退出码，CSR 连接失败记录 server/dataLength/caller。
- FullTrustApp 的 Windows 源：`D:\code\playground\ImaginedNT\OSRoot`，Windows 10 LTSC 2021，安装版本 10.0.19041.1288；各组件文件修订号可能不同。
- 安装模式通过 `RuntimeOptions.WindowsInstallationRoot` 启用；注册表修改写入独立的 `RegistryOverlayRoot`，不覆盖源 hive。
- 真实登录尚未完成。后续重点：来宾 PEB/TEB、CSR shared section、LPC/ALPC、LSASS/RPC、Winlogon 与凭据提供程序协议。不要把成功加载映像或托管占位进程当作登录成功。

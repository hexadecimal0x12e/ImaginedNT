# ImaginedNT UWP

应用启动后进入虚拟 Windows 会话。首次使用时，从「运行时管理」打开「沙盒设置」，为 C: 选择含 NTFS 卷的独立 VHDX 镜像，再从「窗口桌面」的电源菜单启动会话。C: 优先挂载包含 `Windows\System32\winlogon.exe` 的 NTFS 卷。其他驱动器挂载 VHDX 镜像中的第一个 NTFS 卷。

镜像本身由文件选择器授权，应用重启后会尝试恢复挂载。LTRData.DiscUtils 直接读写镜像内的来宾文件。镜像需要可写，来宾写入会更新原镜像。真实 Windows 启动仍取决于运行时支持的 Windows 构建和 x64 执行环境。

虚拟桌面和运行时管理页共用同一个会话。虚拟桌面中的「运行程序」接受来宾路径，例如 `C:\Windows\System32\cmd.exe`。

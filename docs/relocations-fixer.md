# ImaginedNT.RelocationsFixer

`src/ImaginedNT.RelocationsFixer` 是独立修复库，`tools/ImaginedNT.RelocationsFixer.Cli` 是诊断入口。加载器遇到没有可用重定位表的 EXE/DLL 时，会先在内存中的文件副本上补表，重新解析后按常规流程映射、重定位、修补导入并设置节保护。原始文件不变；修复失败会记录错误并终止加载。已有可用重定位表的映像直接使用常规流程。

```powershell
$cli = 'tools/ImaginedNT.RelocationsFixer.Cli'
dotnet run --project $cli -- scan app.exe --verbose --json scan.json
dotnet run --project $cli -- repair app.exe --output app.fixed.exe --json repair.json --log repair.log
dotnet run --project $cli -- verify app.fixed.exe --base 0x200000000 --json verify.json
dotnet run --project src/ImaginedNT.Host -- run app.fixed.exe --base 0x200000000
```

`--base`、`--include`、`--exclude` 均按十六进制读取。输入、输出、报告及日志路径必须不同，输出文件必须尚不存在。`scan` 未找到候选时返回 2，成功返回 0，错误返回 1。

扫描覆盖 x86/x64 指令中的立即数、非 RIP/EIP 相对位移、非执行节中的指针大小数据、TLS 目录及回调 VA。默认扫描对齐的数据指针，跳过 `.rsrc`、`.reloc`；`--unaligned` 扫描非对齐数据，`--no-data` 禁用通用数据扫描。FS/GS 位移及相对分支不会作为绝对地址恢复。

JSON 列出每个候选的 RVA、文件偏移、类型、原值、所属节、来源及指令。数据指针和指令中的地址形整数均可能误判。可重复使用 `--exclude 0x1234` 排除字段，`--include 0x5678` 补充已确认的指针字段。RVA 指向需要修改的字段本身。手动补充按映像指针宽度处理，排除优先。重叠候选必须先手动消歧。

修复按 4 KiB 页面生成 HIGHLOW/DIR64 块，写入新 `.reloc` 节，更新目录、节计数、映像大小、初始化数据大小、DYNAMIC_BASE、RELOCS_STRIPPED 和校验和，并通过现有 `PeImage.Parse` 回读。原始节数据及 overlay 保留；修改会使原 Authenticode 签名失效，因此清除证书目录。已有重定位目录或没有空闲节头槽位时拒绝修复。

静态扫描无法保证恢复所有重定位：压缩/加壳、混合代码和数据、重叠指令、拆分地址、运行时生成地址及相同数值的普通整数需要额外分析。AMD64 中的 32 位绝对地址还受截断或符号扩展限制，补表不能扩大操作数字段。`verify` 在字节副本上检查已恢复条目的重定位算术、重叠和字段范围，不执行程序，也不能证明候选完整或语义正确。当前运行时仅执行 AMD64；PE32 可修复和诊断。

库调用：

```csharp
using ImaginedNT.RelocationsFixer;

var bytes = File.ReadAllBytes("app.exe");
var scan = RelocationsFixer.Scan(bytes);
var repaired = RelocationsFixer.Repair(bytes, new RelocationScanOptions
{
    ExcludeRvas = new uint[] { 0x1234 },
    IncludeRvas = new uint[] { 0x5678 }
});
var check = RelocationsFixer.VerifyRebase(repaired, 0x200000000);
File.WriteAllBytes("app.fixed.exe", repaired);
```

API 可接收项目的 `TraceLog`，记录扫描警告和修复摘要。格式依据：[Microsoft PE Format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format#the-reloc-section-image-only)。

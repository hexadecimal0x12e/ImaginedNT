using ImaginedNT.Core.Runtime;

[assembly: PartiallyImaginedNativeApi("kernel32", "GetLargePageMinimum", ApiCategory.Memory, "kernelbase!GetLargePageMinimum", PreferHost = true)]
[assembly: PartiallyImaginedNativeApi("ntdll", "RtlZeroMemory", ApiCategory.Memory, "kernel32!RtlZeroMemory", PreferHost = true)]
[assembly: PartiallyImaginedNativeApi("ntdll", "RtlFillMemory", ApiCategory.Memory, "kernel32!RtlFillMemory", PreferHost = true)]
[assembly: PartiallyImaginedNativeApi("ntdll", "RtlCopyMemory", ApiCategory.Memory, "kernel32!RtlCopyMemory", PreferHost = true)]
[assembly: PartiallyImaginedNativeApi("ntdll", "RtlMoveMemory", ApiCategory.Memory, "kernel32!RtlMoveMemory", PreferHost = true)]
[assembly: PartiallyImaginedNativeApi("ntdll", "RtlCompareMemory", ApiCategory.Memory, PreferHost = true)]
[assembly: PartiallyImaginedNativeApi("ntdll", "memcpy", ApiCategory.Memory, PreferHost = true)]
[assembly: PartiallyImaginedNativeApi("ntdll", "memmove", ApiCategory.Memory, PreferHost = true)]
[assembly: PartiallyImaginedNativeApi("ntdll", "memset", ApiCategory.Memory, PreferHost = true)]

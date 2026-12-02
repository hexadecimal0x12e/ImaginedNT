using ImaginedNT.Core.Runtime;

[assembly: PartiallyImaginedNativeApi("kernel32", "PackageFullNameFromId", ApiCategory.Package, "kernelbase!PackageFullNameFromId", PreferHost = true)]
[assembly: PartiallyImaginedNativeApi("kernel32", "PackageFamilyNameFromId", ApiCategory.Package, "kernelbase!PackageFamilyNameFromId", PreferHost = true)]
[assembly: PartiallyImaginedNativeApi("kernel32", "PackageFamilyNameFromFullName", ApiCategory.Package, "kernelbase!PackageFamilyNameFromFullName", PreferHost = true)]
[assembly: PartiallyImaginedNativeApi("kernel32", "PackageNameAndPublisherIdFromFamilyName", ApiCategory.Package, "kernelbase!PackageNameAndPublisherIdFromFamilyName", PreferHost = true)]
[assembly: PartiallyImaginedNativeApi("kernel32", "FormatApplicationUserModelId", ApiCategory.Package, "kernelbase!FormatApplicationUserModelId", PreferHost = true)]
[assembly: PartiallyImaginedNativeApi("kernel32", "ParseApplicationUserModelId", ApiCategory.Package, "kernelbase!ParseApplicationUserModelId", PreferHost = true)]
[assembly: PartiallyImaginedNativeApi("kernelbase", "VerifyPackageFullName", ApiCategory.Package, "kernel32!VerifyPackageFullName", PreferHost = true)]
[assembly: PartiallyImaginedNativeApi("kernelbase", "VerifyPackageFamilyName", ApiCategory.Package, "kernel32!VerifyPackageFamilyName", PreferHost = true)]
[assembly: PartiallyImaginedNativeApi("kernelbase", "VerifyPackageId", ApiCategory.Package, "kernel32!VerifyPackageId", PreferHost = true)]
[assembly: PartiallyImaginedNativeApi("kernelbase", "VerifyApplicationUserModelId", ApiCategory.Package, "kernel32!VerifyApplicationUserModelId", PreferHost = true)]
[assembly: PartiallyImaginedNativeApi("kernelbase", "VerifyPackageRelativeApplicationId", ApiCategory.Package, "kernel32!VerifyPackageRelativeApplicationId", PreferHost = true)]

namespace ImaginedNT.Core.Runtime;

public sealed class ImageImportException : Exception
{
    public string ModuleName { get; }
    public string EntryPoint { get; }
    public bool MissingModule { get; }

    public ImageImportException(string moduleName, string entryPoint, bool missingModule, string message)
        : base(message)
    {
        ModuleName = moduleName;
        EntryPoint = entryPoint;
        MissingModule = missingModule;
    }
}

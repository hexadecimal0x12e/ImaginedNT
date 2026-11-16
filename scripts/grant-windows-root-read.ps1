param(
    [Parameter(Mandatory)][string]$Root,
    [Parameter(Mandatory)][string]$ReaderSid,
    [string]$ResultPath
)

$ErrorActionPreference = 'Stop'
try {
    $config = Join-Path ([IO.Path]::GetFullPath($Root)) 'Windows\System32\config'
    $identity = [Security.Principal.SecurityIdentifier]::new($ReaderSid)
    $acl = Get-Acl -LiteralPath $config
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($identity, 'ReadAndExecute', 'Allow'))
    Set-Acl -LiteralPath $config -AclObject $acl
    foreach ($name in 'SYSTEM', 'SOFTWARE', 'SAM', 'SECURITY', 'DEFAULT') {
        $path = Join-Path $config $name
        $acl = Get-Acl -LiteralPath $path
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($identity, 'Read', 'Allow'))
        Set-Acl -LiteralPath $path -AclObject $acl
    }
    if ($ResultPath) { [IO.File]::WriteAllText($ResultPath, 'OK') }
}
catch {
    if ($ResultPath) { [IO.File]::WriteAllText($ResultPath, $_.Exception.Message) }
    throw
}

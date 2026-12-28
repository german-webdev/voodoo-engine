# Run in a new Windows PowerShell process. Only this user's installation is affected.
param([switch]$Uninstall)
$ErrorActionPreference = 'Stop'
$env:PSModulePath = "$PSHOME\Modules;$env:PSModulePath"

function Get-VoodooDigest([string]$Path) {
    $stream = [IO.File]::OpenRead($Path)
    $algorithm = [Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($algorithm.ComputeHash($stream)).Replace('-', '') }
    finally { $stream.Dispose(); $algorithm.Dispose() }
}

function Set-VoodooFile([string]$From, [string]$To) {
    if ([IO.File]::Exists($To)) {
        $backup = "$To.$([Guid]::NewGuid()).old"
        [IO.File]::Replace($From, $To, $backup)
        Remove-Item -LiteralPath $backup
    } else {
        [IO.File]::Move($From, $To)
    }
}

function Save-VoodooReceipt($State) {
    $tmp = "$receipt.$([Guid]::NewGuid()).new"
    [IO.File]::WriteAllText($tmp, ($State | ConvertTo-Json))
    Set-VoodooFile $tmp $receipt
}

$root = Join-Path $env:LOCALAPPDATA 'VoodooEngine'
$exe = Join-Path $root 'voodoo.exe'
$receipt = Join-Path $root 'install.json'
$key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true)
$raw = $key.GetValue('Path', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
$kind = if ($null -eq $raw) { [Microsoft.Win32.RegistryValueKind]::ExpandString } else { $key.GetValueKind('Path') }
$entries = if ($null -ne $raw) { $raw.Split(';') }
$owns = Test-Path -LiteralPath $receipt -PathType Leaf
if ($root.Contains(';')) { throw 'Unsupported installation directory' }
foreach ($path in @($root, $exe, $receipt)) {
    if ((Test-Path -LiteralPath $path) -and ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Unexpected link in installation'
    }
}
if ($owns) {
    $old = Get-Content -LiteralPath $receipt -Raw | ConvertFrom-Json
    $current = if ([IO.File]::Exists($exe)) { Get-VoodooDigest $exe }
    if ($old.program -ne 'voodoo' -or ($current -and $current -ne $old.hash -and $current -ne $old.previous)) {
        throw 'Installed command changed. Resolve manually.'
    }
}
if ($Uninstall) {
    if (!$owns) { throw 'No installation receipt' }
    if ($old.added -and ($entries -contains $root)) {
        $rest = [string[]]@($entries | Where-Object { $_ -ne $root })
        if ($rest.Count -eq 0 -and $old.absent) { $key.DeleteValue('Path') }
        else { $key.SetValue('Path', ($rest -join ';'), $kind) }
    }
    if ($current) { Remove-Item -LiteralPath $exe }
    Remove-Item -LiteralPath $receipt
    if (!(Get-ChildItem -LiteralPath $root -Force)) { [IO.Directory]::Delete($root) }
} else {
    $source = Join-Path $PSScriptRoot 'voodoo.exe'
    $hash = Get-VoodooDigest $source
    foreach ($existing in Get-Command voodoo -All -ErrorAction SilentlyContinue) {
        if (!$owns -or $existing.Source -ne $exe) { throw "Command conflict at $($existing.Source)" }
    }
    if (!$owns) {
        if (Test-Path -LiteralPath $root) { throw "Directory conflict at $root" }
        New-Item -ItemType Directory -Path $root | Out-Null
    }
    $added = $entries -notcontains $root
    $state = @{program='voodoo'; hash=$hash; added=($added -or $old.added); absent=($null -eq $raw -or $old.absent)}
    # Either binary is owned during an interrupted replacement. A retry resolves the receipt.
    if ($current) { $state['previous'] = $current }
    $staged = "$exe.$([Guid]::NewGuid()).new"
    [IO.File]::Copy($source, $staged, $false)
    if ((Get-VoodooDigest $staged) -ne $hash) { throw 'Copy verification failed' }
    Save-VoodooReceipt $state
    Set-VoodooFile $staged $exe
    $state.Remove('previous')
    Save-VoodooReceipt $state
    if ($added) {
        $next = if ($null -eq $raw) { $root } else { "$raw;$root" }
        $key.SetValue('Path', $next, $kind)
    }
}
$key.Dispose()
Add-Type -Namespace Voodoo -Name EnvironmentNotice -MemberDefinition @"
[System.Runtime.InteropServices.DllImport("user32.dll", CharSet=System.Runtime.InteropServices.CharSet.Unicode)]
public static extern IntPtr SendMessageTimeout(IntPtr w,uint m,UIntPtr p,string s,uint flags,uint timeout,out UIntPtr result);
"@
$result = [UIntPtr]::Zero
[void][Voodoo.EnvironmentNotice]::SendMessageTimeout([IntPtr]0xffff,0x1a,[UIntPtr]::Zero,'Environment',2,1000,[ref]$result)

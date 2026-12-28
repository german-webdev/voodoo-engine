# Run in a new Windows PowerShell process. Only this user's installation is affected.
param([switch]$Uninstall)
$ErrorActionPreference = 'Stop'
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
    if ($old.program -ne 'voodoo' -or (Get-FileHash -LiteralPath $exe).Hash -ne $old.hash) {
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
    Remove-Item -LiteralPath $exe
    Remove-Item -LiteralPath $receipt
    if (!(Get-ChildItem -LiteralPath $root -Force)) { [IO.Directory]::Delete($root) }
} else {
    $source = Join-Path $PSScriptRoot 'voodoo.exe'
    $hash = (Get-FileHash -LiteralPath $source).Hash
    foreach ($existing in Get-Command voodoo -All -ErrorAction SilentlyContinue) {
        if (!$owns -or $existing.Source -ne $exe) { throw "Command conflict at $($existing.Source)" }
    }
    if (!$owns) {
        if (Test-Path -LiteralPath $root) { throw "Directory conflict at $root" }
        New-Item -ItemType Directory -Path $root | Out-Null
    }
    $added = $entries -notcontains $root
    [IO.File]::Copy($source, $exe, $owns)
    @{program='voodoo'; hash=$hash; added=($added -or $old.added); absent=($null -eq $raw -or $old.absent)} |
        ConvertTo-Json | Set-Content -LiteralPath $receipt -Encoding ASCII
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

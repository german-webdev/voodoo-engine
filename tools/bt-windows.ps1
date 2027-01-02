# Run on a Hyper-V host against a disposable, disconnected Windows desktop.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][Guid]$VMId,
    [Parameter(Mandatory)][PSCredential]$Credential,
    [Parameter(Mandatory)][string]$Kit,
    [Parameter(Mandatory)][ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$SHA256,
    [ValidateSet('v1', 'v2', 'hybrid')][string]$PerfKind,
    [ValidateSet('probe', 'base', 'early', 'late', 'long')][string]$PerfBatch
)
$ErrorActionPreference = 'Stop'
if ([bool]$PerfKind -ne [bool]$PerfBatch) { throw 'Supply both PERF-07 arguments' }
function Assert-DisconnectedGuest {
    $vm = Get-VM -Id $VMId
    if ($vm.State -ne 'Running' -or @(Get-VMNetworkAdapter -VM $vm).Count -ne 0) {
        throw 'Running VM without network adapters required'
    }
}
Assert-DisconnectedGuest
if ((Get-FileHash -LiteralPath $Kit).Hash -ne $SHA256) { throw 'Kit mismatch' }
$session = New-PSSession -VMId $VMId -Credential $Credential
try {
    $dir = Invoke-Command -Session $session -ScriptBlock {
        $ErrorActionPreference = 'Stop'
        $folder = 'C:\VE31-' + [Guid]::NewGuid().ToString('N')
        (New-Item -ItemType Directory -Path $folder).FullName
    }
    if ($dir -notmatch '^C:\\VE31-[a-f0-9]{32}$') { throw 'Unexpected guest directory' }
    Copy-Item -ToSession $session -LiteralPath $Kit -Destination "$dir\lab.zip"
    Assert-DisconnectedGuest
    Invoke-Command -Session $session -ArgumentList $dir,$SHA256,$PerfKind,$PerfBatch -ScriptBlock {
        param($dir, $digest, $kind, $batch)
        $ErrorActionPreference = 'Stop'
        $os = Get-CimInstance Win32_OperatingSystem
        $machine = Get-CimInstance Win32_ComputerSystem
        if ($machine.Model -ne 'Virtual Machine' -or $machine.Manufacturer -ne 'Microsoft Corporation' -or
            $os.ProductType -ne 1 -or $env:PROCESSOR_ARCHITECTURE -ne 'AMD64' -or
            (Get-Volume -DriveLetter C).FileSystem -ne 'NTFS') { throw 'Unexpected guest platform' }
        if (@(Get-NetAdapter -IncludeHidden | Where-Object Status -eq 'Up').Count -or
            @(Get-NetRoute -PolicyStore ActiveStore | Where-Object InterfaceIndex -ne 1).Count -or
            @(Get-NetIPAddress -InterfaceIndex 1 | Where-Object IPAddress -eq '127.0.0.1').Count -ne 1) {
            throw 'Loopback only required'
        }
        "Guest $($os.Caption) $($os.BuildNumber) AMD64 NTFS, loopback only"
        Set-Location -LiteralPath $dir
        if ((Get-FileHash -LiteralPath .\lab.zip).Hash -ne $digest) { throw 'Corrupt guest kit' }
        Expand-Archive -LiteralPath .\lab.zip -DestinationPath $dir
        "Owner SHA256 $((Get-FileHash -LiteralPath .\runtime\bt_trial.exe).Hash)"
        $env:TEMP = $env:TMP = $dir
        function Invoke-TrialPython([string]$name, [string]$arguments) {
            $process = Start-Process -FilePath "$dir\runtime\python.exe" -WindowStyle Hidden -Wait -PassThru `
                -ArgumentList "-I -S -B $arguments" -WorkingDirectory $dir `
                -RedirectStandardOutput "$dir\$name.out" -RedirectStandardError "$dir\$name.err"
            if ($process.ExitCode -ne 0) { throw "Failed $name" }
        }
        Invoke-TrialPython 'observer' 'lab/test_bt.py'
        Invoke-TrialPython 'strict' 'lab/test_bt_strict.py'
        $env:VE_BT_GUEST = 'isolated'
        if ($batch) {
            Invoke-TrialPython 'performance' "lab/bt_perf.py wheel runtime/bt_trial.exe $kind $batch"
            $report = Get-Content -LiteralPath .\performance.out
            $count = @{probe = 3; base = 44; early = 12; late = 12; long = 1}[$batch]
            $samples = @($report -cmatch "^B-A sample $kind $batch (torrent|magnet|return|cycles) -?[0-9]+ \{[a-z0-9_\x22,:]+\}$")
            if (@($report -match ' observed \d+ destinations$').Count -ne 4 -or
                $samples.Count -ne $count -or $report[-1] -cne "B-A complete $kind $batch $count") {
                throw 'Incomplete PERF-07 batch'
            }
            $samples
            $report[-1]
            return
        }
        $env:VE_BT_OUTAGE = '1'
        # Create a new fixed image inside this disposable guest only. Select
        # storage through that image object, never by drive letter or disk order.
        $image = Join-Path $dir 'scratch.vhd'
        if (Test-Path -LiteralPath $image) { throw 'Existing scratch disk' }
        $create = Join-Path $dir 'create.txt'
        ('create vdisk file="' + $image + '" maximum=160 type=fixed') |
            Set-Content -LiteralPath $create -Encoding Ascii
        & "$env:SystemRoot\System32\diskpart.exe" /s $create | Out-Null
        if ($LASTEXITCODE -or (Get-Item -LiteralPath $image).Length -ne (160MB + 512)) {
            throw 'Scratch creation failed'
        }
        try {
            $attached = Mount-DiskImage -ImagePath $image -PassThru
            $disk = @($attached | Get-Disk)
            if ($attached.ImagePath -ne $image -or $disk.Count -ne 1 -or
                $disk[0].IsBoot -or $disk[0].IsSystem -or $disk[0].PartitionStyle -ne 'RAW' -or
                $disk[0].Size -ne 160MB -or $disk[0].BusType -ne 'File Backed Virtual') {
                throw 'Unexpected scratch disk'
            }
            $partition = $disk[0] | Initialize-Disk -PartitionStyle MBR -PassThru |
                New-Partition -UseMaximumSize -AssignDriveLetter
            if ($partition.DiskNumber -ne $disk[0].Number -or $partition.DriveLetter -notmatch '^[D-Z]$') {
                throw 'Unexpected scratch partition'
            }
            $volume = $partition | Format-Volume -FileSystem NTFS -NewFileSystemLabel VE31 -Confirm:$false
            if ($volume.FileSystem -ne 'NTFS' -or $volume.DriveLetter -ne $partition.DriveLetter) {
                throw 'Scratch format failed'
            }
            $env:VE_BT_SCRATCH = (New-Item -ItemType Directory -Path "$($volume.DriveLetter):\ve-scratch").FullName
            Invoke-TrialPython 'admission' 'lab/bt_admission.py wheel runtime/bt_trial.exe runtime/bt_inspect.exe'
        } finally {
            if ((Get-DiskImage -ImagePath $image).Attached) { Dismount-DiskImage -ImagePath $image | Out-Null }
        }
        $report = Get-Content -LiteralPath .\admission.out
        if (@($report -match '^Consent lab 120 seconds passed$').Count -ne 1) {
            throw 'Incomplete consent trial'
        }
        foreach ($kind in 'v1', 'v2', 'hybrid') {
            foreach ($variant in 'clean', 'invalid') {
                if (@($report -ceq "Drain lab $kind $variant passed").Count -ne 1) {
                    throw 'Incomplete shutdown trial'
                }
                "Drain lab $kind $variant passed"
            }
            foreach ($variant in 'missing', 'build', 'path', 'collision') {
                if (@($report -ceq "Recovery lab $kind $variant passed").Count -ne 1) {
                    throw 'Incomplete recovery trial'
                }
                "Recovery lab $kind $variant passed"
            }
            $timer = @($report -cmatch "^Timer return $kind ms [0-9]+ [0-9]+$")
            if ($timer.Count -ne 1) { throw 'Incomplete timer return trial' }
            $timer[0]
            foreach ($variant in 'Outage', 'Pause', 'Disk', 'Timer', 'Share') {
                $outage = @($report -cmatch "^$variant lab $kind ms ([0-9]+ ){7}retries 4 passed$")
                if ($outage.Count -ne 1) { throw 'Incomplete outage trial' }
                $outage[0]
            }
            foreach ($case in 'unanswered', 'choked', 'empty') {
                $idle = @($report -cmatch "^Idle lab $kind $case 30[0-9]{3} passed$")
                if ($idle.Count -ne 1) { throw 'Incomplete idle peer trial' }
                $idle[0]
            }
            if (@($report -ceq "Tracker wait $kind passed").Count -ne 1) {
                throw 'Incomplete tracker wait trial'
            }
            if (@($report -ceq "Owner seed lab $kind restart passed").Count -ne 1) {
                throw 'Incomplete seed owner restart'
            }
            if (@($report -ceq "Policy lab $kind upload-pause passed").Count -ne 1) {
                throw 'Incomplete upload pause trial'
            }
            if (@($report -eq "Concurrent lab $kind passed").Count -ne 1) {
                throw 'Incomplete overlap trial'
            }
        }
        if (@($report -match '^Read-only lab .* passed$').Count -ne 16) {
            throw 'Incomplete read-only trial'
        }
        if (@($report -cmatch '^Owner seed lab .* passed$').Count -ne 5 -or
            @($report -ceq 'Owner seed lab hybrid resume-time passed').Count -ne 1 -or
            @($report -ceq 'Owner seed lab hybrid pause-change passed').Count -ne 1) {
            throw 'Incomplete seed owner trial'
        }
        if (@($report -cmatch '^Seed policy lab .* passed$').Count -ne 14) {
            throw 'Incomplete seed policy trial'
        }
        foreach ($mode in 'default', 'off', 'collision') {
            if (@($report -ceq "Seed policy lab api hybrid $mode passed").Count -ne 1) {
                throw 'Missing seed API control'
            }
        }
        foreach ($mode in 'default', 'off', 'manual', 'change', 'time', 'ratio', 'restart', 'restart-stop', 'first', 'last', 'satisfied') {
            if (@($report -ceq "Seed policy lab cli hybrid $mode passed").Count -ne 1) {
                throw 'Missing seed command trial'
            }
        }
        if (@($report -match '^Policy lab .* passed$').Count -ne 15) {
            throw 'Incomplete policy trial'
        }
        if (@($report -match '^verified discovery ').Count -ne 28) {
            throw 'Incomplete discovery trial'
        }
        if (@($report -match '^verified delayed selection$').Count -ne 7) {
            throw 'Incomplete magnet trial'
        }
        if (@($report -match '^verified 40 cases 37 offline workers$').Count -ne 2) {
            throw 'Incomplete source trial'
        }
        if (@($report -match ' observed \d+ destinations$').Count -ne 4 -or
            @($report -match 'complete \d+ blocks').Count -ne 40 -or
            @($report -match '^repeat \d complete \d+ blocks').Count -ne 10 -or
            @($report -match '^restart \d+ blocks').Count -ne 20 -or
            @($report -match ' refused$').Count -ne 17) { throw 'Incomplete trial' }
    }
    Assert-DisconnectedGuest
    if ($PerfBatch) { return }
    'Privacy lab passed 120 seconds of silence and 3 concurrent transfers'
    'Read-only lab passed 16 seed trials'
    'Owner seed lab passed 5 restarts'
    'Seed policy lab passed 3 API controls and 11 command trials'
    'Tracker wait passed 3 empty-list trials'
    'Policy lab passed 15 upload, PEX and private tracker trials'
    'Discovery lab passed 28 tracker, DHT, privacy and transport trials'
    'BT-02 lab passed 7 delayed selections after restart'
    'BT-01 lab passed 40 local and 40 HTTPS inputs'
    'BT-11 lab 4 controls, 40 initial transfers, 20 restarts, 17 refusals'
} finally {
    Remove-PSSession -Session $session
}

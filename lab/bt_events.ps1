# Run inside the disconnected guest after the ephemeral ETW session stops.
# Emit only the synthetic client's destination records and lifetime counts.
$ErrorActionPreference = 'Stop'
$root = [uint32]$env:VE_CLIENT
$owners = [Collections.Generic.HashSet[uint32]]::new()
$exits = [Collections.Generic.HashSet[uint32]]::new()
$attempts = [Collections.Generic.HashSet[string]]::new()
$sockets = @{}
$destinations = @{}
$blocked = [Collections.Generic.HashSet[string]]::new()
$traffic = [Collections.Generic.HashSet[string]]::new()
$process = 'Microsoft-Windows-Kernel-Process'
$network = 'Microsoft-Windows-Kernel-Network'
$afd = 'Microsoft-Windows-Winsock-AFD'
# Filter the ETL in the Windows event reader before materializing properties.
# Large transfers also produce many receive, wait and completion events.
$filter = '*[System[(EventID<=2 or EventID=10 or EventID=12 or EventID=15 or EventID=26 or EventID=28 or EventID=31 or EventID=42 or EventID=58 or EventID=1000 or EventID=1007 or EventID=1013 or (EventID>=1017 and EventID<=1027) or EventID=1037)]]'
Get-WinEvent -Path $env:VE_ETL -Oldest -FilterXPath $filter -ErrorAction Stop | ForEach-Object {
    $id = $_.Id
    $provider = $_.ProviderName
    if ($provider -eq $process -and $id -in 1,2) {
        $p = $_.Properties
        $child = [uint32]$p[0].Value
        if ($id -eq 1) {
            $parentIndex = if ($_.Version -ge 3) {3} else {2}
            $parent = [uint32]$p[$parentIndex].Value
            if ($child -eq $root -or $owners.Contains($parent)) {
                if (-not $owners.Add($child)) { throw 'PID reuse' }
            }
        } elseif ($owners.Contains($child)) {
            $exitIndex = if ($_.Version -ge 2) {4} else {3}
            if ($p[$exitIndex].Value -ne 0 -or -not $exits.Add($child)) { throw 'Client exit' }
        }
    } elseif ($provider -eq $network -and $id -in 10,12,15,26,28,31,42,58) {
        $p = $_.Properties
        if ($owners.Contains([uint32]$p[0].Value)) {
            if ($id -notin 10,12,42) { throw 'Unexpected IP activity' }
            [void]$traffic.Add("$id,$($p[2].Value),$($p[4].Value)")
        }
    } elseif ($provider -eq $afd -and $owners.Contains([uint32]$_.ProcessId)) {
        if ($id -in 1023,1024,1026,1027,1037) { throw 'Unexpected listener' }
        if ($id -in 1000,1007,1013,1017,1018,1020,1021) {
            $p = $_.Properties
            $socket = "$($_.ProcessId)/$($p[3].Value)"
            if ($id -eq 1000) {
                # Only the entry event carries the socket family, type and protocol.
                if ($p[0].Value -eq 0) {
                    $sockets[$socket] = [int]$p[6].Value
                    $destinations.Remove($socket)
                }
            } elseif ($id -in 1017,1020) {
                # STATUS_NETWORK_UNREACHABLE on a connect completion.
                if ($p[0].Value -eq 1 -and $p[4].Value -eq 3221226044) {
                    if (-not $destinations.ContainsKey($socket)) { throw 'Unmatched refusal' }
                    [void]$blocked.Add($destinations[$socket])
                }
            } else {
                if (-not $sockets.ContainsKey($socket)) { throw 'Missing socket creation' }
                $address = [BitConverter]::ToString([byte[]]$p[-1].Value).Replace('-', '')
                $target = "$id,$($sockets[$socket]),$address"
                [void]$attempts.Add($target)
                $destinations[$socket] = $target
                if ($id -in 1007,1013 -and $p[0].Value -eq 1 -and $p[7].Value -eq 3221226044) {
                    [void]$blocked.Add($target)
                }
            }
        }
    }
}
if (-not $owners.Contains($root) -or -not $owners.SetEquals($exits)) { throw 'Incomplete process trace' }
$result = @{
    refused = $blocked.Count
    children = $owners.Count - 1
    exits = $exits.Count
    attempts = @(foreach ($entry in $attempts) {
        $parts = $entry.Split(',')
        ,@([int]$parts[0], [int]$parts[1], $parts[2])
    })
    traffic = @(foreach ($entry in $traffic) {
        $parts = $entry.Split(',')
        ,@([int]$parts[0], [uint32]$parts[1], [uint16]$parts[2])
    })
}
$result | ConvertTo-Json -Depth 4 -Compress

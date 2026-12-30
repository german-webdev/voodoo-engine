# Run inside the disconnected guest after the ephemeral ETW session stops.
# Emit only the synthetic client's destination records and lifetime counts.
$ErrorActionPreference = 'Stop'
$root = [uint32]$env:VE_CLIENT
$owners = [Collections.Generic.HashSet[uint32]]::new()
$exits = [Collections.Generic.HashSet[uint32]]::new()
$attempts = [Collections.Generic.HashSet[string]]::new()
$sockets = @{}
$timedPort = [int]$env:VE_TIMED_PORT
$firstConnect = 0
$scoped = $env:VE_SCOPE -eq 'workers'
$roles = @{}
$utp = $env:VE_UTP -eq 'probe'
$bound = @{}
$listener = $null
$inbound = 0
$pair = $null
$pairSocket = $null
$pairOwner = $null
$connected = $null
$accepted = $false
$pairAttempt = $false
$relay = [Collections.Generic.HashSet[string]]::new()
$destinations = @{}
$blocked = [Collections.Generic.HashSet[string]]::new()
$traffic = [Collections.Generic.HashSet[string]]::new()
$process = 'Microsoft-Windows-Kernel-Process'
$network = 'Microsoft-Windows-Kernel-Network'
$afd = 'Microsoft-Windows-Winsock-AFD'
# Filter the ETL in the Windows event reader before materializing properties.
# Large transfers also produce many receive, wait and completion events.
$filter = '*[System[(EventID<=2 or EventID=10 or EventID=12 or EventID=15 or EventID=26 or EventID=28 or EventID=31 or EventID=42 or EventID=58 or EventID=1000 or EventID=1007 or EventID=1013 or (EventID>=1017 and EventID<=1027) or EventID=1030 or EventID=1037)]]'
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
                if ($scoped -and $child -ne $root -and $parent -ne $root) { throw 'Unexpected worker parent' }
                if (-not $owners.Add($child)) { throw 'PID reuse' }
                $roles[$child] = $owners.Count - 1
            }
        } elseif ($owners.Contains($child)) {
            $exitIndex = if ($_.Version -ge 2) {4} else {3}
            if ($p[$exitIndex].Value -ne 0 -or -not $exits.Add($child)) { throw 'Client exit' }
        }
    } elseif ($provider -eq $network -and $id -in 10,12,15,26,28,31,42,58) {
        $p = $_.Properties
        if ($owners.Contains([uint32]$p[0].Value)) {
            # Windows creates a loopback socket pair inside the worker. Verify both
            # endpoints against the same PID and the ephemeral listener before
            # attributing any traffic to that pair.
            if ($utp -and $id -in 10,12,15 -and $p[2].Value -eq 16777343 -and $p[3].Value -eq 16777343) {
                $dst = $p[4].Value
                $src = $p[5].Value
                if ($id -eq 15 -and $src -eq 25675) {
                    $inbound++
                    return
                }
                if ($pair -and ($src -eq $pair -or $dst -eq $pair)) {
                    if ($p[0].Value -ne $pairOwner) { throw 'Unexpected pair owner' }
                    if ($id -eq 12 -and $dst -eq $pair -and -not $connected) {
                        $connected = $src
                    } elseif ($id -eq 15 -and $src -eq $pair -and $dst -eq $connected -and -not $accepted) {
                        $accepted = $true
                    } elseif ($id -ne 10 -or
                        -not (($src -eq $pair -and $dst -eq $connected) -or
                               ($src -eq $connected -and $dst -eq $pair))) { throw 'Unexpected pair' }
                    return
                }
            }
            if ($id -notin 10,12,42,26,28,58) { throw 'Unexpected IP activity' }
            $ip = $p[2].Value
            if ($id -in 26,28,58) {
                if ($ip -isnot [byte[]] -or $ip.Length -ne 16) { throw 'Missing IPv6 destination' }
                $ip = [Net.IPAddress]::new($ip).ToString()
            }
            $role = $roles[[uint32]$p[0].Value]
            [void]$traffic.Add("$id,$ip,$($p[4].Value),$role")
        }
    } elseif ($utp -and $provider -eq $afd -and $id -eq 1007 -and
        $_.ProcessId -eq [uint32]$env:VE_SUPERVISOR) {
        # An overlapped supervisor send can complete on a client thread.
        # Match the original send's process object, socket and destination.
        $p = $_.Properties
        $to = [BitConverter]::ToString([byte[]]$p[-1].Value)
        if ($p[0].Value -eq 0 -and $to -like '02-00-??-??-7F-00-00-01-*') {
            [void]$relay.Add("$($p[2].Value)/$($p[3].Value)/$to")
        }
    } elseif ($provider -eq $afd -and $owners.Contains([uint32]$_.ProcessId)) {
        if ($id -in 1023,1024,1026,1027,1030,1037) {
            $p = $_.Properties
            $socket = "$($_.ProcessId)/$($p[3].Value)"
            if ($id -eq 1030) {
                $bound[$socket] = [BitConverter]::ToString([byte[]]$p[6].Value)
            } else {
                $local = $bound[$socket]
                if (-not $utp -or $sockets[$socket] -ne 6) { throw 'Unexpected listener' }
                if ($local -like '02-00-4B-64-7F-00-00-01-*') {
                    if ($listener -and $listener -ne $socket) { throw 'Multiple listeners' }
                    if ($id -eq 1037) { $listener = $socket }
                } elseif ($local -match '^02-00-([C-F][0-9A-F])-([0-9A-F]{2})-7F-00-00-01-' -and
                    (-not $pairSocket -or $pairSocket -eq $socket)) {
                    $pairSocket = $socket
                    $pairOwner = [uint32]$_.ProcessId
                    $pair = [Convert]::ToUInt16($Matches[2]+$Matches[1], 16)
                } else { throw 'Unapproved listener' }
            }
        }
        if ($id -in 1000,1007,1013,1017,1018,1020,1021) {
            $p = $_.Properties
            $socket = "$($_.ProcessId)/$($p[3].Value)"
            if ($id -eq 1000) {
                # Only the entry event carries the socket family, type and protocol.
                if ($p[0].Value -eq 0) {
                    $sockets[$socket] = [int]$p[6].Value
                    $destinations.Remove($socket)
                    $bound.Remove($socket)
                }
            } elseif ($id -in 1017,1020) {
                # STATUS_NETWORK_UNREACHABLE on a connect completion.
                if ($p[0].Value -eq 1 -and $p[4].Value -eq 3221226044) {
                    if (-not $destinations.ContainsKey($socket)) { throw 'Unmatched refusal' }
                    [void]$blocked.Add($destinations[$socket])
                }
            } else {
                if ($utp -and $id -eq 1007 -and $p[0].Value -eq 1) {
                    $to = [BitConverter]::ToString([byte[]]$p[-1].Value)
                    if ($relay.Contains("$($p[2].Value)/$($p[3].Value)/$to")) { return }
                }
                if (-not $sockets.ContainsKey($socket)) { throw 'Missing socket creation' }
                $address = [BitConverter]::ToString([byte[]]$p[-1].Value).Replace('-', '')
                if ($pair -and $id -in 1018,1021 -and $sockets[$socket] -eq 6 -and
                    $_.ProcessId -eq $pairOwner -and $address -match '^0200(..)(..)7F000001' -and
                    [Convert]::ToUInt16($Matches[2]+$Matches[1], 16) -eq $pair) {
                    $pairAttempt = $true
                    return
                }
                if ($timedPort -and $id -in 1018,1021 -and $p[0].Value -eq 0 -and
                    $sockets[$socket] -eq 6 -and $address -match '^0200(....)7F000001' -and
                    [Convert]::ToUInt16($Matches[1], 16) -eq $timedPort) {
                    $ticks = $_.TimeCreated.ToUniversalTime().Ticks
                    if (-not $firstConnect -or $ticks -lt $firstConnect) { $firstConnect = $ticks }
                }
                $target = "$id,$($sockets[$socket]),$address"
                $role = $roles[[uint32]$_.ProcessId]
                [void]$attempts.Add("$target,$role")
                $destinations[$socket] = $target
                if ($id -in 1007,1013 -and $p[0].Value -eq 1 -and $p[7].Value -eq 3221226044) {
                    [void]$blocked.Add($target)
                }
            }
        }
    }
}
if (-not $owners.Contains($root) -or -not $owners.SetEquals($exits)) { throw 'Incomplete process trace' }
if ($pair -and (-not $pairAttempt -or -not $connected -or -not $accepted)) { throw 'Incomplete pair' }
if ($utp -and (-not $listener -or $inbound -ne 1)) { throw 'Missing probe' }
$result = @{
    firstConnect = $firstConnect
    refused = $blocked.Count
    children = $owners.Count - 1
    exits = $exits.Count
    attempts = @(foreach ($entry in $attempts) {
        $parts = $entry.Split(',')
        $item = @([int]$parts[0], [int]$parts[1], $parts[2])
        if ($scoped) { $item += [int]$parts[3] }
        ,$item
    })
    traffic = @(foreach ($entry in $traffic) {
        $parts = $entry.Split(',')
        $ip = if ($parts[1].Contains(':')) { $parts[1] } else { [uint32]$parts[1] }
        $item = @([int]$parts[0], $ip, [uint16]$parts[2])
        if ($scoped) { $item += [int]$parts[3] }
        ,$item
    })
}
$result | ConvertTo-Json -Depth 4 -Compress

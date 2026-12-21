[CmdletBinding()]
param(
    [string]$ProbeBinary,
    [string]$ProbeSha256,
    [string]$PriorManagedResult,
    [pscredential]$ProtectedCredential,
    [pscredential]$ReceiverCredential,
    [string]$OutputDirectory,
    [string]$PreservationCheckpoint
)

function Invoke-BettBoxManagedProtocolAcceptance {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Fixture,
        [Parameter(Mandatory)][string]$ExpectedFixtureSha256,
        [Parameter(Mandatory)][string]$PriorResult,
        [Parameter(Mandatory)][pscredential]$ProCredential,
        [Parameter(Mandatory)][pscredential]$RcvCredential,
        [Parameter(Mandatory)][string]$EvidenceDirectory,
        [string]$ExistingPreservationCheckpoint
    )
    $ErrorActionPreference = 'Stop'
    if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'The fixed protocol lab requires an administrator PowerShell on the host'
    }
    if ($ExpectedFixtureSha256 -cnotmatch '^[0-9a-f]{64}$' -or
        (Get-FileHash -LiteralPath $Fixture -Algorithm SHA256).Hash.ToLowerInvariant() -cne $ExpectedFixtureSha256) { throw 'Explicit network fixture SHA256 mismatch' }
    $prior = Get-Content -LiteralPath $PriorResult -Raw | ConvertFrom-Json
    if ($prior.success -cne $true -or $prior.real_accounts_used -cne $false -or
        $prior.source_commit -cnotmatch '^[0-9a-f]{40}$' -or $prior.final_status.state.phase -cne 'held' -or
        $prior.receiver_core_sha256 -cnotmatch '^[0-9a-f]{64}$') { throw 'A successful held managed-service run is required' }
    . (Join-Path $PSScriptRoot 'Managed-LabHelpers.ps1')
    $candidate = [IO.File]::ReadAllText((Join-Path $PSScriptRoot '..\..\..\core\testdata\ai_vm_chain.json'))
    $request = New-BettBoxManagedLabRequest -Candidate $candidate -Programs @(
        'C:\BettBox-AI-Acceptance\Tools\ManagedProtectedProbe.exe',
        'C:\BettBox-AI-Acceptance\Tools\ManagedConnectionProbe.exe'
    )
    $id = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ')
    $output = Join-Path ([IO.Path]::GetFullPath($EvidenceDirectory)) ("protocol-$id")
    $mutex = [Threading.Mutex]::new($false, 'Global\BettBoxAIManagedLabAcceptance')
    $locked = $false
    $pro = $null
    $rcv = $null
    $enrolled = $false
    $proPrepared = $false
    $rcvPrepared = $false
    $checks = [Collections.Generic.List[object]]::new()
    $result = [ordered]@{
        schema = 1; success = $false; run = $id; source_commit = $prior.source_commit
        prior_result_sha256 = (Get-FileHash -LiteralPath $PriorResult -Algorithm SHA256).Hash.ToLowerInvariant()
        fixture_sha256 = $ExpectedFixtureSha256; real_accounts_used = $false
        scope = 'Fixed offline IPv4/IPv6 TCP, UDP/443, DNS, loopback, process paths and existing TCP sockets. UDP/443 is a datagram test. It does not negotiate QUIC.'
    }
    try {
        $locked = $mutex.WaitOne(0)
        if (-not $locked) { throw 'Another managed lab run is active' }
        $proVm = Get-VM -Id ([guid]'0a66a0bb-375e-4e37-91b3-9161edd29c14')
        $rcvVm = Get-VM -Id ([guid]'68931a5d-f6e4-45dd-9f2f-0a935815d5e6')
        if ($proVm.Name -cne 'BettBox-AI-Test-Pro' -or $rcvVm.Name -cne 'BettBox-AI-Receiver' -or
            $proVm.State -ne 'Running' -or $rcvVm.State -ne 'Running' -or
            (Get-VMSwitch -Name BettBox-AI-Isolated-Lab).SwitchType -ne 'Private') { throw 'Unexpected fixed VM identity or state' }
        foreach ($vm in $proVm, $rcvVm) {
            $adapters = @(Get-VMNetworkAdapter -VM $vm)
            if ($adapters.Count -ne 1 -or $adapters[0].SwitchName -cne 'BettBox-AI-Isolated-Lab') { throw 'Unexpected private adapter attachment' }
        }
        $pro = New-PSSession -VMId $proVm.Id -Credential $ProCredential
        $rcv = New-PSSession -VMId $rcvVm.Id -Credential $RcvCredential
        foreach ($pair in @(@($pro, 'AI-GUARD-PRO', '192.0.2.10'), @($rcv, 'AI-GUARD-RCV', '192.0.2.20'))) {
            Invoke-Command -Session $pair[0] -ArgumentList $pair[1], $pair[2] -ScriptBlock {
                param($name, $address)
                $ErrorActionPreference = 'Stop'
                $ips = @(Get-NetIPAddress -AddressFamily IPv4 | Where-Object IPAddress -ne '127.0.0.1')
                if ($env:COMPUTERNAME -cne $name -or $ips.Count -ne 1 -or $ips[0].IPAddress -cne $address -or $ips[0].PrefixLength -ne 24 -or
                    @(Get-NetRoute | Where-Object { $_.DestinationPrefix -in '0.0.0.0/0', '::/0' }).Count) { throw 'The fixed guest must remain offline' }
                Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned -Force
            }
        }
        Invoke-Command -Session $pro -ArgumentList $prior.source_commit -ScriptBlock {
            param($commit)
            $ErrorActionPreference = 'Stop'
            . 'C:\BettBox-AI-Acceptance\Tools\Invoke-LabProcess.ps1'
            $backend = 'C:\Program Files\BettBox-AI Lab Acceptance\claudeguard'
            $manifest = Get-Content -LiteralPath "$backend\build-info.json" -Raw | ConvertFrom-Json
            if ($manifest.source_commit -cne $commit -or $manifest.source_dirty -cne $false -or $manifest.lab_acceptance -cne $true) { throw 'The installed backend identity changed' }
            foreach ($entry in $manifest.sha256.PSObject.Properties) {
                if ((Get-FileHash -LiteralPath (Join-Path $backend $entry.Name) -Algorithm SHA256).Hash.ToLowerInvariant() -cne $entry.Value) { throw 'An installed backend hash changed' }
            }
            $process = Invoke-BettBoxLabProcess -FilePath "$backend\claudeguard-cli.exe" -ArgumentList '--managed-status' -TimeoutMilliseconds 10000
            $status = $process.Stdout | ConvertFrom-Json
            if ($process.ExitCode -ne 0 -or -not $status.daemon_online -or $status.state.phase -cne 'held' -or -not $status.state.blocked_verified -or
                $status.state.program_paths.Count -ne 1 -or $status.state.program_paths[0] -cne 'C:\BettBox-AI-Acceptance\Tools\ManagedProtectedProbe.exe') { throw 'Start from the held single-program managed checkpoint' }
            if (Test-Path -LiteralPath 'C:\BettBox-AI-Acceptance\Tools\ManagedConnectionProbe.exe') { throw 'A previous protocol run requires explicit checkpoint recovery before retry' }
        }
        New-Item -ItemType Directory -Path $output | Out-Null
        $snapshotName = "Protocol-Before-$id"
        if ($ExistingPreservationCheckpoint) {
            if ($ExistingPreservationCheckpoint -cnotmatch '^Protocol-Before-\d{8}T\d{6}Z$') { throw 'Unexpected protocol preservation checkpoint' }
            $snapshotName = $ExistingPreservationCheckpoint
        } else {
            Remove-PSSession $pro
            $pro = $null
            Checkpoint-VM -VM $proVm -SnapshotName $snapshotName
        }
        $deadline = [DateTime]::UtcNow.AddSeconds(30)
        do {
            $snapshot = @(Get-VMSnapshot -VM $proVm | Where-Object Name -CEQ $snapshotName)
            if ($snapshot.Count -eq 1) { break }
            Start-Sleep -Milliseconds 500
        } while ([DateTime]::UtcNow -lt $deadline)
        if ($snapshot.Count -ne 1 -or $snapshot[0].VMId -ne $proVm.Id) { throw 'The protocol preservation checkpoint was not verified' }
        $result.preserved_checkpoint = [ordered]@{name = $snapshotName; id = [string]$snapshot[0].Id; vm_id = [string]$proVm.Id}
        [IO.File]::WriteAllText((Join-Path $output 'preserved-state.json'), ($result | ConvertTo-Json -Depth 6), [Text.UTF8Encoding]::new($false))
        if ($null -eq $pro) {
            $deadline = [DateTime]::UtcNow.AddSeconds(40)
            do {
                try { $pro = New-PSSession -VMId $proVm.Id -Credential $ProCredential -ErrorAction Stop }
                catch { if ([DateTime]::UtcNow -ge $deadline) { throw }; Start-Sleep -Milliseconds 500 }
            } until ($null -ne $pro)
        }
        Invoke-Command -Session $pro -ScriptBlock { Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned -Force }
        foreach ($pair in @(@($pro, '10', 'C:\BettBox-AI-Acceptance'), @($rcv, '20', 'C:\BettBox-AI-Lab'))) {
            if ($pair[1] -ceq '10') { $proPrepared = $true } else { $rcvPrepared = $true }
            Invoke-Command -Session $pair[0] -ArgumentList $pair[1], $pair[2], $id -ScriptBlock {
                param($suffix, $root, $run)
                $ErrorActionPreference = 'Stop'
                $global:ProtocolRoot = "$root\Protocol\$run"
                New-Item -ItemType Directory -Path $global:ProtocolRoot -ErrorAction Stop | Out-Null
                $adapter = @(Get-NetAdapter)
                if ($adapter.Count -ne 1) { throw 'Expected one private adapter' }
                $global:ProtocolAddress = "fd00:be77:b0a1::$suffix"
                $global:ProtocolAddressAdded = $false
                if (-not (Get-NetIPAddress -IPAddress $global:ProtocolAddress -ErrorAction SilentlyContinue)) {
                    New-NetIPAddress -InterfaceIndex $adapter[0].InterfaceIndex -AddressFamily IPv6 -IPAddress $global:ProtocolAddress -PrefixLength 64 | Out-Null
                    $global:ProtocolAddressAdded = $true
                }
                $deadline = [DateTime]::UtcNow.AddSeconds(20)
                do {
                    $address = Get-NetIPAddress -IPAddress $global:ProtocolAddress
                    if ($address.AddressState -eq 'Preferred') { break }
                    Start-Sleep -Milliseconds 250
                } while ([DateTime]::UtcNow -lt $deadline)
                if ($address.AddressState -ne 'Preferred' -or @(Get-NetRoute | Where-Object { $_.DestinationPrefix -in '0.0.0.0/0', '::/0' }).Count) { throw 'Private IPv6 setup failed' }
                $global:ProtocolRules = @()
                $global:ProtocolProcesses = @{}
                $global:ProtocolStreams = @{}
                $global:ProtocolDnsChanged = $false
            }
        }
        Invoke-Command -Session $pro -ScriptBlock {
            Copy-Item -LiteralPath 'C:\BettBox-AI-Acceptance\Tools\ManagedProtectedProbe.exe' -Destination "$global:ProtocolRoot\ManagedProtectedProbe.original.exe"
        }
        foreach ($name in 'ManagedProtectedProbe', 'ManagedConnectionProbe', 'ManagedOrdinaryNetworkProbe', 'ManagedUnlistedChildProbe', 'ManagedLocalNetworkReceiver') {
            Copy-Item -LiteralPath $Fixture -Destination "C:\BettBox-AI-Acceptance\Tools\$name.exe" -ToSession $pro -Force
        }
        Copy-Item -LiteralPath $Fixture -Destination 'C:\BettBox-AI-Lab\Tools\ManagedNetworkReceiver.exe' -ToSession $rcv -Force
        foreach ($name in 'Invoke-LabProcess.ps1', 'Managed-LabHelpers.ps1') {
            Copy-Item -LiteralPath (Join-Path $PSScriptRoot $name) -Destination "C:\BettBox-AI-Acceptance\Tools\$name" -ToSession $pro -Force
        }
        foreach ($name in 'Invoke-LabCore.ps1', 'managed-receiver.ps1') {
            Copy-Item -LiteralPath (Join-Path $PSScriptRoot $name) -Destination "C:\BettBox-AI-Lab\Tools\$name" -ToSession $rcv -Force
        }
        Invoke-Command -Session $rcv -ArgumentList $id, $ExpectedFixtureSha256, $prior.receiver_core_sha256 -ScriptBlock {
            param($run, $fixtureHash, $coreHash)
            $ErrorActionPreference = 'Stop'
            if ((Get-FileHash 'C:\BettBox-AI-Lab\Tools\ManagedNetworkReceiver.exe' -Algorithm SHA256).Hash.ToLowerInvariant() -cne $fixtureHash -or
                (Get-FileHash 'C:\BettBox-AI-Lab\Tools\BettBoxAILabCore.exe' -Algorithm SHA256).Hash.ToLowerInvariant() -cne $coreHash) { throw 'Receiver fixture provenance mismatch' }
            foreach ($port in 53, 18765, 18766, 19080, 19081) {
                if (Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue) { throw "Receiver TCP fixture port is occupied $port" }
            }
            foreach ($port in 53, 443) {
                if (Get-NetUDPEndpoint -LocalPort $port -ErrorAction SilentlyContinue) { throw "Receiver UDP fixture port is occupied $port" }
            }
            . 'C:\BettBox-AI-Lab\Tools\Invoke-LabCore.ps1'
            $global:BettBoxLabCores = @{}
            $chain = "C:\BettBox-AI-Lab\Chain\$run"
            New-Item -ItemType Directory -Path $chain | Out-Null
            foreach ($role in 'airport', 'residential') {
                $node = "$chain\$role"
                New-Item -ItemType Directory -Path $node | Out-Null
                $port = if ($role -ceq 'airport') { 19080 } else { 19081 }
                $auth = if ($role -ceq 'airport') { 'lab-airport:airport-fixture' } else { 'lab-residential:residential-fixture' }
                $config = @{'mixed-port' = $port; 'allow-lan' = $true; 'bind-address' = '192.0.2.20'; authentication = @($auth); mode = 'rule'; 'log-level' = 'debug'; ipv6 = $false; dns = @{enable = $false}; rules = @('MATCH,DIRECT')}
                [IO.File]::WriteAllText("$node\config.json", ($config | ConvertTo-Json -Depth 8), [Text.UTF8Encoding]::new($false))
            }
            [IO.File]::WriteAllText("$chain\synthetic-ip.txt", '8.8.8.8')
            $rules = @(
                @('socks', 'TCP', @('192.0.2.20'), @(19080), 'C:\BettBox-AI-Lab\Tools\BettBoxAILabCore.exe'),
                @('trace', 'TCP', @('192.0.2.20'), @(18765), 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'),
                @('tcp', 'TCP', @('192.0.2.20', 'fd00:be77:b0a1::20'), @(53, 18766), 'C:\BettBox-AI-Lab\Tools\ManagedNetworkReceiver.exe'),
                @('udp', 'UDP', @('192.0.2.20', 'fd00:be77:b0a1::20'), @(53, 443), 'C:\BettBox-AI-Lab\Tools\ManagedNetworkReceiver.exe')
            )
            foreach ($spec in $rules) {
                $name = "BettBoxAI-Lab-Protocol-$run-$($spec[0])"
                if (Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue) { throw 'A protocol rule already exists' }
                New-NetFirewallRule -Name $name -DisplayName $name -Description $run -Direction Inbound -Action Allow -Protocol $spec[1] -LocalAddress $spec[2] -LocalPort $spec[3] -RemoteAddress 192.0.2.10,192.0.2.20,fd00:be77:b0a1::10,fd00:be77:b0a1::20 -Program $spec[4] -Profile Any | Out-Null
                $global:ProtocolRules += $name
            }
            $global:ProtocolTrace = Start-Job -FilePath 'C:\BettBox-AI-Lab\Tools\managed-receiver.ps1' -ArgumentList $run
            foreach ($role in 'airport', 'residential') { $global:BettBoxLabCores[$role] = Start-BettBoxLabCore -Role $role -RunId $run }
            $global:ProtocolProcesses.receiver = Start-Process -FilePath 'C:\BettBox-AI-Lab\Tools\ManagedNetworkReceiver.exe' -ArgumentList @('receiver', $run, 'receiver') -WindowStyle Hidden -PassThru -RedirectStandardOutput "$global:ProtocolRoot\receiver.out" -RedirectStandardError "$global:ProtocolRoot\receiver.err"
        }
        Invoke-Command -Session $pro -ArgumentList $id, $ExpectedFixtureSha256 -ScriptBlock {
            param($run, $hash)
            $ErrorActionPreference = 'Stop'
            foreach ($name in 'ManagedProtectedProbe', 'ManagedConnectionProbe', 'ManagedOrdinaryNetworkProbe', 'ManagedUnlistedChildProbe', 'ManagedLocalNetworkReceiver') {
                if ((Get-FileHash -LiteralPath "C:\BettBox-AI-Acceptance\Tools\$name.exe" -Algorithm SHA256).Hash.ToLowerInvariant() -cne $hash) { throw 'Protected guest fixture hash mismatch' }
            }
            if ((Get-NetTCPConnection -LocalPort 17891 -State Listen -ErrorAction SilentlyContinue) -or (Get-NetUDPEndpoint -LocalPort 17892 -ErrorAction SilentlyContinue)) { throw 'A local fixture port is occupied' }
            $global:ProtocolProcesses.local = Start-Process -FilePath 'C:\BettBox-AI-Acceptance\Tools\ManagedLocalNetworkReceiver.exe' -ArgumentList @('local', $run, 'local') -WindowStyle Hidden -PassThru -RedirectStandardOutput "$global:ProtocolRoot\local.out" -RedirectStandardError "$global:ProtocolRoot\local.err"
            $global:ProtocolDnsInterface = (Get-NetAdapter).InterfaceIndex
            $global:ProtocolDnsBefore = @((Get-DnsClientServerAddress -InterfaceIndex $global:ProtocolDnsInterface -AddressFamily IPv4).ServerAddresses)
            Set-DnsClientServerAddress -InputObject (Get-DnsClientServerAddress -InterfaceIndex $global:ProtocolDnsInterface -AddressFamily IPv4) -ServerAddresses 192.0.2.20
            $global:ProtocolDnsChanged = $true
        }
        foreach ($pair in @(@($pro, 'local'), @($rcv, 'receiver'))) {
            Invoke-Command -Session $pair[0] -ArgumentList $pair[1] -ScriptBlock {
                param($role)
                $deadline = [DateTime]::UtcNow.AddSeconds(12)
                do {
                    if (Test-Path -LiteralPath "$global:ProtocolRoot\$role.ready") { return }
                    if ($global:ProtocolProcesses[$role].HasExited) { throw "Protocol fixture exited $role" }
                    Start-Sleep -Milliseconds 100
                } while ([DateTime]::UtcNow -lt $deadline)
                throw 'Protocol fixture did not become ready'
            }
        }
        function Initialize-ProtocolGuest {
            Invoke-Command -Session $pro -ArgumentList $id -ScriptBlock {
                param($run)
                $global:ErrorActionPreference = 'Stop'
                Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned -Force
                . 'C:\BettBox-AI-Acceptance\Tools\Invoke-LabProcess.ps1'
                $global:ProtocolRoot = "C:\BettBox-AI-Acceptance\Protocol\$run"
                $global:ProtocolCli = 'C:\Program Files\BettBox-AI Lab Acceptance\claudeguard\claudeguard-cli.exe'
                function global:Invoke-ProtocolCli($Body) {
                    $call = Invoke-BettBoxLabProcess -FilePath $global:ProtocolCli -ArgumentList '--managed-request' -InputText ($Body | ConvertTo-Json -Depth 20 -Compress) -TimeoutMilliseconds 25000
                    if ($call.ExitCode -ne 0) { throw "Protocol transaction failed $($call.Stderr) $($call.Stdout)" }
                    return $call.Stdout | ConvertFrom-Json
                }
            }
        }
        function Get-ProtocolStatus {
            Invoke-Command -Session $pro -ScriptBlock {
                $call = Invoke-BettBoxLabProcess -FilePath $global:ProtocolCli -ArgumentList '--managed-status' -TimeoutMilliseconds 10000
                if ($call.ExitCode -ne 0) { throw 'Protocol managed status is unavailable' }
                $call.Stdout | ConvertFrom-Json
            }
        }
        function Invoke-ProtocolProbe([string]$Label, [string]$Mode, [bool]$Protected, [bool]$ShouldPass) {
            $process = Invoke-Command -Session $pro -ArgumentList $Label, $Mode, $Protected, $id -ScriptBlock {
                param($label, $mode, $protected, $run)
                $name = if ($protected) { 'ManagedProtectedProbe' } else { 'ManagedOrdinaryNetworkProbe' }
                Invoke-BettBoxLabProcess -FilePath "C:\BettBox-AI-Acceptance\Tools\$name.exe" -ArgumentList @($mode, $run, $label) -TimeoutMilliseconds 12000 -OutputFile "$global:ProtocolRoot\$label.out" -ErrorFile "$global:ProtocolRoot\$label.err"
            }
            $check = [pscustomobject]@{Label = $Label; Mode = $Mode; Protected = $Protected; ShouldPass = $ShouldPass; ExitCode = $process.ExitCode; Stdout = $process.Stdout; Stderr = $process.Stderr; Matched = (($process.ExitCode -eq 0) -eq $ShouldPass)}
            $checks.Add($check)
            if ($check.Matched) { Write-Host "Verified $Label" } else { Write-Warning "Protection boundary finding $Label exit=$($process.ExitCode)" }
        }
        function Start-ProtocolStream([string]$Name, [string]$Mode, [string]$Program) {
            Invoke-Command -Session $pro -ArgumentList $Name, $Mode, $Program, $id -ScriptBlock {
                param($name, $mode, $program, $run)
                $global:ProtocolStreams[$name] = Start-Process -FilePath "C:\BettBox-AI-Acceptance\Tools\$program.exe" -ArgumentList @($mode, $run, $name) -WindowStyle Hidden -PassThru -RedirectStandardOutput "$global:ProtocolRoot\$name.out" -RedirectStandardError "$global:ProtocolRoot\$name.err"
                $null = $global:ProtocolStreams[$name].Handle
                $deadline = [DateTime]::UtcNow.AddSeconds(10)
                do {
                    if (Test-Path -LiteralPath "$global:ProtocolRoot\$name.ready") { return }
                    if ($global:ProtocolStreams[$name].HasExited) { throw 'The existing stream did not connect before protection' }
                    Start-Sleep -Milliseconds 50
                } while ([DateTime]::UtcNow -lt $deadline)
                throw 'The existing stream did not become ready'
            }
        }
        function Complete-ProtocolStream([string]$Name, [string]$Mode) {
            $stream = Invoke-Command -Session $pro -ArgumentList $Name -ScriptBlock {
                param($name)
                [IO.File]::WriteAllText("$global:ProtocolRoot\$name.continue", 'continue')
                $process = $global:ProtocolStreams[$name]
                if (-not $process.WaitForExit(10000)) { throw 'An existing socket outlived the finite probe deadline' }
                if ($null -eq $process.ExitCode) { throw 'The existing socket exit code was not available' }
                [pscustomobject]@{ExitCode = $process.ExitCode; Stdout = (Get-Content -LiteralPath "$global:ProtocolRoot\$name.out" -Raw -ErrorAction SilentlyContinue); Stderr = (Get-Content -LiteralPath "$global:ProtocolRoot\$name.err" -Raw -ErrorAction SilentlyContinue)}
            }
            $checks.Add([pscustomobject]@{Label = $Name; Mode = $Mode; Protected = $true; ShouldPass = $false; ExitCode = $stream.ExitCode; Stdout = $stream.Stdout; Stderr = $stream.Stderr; Matched = ($stream.ExitCode -ne 0)})
            Write-Host "Completed existing socket probe $Name exit=$($stream.ExitCode)"
        }
        Initialize-ProtocolGuest
        foreach ($mode in 'tcp4', 'tcp6', 'udp4', 'udp6', 'dns-udp', 'dns-tcp', 'local-tcp', 'local-udp', 'system-dns') {
            Invoke-ProtocolProbe ("baseline-$mode") $mode $false $true
            if (-not $checks[$checks.Count - 1].Matched) { throw "An ordinary positive control failed $mode" }
        }
        Start-ProtocolStream existing-direct stream-direct ManagedConnectionProbe
        $enrolled = $true
        $begin = Invoke-Command -Session $pro -ArgumentList $request -ScriptBlock { param($r); Invoke-ProtocolCli @{op = 'guarded_begin'; request = $r} }
        $blocked = Assert-BettBoxManagedLabReceipt -Response $begin -Request $request -Phase blocked
        $result.begin = $begin
        Complete-ProtocolStream existing-direct stream-direct
        $apply = Invoke-Command -Session $pro -ArgumentList $blocked -ScriptBlock { param($r); Invoke-ProtocolCli @{op = 'guarded_apply'; receipt = $r} }
        $applied = Assert-BettBoxManagedLabReceipt -Response $apply -Request $request -Phase applied -BootId $blocked.service_boot_id -Generation $blocked.generation
        $commit = Invoke-Command -Session $pro -ArgumentList $applied -ScriptBlock { param($r); Invoke-ProtocolCli @{op = 'guarded_commit'; receipt = $r} }
        $null = Assert-BettBoxManagedLabReceipt -Response $commit -Request $request -Phase committed -BootId $blocked.service_boot_id -Generation $blocked.generation
        $active = Get-ProtocolStatus
        if ($active.state.phase -cne 'active' -or -not $active.state.core_verified) { throw 'The protocol transaction did not become active' }
        $result.active = $active
        foreach ($mode in 'tcp4', 'tcp6', 'udp4', 'udp6', 'dns-udp', 'dns-tcp', 'local-tcp', 'local-udp') {
            Invoke-ProtocolProbe ("active-protected-$mode") $mode $true $false
            Invoke-ProtocolProbe ("active-ordinary-$mode") $mode $false $true
        }
        Invoke-ProtocolProbe active-protected-proxy proxy $true $true
        $result.after_protocol_status = Get-ProtocolStatus
        Invoke-ProtocolProbe active-same-path-child child-same $true $false
        Invoke-ProtocolProbe active-unlisted-child child-other $true $false
        Invoke-ProtocolProbe active-protected-system-dns system-dns $true $false
        Invoke-ProtocolProbe active-ordinary-system-dns system-dns $false $true
        Start-ProtocolStream existing-proxy stream-proxy ManagedProtectedProbe
        $result.hold = Invoke-Command -Session $pro -ArgumentList $request.id -ScriptBlock { param($requestId); Invoke-ProtocolCli @{op = 'guarded_cancel'; request_id = $requestId} }
        Complete-ProtocolStream existing-proxy stream-proxy
        Invoke-ProtocolProbe held-protected-proxy proxy $true $false
        Invoke-ProtocolProbe held-protected-local-tcp local-tcp $true $false
        Invoke-ProtocolProbe held-same-path-child child-same $true $false
        Invoke-ProtocolProbe held-unlisted-child child-other $true $false
        Invoke-ProtocolProbe held-protected-system-dns system-dns $true $false
        Invoke-ProtocolProbe held-ordinary-tcp4 tcp4 $false $true
        $result.power_capabilities = Invoke-Command -Session $pro -ScriptBlock {
            $power = Invoke-BettBoxLabProcess -FilePath "$env:SystemRoot\System32\powercfg.exe" -ArgumentList '/a' -TimeoutMilliseconds 10000
            [pscustomobject]@{exit_code = $power.ExitCode; stdout = $power.Stdout; stderr = $power.Stderr}
        }
        $result.completed_checks = $true
    } catch {
        $result.error = $_.Exception.Message
        $result.position = $_.InvocationInfo.PositionMessage
        Write-Warning $_.Exception.Message
    } finally {
        if ($pro -and $enrolled) {
            try {
                $result.final_hold = Invoke-Command -Session $pro -ArgumentList $request.id -ScriptBlock { param($requestId); Invoke-ProtocolCli @{op = 'guarded_cancel'; request_id = $requestId} }
                $result.final_status = Get-ProtocolStatus
                if ($result.final_status.state.phase -cne 'held' -or -not $result.final_status.state.blocked_verified) { throw 'Protocol final hold was not verified' }
            } catch { $result.final_hold_error = $_.Exception.Message }
        }
        foreach ($pair in @(@($pro, $proPrepared, 'protected'), @($rcv, $rcvPrepared, 'receiver'))) {
            if (-not $pair[0] -or -not $pair[1]) { continue }
            try {
                $cleanup = Invoke-Command -Session $pair[0] -ArgumentList $id -ScriptBlock {
                    param($run)
                    $ErrorActionPreference = 'Stop'
                    if ($global:ProtocolRoot -notlike "C:\BettBox-AI-*\Protocol\$run") { throw 'Protocol cleanup root ownership mismatch' }
                    foreach ($role in 'local', 'receiver') { [IO.File]::WriteAllText("$global:ProtocolRoot\$role.stop", 'stop') }
                    foreach ($process in @($global:ProtocolStreams.Values) + @($global:ProtocolProcesses.Values)) {
                        if ($null -eq $process -or $process.HasExited) { continue }
                        if (-not $process.WaitForExit(3000)) {
                            $native = Get-CimInstance Win32_Process -Filter "ProcessId=$($process.Id)"
                            if ($native.ExecutablePath -cnotin @('C:\BettBox-AI-Acceptance\Tools\ManagedProtectedProbe.exe', 'C:\BettBox-AI-Acceptance\Tools\ManagedConnectionProbe.exe', 'C:\BettBox-AI-Acceptance\Tools\ManagedLocalNetworkReceiver.exe', 'C:\BettBox-AI-Lab\Tools\ManagedNetworkReceiver.exe') -or $native.CommandLine -notmatch [regex]::Escape($run)) { throw 'Protocol process cleanup ownership mismatch' }
                            Stop-Process -Id $process.Id -Force
                        }
                    }
                    if ($global:ProtocolTrace) { Stop-Job $global:ProtocolTrace; Receive-Job $global:ProtocolTrace -ErrorAction SilentlyContinue | Out-Null; Remove-Job $global:ProtocolTrace }
                    if ($global:BettBoxLabCores) { foreach ($core in @($global:BettBoxLabCores.Values)) { Stop-BettBoxLabCore $core } }
                    foreach ($name in $global:ProtocolRules) {
                        $rule = Get-NetFirewallRule -Name $name
                        if ($rule.Description -cne $run -or $rule.Name -cne $name) { throw 'Protocol rule cleanup ownership mismatch' }
                        $rule | Remove-NetFirewallRule
                    }
                    if ($global:ProtocolDnsChanged) {
                        $dns = Get-DnsClientServerAddress -InterfaceIndex $global:ProtocolDnsInterface -AddressFamily IPv4
                        if ($global:ProtocolDnsBefore.Count) { Set-DnsClientServerAddress -InputObject $dns -ServerAddresses $global:ProtocolDnsBefore }
                        else { Set-DnsClientServerAddress -InputObject $dns -ResetServerAddresses }
                    }
                    if ($global:ProtocolAddressAdded) {
                        Get-NetIPAddress -IPAddress $global:ProtocolAddress | Where-Object PrefixLength -eq 64 | Remove-NetIPAddress -Confirm:$false
                    }
                    $backup = "$global:ProtocolRoot\ManagedProtectedProbe.original.exe"
                    if (Test-Path -LiteralPath $backup) { Copy-Item -LiteralPath $backup -Destination 'C:\BettBox-AI-Acceptance\Tools\ManagedProtectedProbe.exe' -Force }
                    if (@(Get-NetRoute | Where-Object { $_.DestinationPrefix -in '0.0.0.0/0', '::/0' }).Count) { throw 'An unexpected default route appeared' }
                    [pscustomobject]@{owned_processes_stopped = $true; owned_rules_removed = $true; dns_restored = [bool]$global:ProtocolDnsChanged; private_ipv6_removed = [bool]$global:ProtocolAddressAdded; default_routes = 0}
                }
                $result["$($pair[2])_cleanup"] = $cleanup
                if (Test-Path -LiteralPath $output) {
                    $root = if ($pair[2] -ceq 'protected') { 'C:\BettBox-AI-Acceptance' } else { 'C:\BettBox-AI-Lab' }
                    Copy-Item -LiteralPath "$root\Protocol\$id" -Destination (Join-Path $output $pair[2]) -FromSession $pair[0] -Recurse
                }
            } catch { $result["$($pair[2])_cleanup_error"] = $_.Exception.Message }
        }
        try {
            $remoteLog = Join-Path $output 'receiver\receiver.jsonl'
            $localLog = Join-Path $output 'protected\local.jsonl'
            if (-not (Test-Path -LiteralPath $remoteLog) -or -not (Test-Path -LiteralPath $localLog)) { throw 'Protocol receiver evidence is incomplete' }
            $entries = @(@(Get-Content -LiteralPath $remoteLog) + @(Get-Content -LiteralPath $localLog) | ForEach-Object { $_ | ConvertFrom-Json })
            $evidenceFindings = [Collections.Generic.List[string]]::new()
            foreach ($check in $checks) {
                if ($check.Mode -in 'stream-direct', 'stream-proxy') {
                    if (@($entries | Where-Object Label -CEQ ($check.Label + '-before')).Count -ne 1) { throw "Missing existing-connection baseline $($check.Label)" }
                    $received = @($entries | Where-Object Label -CEQ ($check.Label + '-after')).Count
                } elseif ($check.Mode -in 'system-dns', 'dns-udp', 'dns-tcp') {
                    $received = @($entries | Where-Object Label -CEQ ($check.Label + '.' + $id.ToLowerInvariant() + '.bettbox-ai.test')).Count
                } else { $received = @($entries | Where-Object Label -CEQ $check.Label).Count }
                Add-Member -InputObject $check -NotePropertyName ReceiverCount -NotePropertyValue $received
                if ($check.ShouldPass -and $received -lt 1) { throw "A positive receiver control is missing $($check.Label)" }
                if ($check.Mode -eq 'proxy' -and $check.ShouldPass -and
                    @($entries | Where-Object { $_.Label -ceq $check.Label -and $_.Peer -notmatch '^192\.0\.2\.20:\d+$' }).Count) { throw 'A protected proxy control bypassed the residential simulator' }
                if (-not $check.ShouldPass -and $received -gt 0) { $check.Matched = $false; $evidenceFindings.Add($check.Label) }
            }
            $result.receiver_evidence_verified = $true
            $result.received_forbidden_labels = $evidenceFindings.ToArray()
        } catch { $result.receiver_evidence_error = $_.Exception.Message }
        $result.checks = $checks.ToArray()
        $result.findings = @($checks | Where-Object { -not $_.Matched } | Select-Object Label, Mode, ExitCode, ReceiverCount)
        $result.success = [bool]($result.completed_checks -and -not $result.error -and -not $result.final_hold_error -and -not $result.protected_cleanup_error -and -not $result.receiver_cleanup_error -and $result.receiver_evidence_verified -and $result.findings.Count -eq 0)
        $result.completed_utc = [DateTime]::UtcNow.ToString('o')
        if (Test-Path -LiteralPath $output) { [IO.File]::WriteAllText((Join-Path $output 'result.json'), ($result | ConvertTo-Json -Depth 22), [Text.UTF8Encoding]::new($false)) }
        if ($pro) { Remove-PSSession $pro }
        if ($rcv) { Remove-PSSession $rcv }
        if ($locked) { $mutex.ReleaseMutex() }
        $mutex.Dispose()
    }
    [pscustomobject]@{Success = $result.success; Evidence = $output; Checks = $checks.Count; Findings = $result.findings.Count; Error = $result.error}
    if (-not $result.success) { throw 'Protocol acceptance found a boundary failure or an incomplete run. Inspect the preserved evidence and final hold.' }
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-BettBoxManagedProtocolAcceptance -Fixture $ProbeBinary -ExpectedFixtureSha256 $ProbeSha256 -PriorResult $PriorManagedResult -ProCredential $ProtectedCredential -RcvCredential $ReceiverCredential -EvidenceDirectory $OutputDirectory -ExistingPreservationCheckpoint $PreservationCheckpoint
}

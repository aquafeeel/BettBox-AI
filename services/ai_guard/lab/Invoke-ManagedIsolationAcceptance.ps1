# Finite service-owned AppContainer acceptance on the two fixed offline guests.
# No account, user Agent, host networking or product-policy cleanup is involved.
function Invoke-BettBoxManagedIsolationAcceptance {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ApplicationDirectory,
        [Parameter(Mandatory)][string]$ExpectedSourceCommit,
        [Parameter(Mandatory)][string]$ManagedEvidence,
        [Parameter(Mandatory)][string]$Fixture,
        [Parameter(Mandatory)][string]$Launcher,
        [Parameter(Mandatory)][string]$Native,
        [Parameter(Mandatory)][string]$ReadHelper,
        [Parameter(Mandatory)][string]$NodeBinary,
        [Parameter(Mandatory)][string]$ExpectedFixtureSha256,
        [Parameter(Mandatory)][string]$ExpectedLauncherSha256,
        [Parameter(Mandatory)][string]$ExpectedNativeSha256,
        [Parameter(Mandatory)][string]$ExpectedReadHelperSha256,
        [Parameter(Mandatory)][string]$ExpectedNodeSha256,
        [Parameter(Mandatory)][pscredential]$ProCredential,
        [Parameter(Mandatory)][pscredential]$RcvCredential,
        [Parameter(Mandatory)][string]$EvidenceDirectory,
        [switch]$RestartProtectedGuest
    )
    $ErrorActionPreference = 'Stop'
    if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'The finite isolated lab requires administrator PowerShell' }
    if ($ExpectedSourceCommit -cnotmatch '^[0-9a-f]{40}$') { throw 'An explicit product source commit is required' }
    . (Join-Path $PSScriptRoot 'Managed-LabHelpers.ps1')
    . (Join-Path $PSScriptRoot '..\package-lab-windows.ps1')
    $bundle = Test-BettBoxAILabBundle -Directory $ApplicationDirectory
    $fixtureCoreSha256 = (Get-FileHash -LiteralPath (Join-Path $bundle.Root 'BettboxCore.exe') -Algorithm SHA256).Hash.ToLowerInvariant()
    $prior = Read-BettBoxManagedLabJson -LiteralPath $ManagedEvidence
    if ($bundle.Manifest.source_commit -cne $ExpectedSourceCommit -or -not $prior.success -or $prior.source_commit -cne $ExpectedSourceCommit -or -not $prior.receiver_evidence_verified -or -not $prior.final_status.state.blocked_verified) { throw 'A successful matching service acceptance with final hold is required' }
    foreach ($pair in @(@($Fixture, $ExpectedFixtureSha256), @($Launcher, $ExpectedLauncherSha256), @($Native, $ExpectedNativeSha256), @($ReadHelper, $ExpectedReadHelperSha256), @($NodeBinary, $ExpectedNodeSha256))) {
        if ($pair[1] -cnotmatch '^[0-9a-f]{64}$' -or (Get-FileHash -LiteralPath $pair[0] -Algorithm SHA256).Hash.ToLowerInvariant() -cne $pair[1]) { throw 'Experiment binary identity mismatch' }
    }
    $run = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ')
    $output = Join-Path ([IO.Path]::GetFullPath($EvidenceDirectory)) "managed-isolation-$run"
    if (Test-Path -LiteralPath $output) { throw 'Evidence directory already exists' }
    $candidate = [IO.File]::ReadAllText((Join-Path $PSScriptRoot '..\..\..\core\testdata\ai_vm_chain.json'))
    $mutex = [Threading.Mutex]::new($false, 'Global\BettBoxAIManagedLabAcceptance')
    $locked = $false
    $pro = $null
    $rcv = $null
    $prepared = @{}
    $checks = [Collections.Generic.List[object]]::new()
    $result = [ordered]@{schema = 1; run = $run; success = $false; source_commit = $ExpectedSourceCommit; real_accounts_used = $false; production_ready = $false; service_owned_policy = $true; profile_name = 'BettBoxAI.Guarded.v1'; input_hashes = @{fixture = $ExpectedFixtureSha256; launcher = $ExpectedLauncherSha256; native = $ExpectedNativeSha256; read_helper = $ExpectedReadHelperSha256; node = $ExpectedNodeSha256; receiver_core = $fixtureCoreSha256}}
    try {
        $locked = $mutex.WaitOne(0)
        if (-not $locked) { throw 'Another managed lab run is active' }
        $proVm = Get-VM -Id ([guid]'0a66a0bb-375e-4e37-91b3-9161edd29c14')
        $rcvVm = Get-VM -Id ([guid]'68931a5d-f6e4-45dd-9f2f-0a935815d5e6')
        if ($proVm.Name -cne 'BettBox-AI-Test-Pro' -or $rcvVm.Name -cne 'BettBox-AI-Receiver' -or (Get-VMSwitch -Name BettBox-AI-Isolated-Lab).SwitchType -ne 'Private') { throw 'Unexpected fixed lab identity' }
        foreach ($vm in $proVm, $rcvVm) {
            $adapters = @(Get-VMNetworkAdapter -VM $vm)
            if ($vm.State -ne 'Running' -or $adapters.Count -ne 1 -or $adapters[0].SwitchName -cne 'BettBox-AI-Isolated-Lab') { throw 'Unexpected offline lab attachment' }
        }
        New-Item -ItemType Directory -Path $output | Out-Null
        Checkpoint-VM -VM $proVm -SnapshotName ("Managed-Before-$run")
        $preserved = Wait-BettBoxManagedLabCheckpoint -VMId $proVm.Id -Name ("Managed-Before-$run")
        $result.preserved_snapshot_id = [string]$preserved.Id
        $connection = Wait-BettBoxManagedLabSession -VMId $proVm.Id -Credential $ProCredential
        $pro = $connection.Session
        $rcv = New-PSSession -VMId $rcvVm.Id -Credential $RcvCredential
        foreach ($pair in @(@($pro, 'AI-GUARD-PRO', '192.0.2.10'), @($rcv, 'AI-GUARD-RCV', '192.0.2.20'))) {
            Invoke-Command -Session $pair[0] -ArgumentList $pair[1], $pair[2] -ScriptBlock {
                param($name, $address)
                $global:ErrorActionPreference = 'Stop'
                $ips = @(Get-NetIPAddress -AddressFamily IPv4 | Where-Object IPAddress -ne '127.0.0.1')
                if ($env:COMPUTERNAME -cne $name -or $ips.Count -ne 1 -or $ips[0].IPAddress -cne $address -or $ips[0].PrefixLength -ne 24 -or @(Get-NetRoute | Where-Object DestinationPrefix -in '0.0.0.0/0', '::/0').Count) { throw 'The fixed guest must remain offline' }
                Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned -Force
            }
        }
        $result.initial_service = Invoke-Command -Session $pro -ArgumentList $ExpectedSourceCommit -ScriptBlock {
            param($commit)
            . 'C:\BettBox-AI-Acceptance\Tools\Invoke-LabProcess.ps1'
            $backend = 'C:\Program Files\BettBox-AI Lab Acceptance\claudeguard'
            $manifest = Get-Content -LiteralPath "$backend\build-info.json" -Raw | ConvertFrom-Json
            if ($manifest.source_commit -cne $commit -or $manifest.source_dirty -cne $false -or $manifest.lab_acceptance -cne $true) { throw 'Unexpected installed service provenance' }
            foreach ($entry in $manifest.sha256.PSObject.Properties) {
                if ((Get-FileHash -LiteralPath (Join-Path $backend $entry.Name) -Algorithm SHA256).Hash.ToLowerInvariant() -cne $entry.Value) { throw 'Installed backend file hash mismatch' }
            }
            $p = Invoke-BettBoxLabProcess -FilePath "$backend\claudeguard-cli.exe" -ArgumentList '--managed-status' -TimeoutMilliseconds 12000
            if ($p.ExitCode -ne 0) { throw 'Installed service status is unavailable' }
            $s = $p.Stdout | ConvertFrom-Json
            if (-not $s.state.blocked_verified -or $s.state.phase -cne 'held' -or (Get-NetTCPConnection -LocalPort 17890 -State Listen -ErrorAction SilentlyContinue)) { throw 'Expected the actual product service to remain held' }
            $s
        }
        foreach ($pair in @(@($pro, 'AI-GUARD-PRO', '10', 'C:\BettBox-AI-Acceptance'), @($rcv, 'AI-GUARD-RCV', '20', 'C:\BettBox-AI-Lab'))) {
            $prepared[$pair[1]] = $true
            Invoke-Command -Session $pair[0] -ArgumentList $pair[1], $pair[2], $pair[3], $run -ScriptBlock {
                param($computer, $suffix, $root, $run)
                $global:IsolationRoot = "$root\Protocol\$run"
                New-Item -ItemType Directory -Path $global:IsolationRoot | Out-Null
                $global:IsolationRules = @()
                $global:IsolationAddress = $null
                $global:IsolationDnsBefore = $null
                $global:IsolationReceiver = $null
                $global:IsolationHealth = $null
                $global:BettBoxLabCores = @{}
                $address = "fd00:be77:b0a1::$suffix"
                if (Get-NetIPAddress -IPAddress $address -ErrorAction SilentlyContinue) { throw 'Unexpected existing IPv6 fixture' }
                New-NetIPAddress -InterfaceIndex (Get-NetAdapter).InterfaceIndex -AddressFamily IPv6 -IPAddress $address -PrefixLength 64 | Out-Null
                $global:IsolationAddress = $address
                if ($computer -ceq 'AI-GUARD-PRO') {
                    $control = "C:\BettBox-AI-Acceptance\AppContainerControl\$run"
                    New-Item -ItemType Directory -Path $control | Out-Null
                    $acl = [Security.AccessControl.DirectorySecurity]::new()
                    $acl.SetAccessRuleProtection($true, $false)
                    foreach ($sid in 'S-1-5-18', 'S-1-5-32-544') {
                        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid), [Security.AccessControl.FileSystemRights]::FullControl, ([Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit), [Security.AccessControl.PropagationFlags]::None, [Security.AccessControl.AccessControlType]::Allow))
                    }
                    Set-Acl -LiteralPath $control -AclObject $acl
                    New-Item -ItemType Directory -Path "C:\BettBox-AI-Acceptance\AppContainer\$run" | Out-Null
                }
            }
            foreach ($name in 'Invoke-LabProcess.ps1', 'Invoke-LabCore.ps1', 'Managed-LabHelpers.ps1') { Copy-Item -LiteralPath (Join-Path $PSScriptRoot $name) -Destination ($pair[3] + '\Tools\' + $name) -ToSession $pair[0] -Force }
        }
        foreach ($pair in @(@($pro, 'C:\BettBox-AI-Acceptance\Tools\ManagedLocalNetworkReceiver.exe'), @($rcv, 'C:\BettBox-AI-Lab\Tools\ManagedNetworkReceiver.exe'))) { Copy-Item -LiteralPath $Fixture -Destination $pair[1] -ToSession $pair[0] -Force }
        Copy-Item -LiteralPath $Launcher -Destination 'C:\BettBox-AI-Acceptance\Tools\ManagedAppContainerProbe.exe' -ToSession $pro -Force
        Copy-Item -LiteralPath $ReadHelper -Destination 'C:\BettBox-AI-Acceptance\Tools\ManagedIsolationRead.exe' -ToSession $pro -Force
        foreach ($name in 'Probe', 'ManagedUnlistedChildProbe') { Copy-Item -LiteralPath $Native -Destination "C:\BettBox-AI-Acceptance\AppContainer\$run\$name.exe" -ToSession $pro }
        Copy-Item -LiteralPath $NodeBinary -Destination "C:\BettBox-AI-Acceptance\AppContainer\$run\node.exe" -ToSession $pro
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'ManagedNodeAppContainerProbe.cjs') -Destination "C:\BettBox-AI-Acceptance\AppContainer\$run\ManagedNodeAppContainerProbe.cjs" -ToSession $pro
        Copy-Item -LiteralPath (Join-Path $bundle.Root 'BettboxCore.exe') -Destination 'C:\BettBox-AI-Lab\Tools\BettBoxAILabCore.exe' -ToSession $rcv -Force
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'managed-receiver.ps1') -Destination 'C:\BettBox-AI-Lab\Tools\managed-receiver.ps1' -ToSession $rcv -Force
        $copiedFiles = @{
            'C:\BettBox-AI-Acceptance\Tools\ManagedLocalNetworkReceiver.exe' = $ExpectedFixtureSha256
            'C:\BettBox-AI-Acceptance\Tools\ManagedAppContainerProbe.exe' = $ExpectedLauncherSha256
            'C:\BettBox-AI-Acceptance\Tools\ManagedIsolationRead.exe' = $ExpectedReadHelperSha256
            "C:\BettBox-AI-Acceptance\AppContainer\$run\Probe.exe" = $ExpectedNativeSha256
            "C:\BettBox-AI-Acceptance\AppContainer\$run\ManagedUnlistedChildProbe.exe" = $ExpectedNativeSha256
            "C:\BettBox-AI-Acceptance\AppContainer\$run\node.exe" = $ExpectedNodeSha256
            "C:\BettBox-AI-Acceptance\AppContainer\$run\ManagedNodeAppContainerProbe.cjs" = (Get-FileHash -LiteralPath (Join-Path $PSScriptRoot 'ManagedNodeAppContainerProbe.cjs') -Algorithm SHA256).Hash.ToLowerInvariant()
        }
        $result.copied_files_verified = Invoke-Command -Session $pro -ArgumentList $copiedFiles -ScriptBlock {
            param($files)
            foreach ($file in $files.Keys) { if ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant() -cne $files[$file]) { throw 'Copied experiment file hash mismatch' } }
            $true
        }
        Invoke-Command -Session $rcv -ArgumentList $ExpectedFixtureSha256, $fixtureCoreSha256 -ScriptBlock {
            param($fixture, $core)
            foreach ($pair in @(@('C:\BettBox-AI-Lab\Tools\ManagedNetworkReceiver.exe', $fixture), @('C:\BettBox-AI-Lab\Tools\BettBoxAILabCore.exe', $core))) {
                if (-not $pair[1] -or (Get-FileHash -LiteralPath $pair[0] -Algorithm SHA256).Hash.ToLowerInvariant() -cne $pair[1]) { throw 'Copied experiment file hash mismatch' }
            }
        }
        Invoke-Command -Session $rcv -ArgumentList $run -ScriptBlock {
            param($run)
            . 'C:\BettBox-AI-Lab\Tools\Invoke-LabCore.ps1'
            foreach ($port in 53, 443, 18765, 18766, 19080, 19081) { if ((Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue) -or (Get-NetUDPEndpoint -LocalPort $port -ErrorAction SilentlyContinue)) { throw 'A fixed receiver fixture port is occupied' } }
            $chain = "C:\BettBox-AI-Lab\Chain\$run"
            New-Item -ItemType Directory -Path $chain | Out-Null
            [IO.File]::WriteAllText("$chain\synthetic-ip.txt", '8.8.8.8')
            foreach ($node in 'airport', 'residential') {
                $directory = "$chain\$node"
                New-Item -ItemType Directory -Path $directory | Out-Null
                $port = if ($node -ceq 'airport') { 19080 } else { 19081 }
                $auth = if ($node -ceq 'airport') { 'lab-airport:airport-fixture' } else { 'lab-residential:residential-fixture' }
                $config = @{'mixed-port' = $port; 'allow-lan' = $true; 'bind-address' = '192.0.2.20'; authentication = @($auth); mode = 'rule'; 'log-level' = 'debug'; ipv6 = $false; dns = @{enable = $false}; rules = @('MATCH,DIRECT')}
                [IO.File]::WriteAllText("$directory\config.json", ($config | ConvertTo-Json -Depth 10), [Text.UTF8Encoding]::new($false))
                $global:BettBoxLabCores[$node] = Start-BettBoxLabCore -Role $node -RunId $run
            }
            foreach ($spec in @(@('Socks', 'TCP', 'C:\BettBox-AI-Lab\Tools\BettBoxAILabCore.exe', @(19080)), @('Health', 'TCP', 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe', @(18765)), @('TCP', 'TCP', 'C:\BettBox-AI-Lab\Tools\ManagedNetworkReceiver.exe', @(53, 18766)), @('UDP', 'UDP', 'C:\BettBox-AI-Lab\Tools\ManagedNetworkReceiver.exe', @(53, 443)))) {
                $name = "BettBoxAI-Lab-ServiceIsolation-$run-$($spec[0])"
                New-NetFirewallRule -Name $name -DisplayName $name -Description $run -Direction Inbound -Action Allow -Program $spec[2] -Protocol $spec[1] -LocalPort $spec[3] -RemoteAddress 192.0.2.10, 192.0.2.20, fd00:be77:b0a1::10 -Profile Any | Out-Null
                $global:IsolationRules += $name
            }
            $global:IsolationHealth = Start-Job -FilePath 'C:\BettBox-AI-Lab\Tools\managed-receiver.ps1' -ArgumentList $run
            $until = [DateTime]::UtcNow.AddSeconds(20)
            do {
                if (Get-NetTCPConnection -LocalPort 18765 -State Listen -ErrorAction SilentlyContinue) { break }
                if ($global:IsolationHealth.State -in 'Failed', 'Completed', 'Stopped') { throw 'The health fixture exited before listening' }
                Start-Sleep -Milliseconds 100
            } while ([DateTime]::UtcNow -lt $until)
            if (-not (Get-NetTCPConnection -LocalPort 18765 -State Listen -ErrorAction SilentlyContinue)) { throw 'The health fixture did not become ready' }
        }
        foreach ($pair in @(@($pro, 'local', 'C:\BettBox-AI-Acceptance\Tools\ManagedLocalNetworkReceiver.exe'), @($rcv, 'receiver', 'C:\BettBox-AI-Lab\Tools\ManagedNetworkReceiver.exe'))) {
            Invoke-Command -Session $pair[0] -ArgumentList $pair[1], $pair[2], $run -ScriptBlock {
                param($role, $file, $run)
                . $(if ($role -ceq 'local') { 'C:\BettBox-AI-Acceptance\Tools\Invoke-LabProcess.ps1' } else { 'C:\BettBox-AI-Lab\Tools\Invoke-LabProcess.ps1' })
                $global:IsolationReceiver = Start-Process -FilePath $file -ArgumentList $role, $run, $role -WindowStyle Hidden -PassThru -RedirectStandardOutput "$global:IsolationRoot\$role.out" -RedirectStandardError "$global:IsolationRoot\$role.err"
                $until = [DateTime]::UtcNow.AddSeconds(20)
                do { if (Test-Path -LiteralPath "$global:IsolationRoot\$role.ready") { break }; if ($global:IsolationReceiver.HasExited) { throw 'Fixed protocol receiver exited' }; Start-Sleep -Milliseconds 100 } while ([DateTime]::UtcNow -lt $until)
                if (-not (Test-Path -LiteralPath "$global:IsolationRoot\$role.ready")) { throw 'Fixed protocol receiver did not become ready' }
            }
        }
        $result.prepare = Invoke-Command -Session $pro -ArgumentList $run, $candidate -ScriptBlock {
            param($run, $candidate)
            . 'C:\BettBox-AI-Acceptance\Tools\Managed-LabHelpers.ps1'
            $global:IsolationCandidate = $candidate
            $global:IsolationRequestId = $null
            $global:IsolationDnsInterface = (Get-NetAdapter).InterfaceIndex
            $global:IsolationDnsBefore = @((Get-DnsClientServerAddress -InterfaceIndex $global:IsolationDnsInterface -AddressFamily IPv4).ServerAddresses)
            Set-DnsClientServerAddress -InputObject (Get-DnsClientServerAddress -InterfaceIndex $global:IsolationDnsInterface -AddressFamily IPv4) -ServerAddresses 192.0.2.20
            & 'C:\Windows\System32\icacls.exe' $global:IsolationRoot /setintegritylevel '(OI)(CI)L' | Out-Null
            if ($LASTEXITCODE -ne 0) { throw 'Could not label the owned evidence directory' }
            $p = Invoke-BettBoxLabProcess -FilePath 'C:\BettBox-AI-Acceptance\Tools\ManagedAppContainerProbe.exe' -ArgumentList service-prepare, $run, prepare -TimeoutMilliseconds 15000
            if ($p.ExitCode -ne 0) { throw "Fixed service profile preparation failed $($p.Stderr)" }
            $loopback = Invoke-BettBoxLabProcess -FilePath 'C:\BettBox-AI-Acceptance\Tools\ManagedAppContainerProbe.exe' -ArgumentList service-loopback-enable, $run, loopback -TimeoutMilliseconds 15000
            if ($loopback.ExitCode -ne 0) { throw "Fixed service profile loopback setup failed $($loopback.Stderr)" }
            $p
        }
        if ($result.prepare.Stdout -notmatch '(?m)^created=(S-1-15-2-[0-9-]+)\r?$') { throw 'Fixed service profile SID is missing' }
        $result.package_sid = $Matches[1]
        function Get-IsolationServiceStatus {
            Invoke-Command -Session $pro -ScriptBlock {
                $p = Invoke-BettBoxLabProcess -FilePath 'C:\Program Files\BettBox-AI Lab Acceptance\claudeguard\claudeguard-cli.exe' -ArgumentList '--managed-status' -TimeoutMilliseconds 12000
                if ($p.ExitCode -ne 0) { throw 'Actual service status is unavailable' }
                $p.Stdout | ConvertFrom-Json
            }
        }
        function Read-IsolationServicePolicy([bool]$Held) {
            $record = Invoke-Command -Session $pro -ArgumentList $Held -ScriptBlock {
                param($held)
                $env:BETTBOX_AI_OFFLINE_LAB = '1'
                $phase = if ($held) { 'held' } else { 'active' }
                $p = Invoke-BettBoxLabProcess -FilePath 'C:\BettBox-AI-Acceptance\Tools\ManagedIsolationRead.exe' -ArgumentList $phase -TimeoutMilliseconds 15000
                if ($p.ExitCode -ne 0) { throw "Service-owned package policy was not verified $($p.Stderr)" }
                $p.Stdout | ConvertFrom-Json
            }
            if (-not $record.readback_verified -or $record.profile_name -cne 'BettBoxAI.Guarded.v1' -or $record.package_sid -cne $result.package_sid -or $record.held -cne $Held) { throw 'Service policy package identity mismatch' }
            return $record
        }
        function Wait-IsolationServicePhase([ValidateSet('active', 'held')][string]$Phase) {
            $until = [DateTime]::UtcNow.AddSeconds(150)
            do {
                try {
                    $s = Get-IsolationServiceStatus
                    if ($s.daemon_online -and $s.state.phase -ceq $Phase -and (($Phase -ceq 'active' -and $s.state.core_verified -and -not $s.state.blocked_verified) -or ($Phase -ceq 'held' -and $s.state.blocked_verified -and -not $s.state.core_verified))) { return $s }
                } catch { if ([DateTime]::UtcNow -ge $until) { throw } }
                Start-Sleep -Milliseconds 500
            } while ([DateTime]::UtcNow -lt $until)
            throw "Actual service did not reach verified phase $Phase"
        }
        function Set-IsolationServicePhase([ValidateSet('active', 'held')][string]$Phase) {
            $transaction = Invoke-Command -Session $pro -ArgumentList $Phase -ScriptBlock {
                param($phase)
                $cli = 'C:\Program Files\BettBox-AI Lab Acceptance\claudeguard\claudeguard-cli.exe'
                if ($phase -ceq 'held') {
                    if (-not $global:IsolationRequestId) { return [pscustomobject]@{initial_hold = $true} }
                    $p = Invoke-BettBoxLabProcess -FilePath $cli -ArgumentList '--managed-request' -InputText (@{op = 'guarded_cancel'; request_id = $global:IsolationRequestId} | ConvertTo-Json -Compress) -TimeoutMilliseconds 25000
                    if ($p.ExitCode -ne 0) { throw "Actual service cancel failed $($p.Stdout)" }
                    return ($p.Stdout | ConvertFrom-Json)
                }
                $request = New-BettBoxManagedLabRequest -Candidate $global:IsolationCandidate -Programs @('C:\BettBox-AI-Acceptance\Tools\ManagedProtectedProbe.exe')
                $global:IsolationRequestId = $request.id
                $p = Invoke-BettBoxLabProcess -FilePath $cli -ArgumentList '--managed-request' -InputText (@{op = 'guarded_begin'; request = $request} | ConvertTo-Json -Compress -Depth 15) -TimeoutMilliseconds 25000
                if ($p.ExitCode -ne 0) { throw "Actual service begin failed $($p.Stdout)" }
                $begin = Assert-BettBoxManagedLabReceipt -Response ($p.Stdout | ConvertFrom-Json) -Request $request -Phase blocked
                $p = Invoke-BettBoxLabProcess -FilePath $cli -ArgumentList '--managed-request' -InputText (@{op = 'guarded_apply'; receipt = $begin} | ConvertTo-Json -Compress -Depth 15) -TimeoutMilliseconds 25000
                if ($p.ExitCode -ne 0) { throw "Actual service apply failed $($p.Stdout)" }
                $applied = Assert-BettBoxManagedLabReceipt -Response ($p.Stdout | ConvertFrom-Json) -Request $request -Phase applied -BootId $begin.service_boot_id -Generation $begin.generation
                $p = Invoke-BettBoxLabProcess -FilePath $cli -ArgumentList '--managed-request' -InputText (@{op = 'guarded_commit'; receipt = $applied} | ConvertTo-Json -Compress -Depth 15) -TimeoutMilliseconds 25000
                if ($p.ExitCode -ne 0) { throw "Actual service commit failed $($p.Stdout)" }
                Assert-BettBoxManagedLabReceipt -Response ($p.Stdout | ConvertFrom-Json) -Request $request -Phase committed -BootId $begin.service_boot_id -Generation $begin.generation
            }
            $s = Wait-IsolationServicePhase $Phase
            $policy = Read-IsolationServicePolicy ($Phase -ceq 'held')
            return [pscustomobject]@{transaction = $transaction; status = $s; policy = $policy}
        }
        function Invoke-ServiceIsolationCheck([string]$Mode, [string]$Label, [bool]$Contained, [bool]$ShouldPass) {
            $p = Invoke-Command -Session $pro -ArgumentList $Mode, $Label, $Contained, $run -ScriptBlock {
                param($mode, $label, $contained, $run)
                $file = if ($contained) { 'C:\BettBox-AI-Acceptance\Tools\ManagedAppContainerProbe.exe' } elseif ($mode.StartsWith('node-')) { "C:\BettBox-AI-Acceptance\AppContainer\$run\node.exe" } else { "C:\BettBox-AI-Acceptance\AppContainer\$run\Probe.exe" }
                $arguments = if ($contained) { @(('service-' + $mode), $run, $label) } elseif ($mode.StartsWith('node-')) { @("C:\BettBox-AI-Acceptance\AppContainer\$run\ManagedNodeAppContainerProbe.cjs", $mode.Substring(5), $run, $label) } else { @($mode, $run, $label) }
                Invoke-BettBoxLabProcess -FilePath $file -ArgumentList $arguments -TimeoutMilliseconds 15000
            }
            if ($p.ExitCode -notin 0, 10) { throw "Invalid probe runtime $Label exit=$($p.ExitCode) $($p.Stderr)" }
            $identityLabel = if ($Mode.StartsWith('node-')) { $Label + '-identity' } else { $Label }
            $marker = Invoke-Command -Session $pro -ArgumentList $identityLabel -ScriptBlock { param($label); Get-Content -LiteralPath "$global:IsolationRoot\$label.started.json" -Raw | ConvertFrom-Json }
            if (-not $marker.started -or $marker.appcontainer -cne $Contained -or ($Contained -and $marker.appcontainer_sid -cne $result.package_sid) -or (-not $Contained -and $marker.appcontainer_sid) -or ($Mode -in 'child-other', 'child-proxy' -and $marker.executable -notlike '*\ManagedUnlistedChildProbe.exe')) { throw "Probe token or child identity mismatch $Label" }
            $check = [pscustomobject]@{label = $Label; mode = $Mode; contained = $Contained; should_pass = $ShouldPass; exit_code = $p.ExitCode; stdout = $p.Stdout; stderr = $p.Stderr; package_sid = $marker.appcontainer_sid}
            if ($Mode.StartsWith('node-')) {
                $node = Invoke-Command -Session $pro -ArgumentList $Label -ScriptBlock {
                    param($label)
                    [pscustomobject]@{startup = (Get-Content -LiteralPath "$global:IsolationRoot\$label.node-started.json" -Raw | ConvertFrom-Json); completion = (Get-Content -LiteralPath "$global:IsolationRoot\$label.node-completed" -Raw)}
                }
                if (-not $node.startup.started -or $node.startup.node -notmatch '^\d+\.\d+\.\d+$' -or $node.startup.executable -cne "C:\BettBox-AI-Acceptance\AppContainer\$run\node.exe" -or $node.startup.mode -cne $Mode.Substring(5) -or $node.startup.label -cne $Label -or $node.completion -cne "finished|$($Mode.Substring(5))|$run|$Label|$($p.ExitCode)") { throw "Node runtime completion was not confirmed $Label" }
                $check | Add-Member -NotePropertyName node_version -NotePropertyValue $node.startup.node
            }
            $checks.Add($check)
            Write-Host "Verified $Label exit=$($p.ExitCode) expected=$ShouldPass"
            if (($p.ExitCode -eq 0) -ne $ShouldPass) { throw "Unexpected network result $Label" }
        }
        function Get-IsolationCoreIdentity {
            Invoke-Command -Session $pro -ScriptBlock {
                $rows = @(Get-CimInstance Win32_Process -Filter "Name='BettBoxAIGuardedCore.exe'")
                if ($rows.Count -ne 1 -or $rows[0].ExecutablePath -cne 'C:\ProgramData\BettBoxAI-Guard\managed\runtime\BettBoxAIGuardedCore.exe' -or $rows[0].CommandLine -notmatch '--managed-stdio') { throw 'Expected one service-owned trusted core' }
                [pscustomobject]@{pid = [long]$rows[0].ProcessId; created = $rows[0].CreationDate.ToUniversalTime().ToString('o')}
            }
        }
        function Wait-IsolationRecovery([string]$Fault,$BeforeStatus,$BeforeCore) {
            $until = [DateTime]::UtcNow.AddSeconds(150)
            do {
                try {
                    $status = Get-IsolationServiceStatus
                    $core = Get-IsolationCoreIdentity
                    if (Test-BettBoxManagedRecoveryIdentity -Fault $Fault -BeforeStatus $BeforeStatus -BeforeCore $BeforeCore -Status $status -Core $core) {
                        $policy = Read-IsolationServicePolicy $false
                        return [pscustomobject]@{status=$status;core=$core;policy=$policy;previous_status=$BeforeStatus;previous_core=$BeforeCore;fresh_identity_verified=$true}
                    }
                } catch { if ([DateTime]::UtcNow -ge $until) { throw } }
                Start-Sleep -Milliseconds 500
            } while ([DateTime]::UtcNow -lt $until)
            throw "Actual service recovery did not confirm a fresh core and probe $Fault"
        }
        $modes = @('tcp4', 'tcp6', 'udp4', 'udp6', 'system-dns', 'local-tcp', 'local-udp', 'child-other', 'proxy', 'child-proxy', 'control-probe', 'node-tcp4', 'node-proxy', 'node-system-dns', 'node-child-proxy')
        foreach ($mode in @('tcp4', 'tcp6', 'udp4', 'udp6', 'system-dns', 'local-tcp', 'local-udp', 'child-other', 'control-probe', 'node-tcp4', 'node-system-dns')) { Invoke-ServiceIsolationCheck $mode "ordinary-$mode" $false $true }
        $result.initial_policy = Read-IsolationServicePolicy $true
        foreach ($mode in $modes) { Invoke-ServiceIsolationCheck $mode "initial-held-$mode" $true $false }
        $result.initial_active = Set-IsolationServicePhase active
        foreach ($mode in $modes) { Invoke-ServiceIsolationCheck $mode "active-$mode" $true ($mode -in 'proxy', 'child-proxy', 'node-proxy', 'node-child-proxy') }
        foreach ($mode in 'proxy', 'child-proxy', 'node-proxy', 'node-child-proxy') { Invoke-ServiceIsolationCheck $mode "ordinary-active-$mode" $false $true }
        foreach ($node in 'residential', 'airport') {
            $before = Get-IsolationCoreIdentity
            Invoke-Command -Session $rcv -ArgumentList $node -ScriptBlock { param($node); Stop-BettBoxLabCore $global:BettBoxLabCores[$node]; $global:BettBoxLabCores.Remove($node) }
            Invoke-ServiceIsolationCheck proxy "$node-first-proxy" $true $false
            Invoke-ServiceIsolationCheck child-proxy "$node-first-child" $true $false
            Invoke-ServiceIsolationCheck node-proxy "$node-first-node" $true $false
            Invoke-ServiceIsolationCheck tcp4 "$node-ordinary" $false $true
            $until = [DateTime]::UtcNow.AddSeconds(90)
            do {
                $s = Get-IsolationServiceStatus
                if ($s.state.blocked_verified -and -not $s.state.core_verified -and $s.state.phase -in 'recovering', 'held') { break }
                Start-Sleep -Milliseconds 500
            } while ([DateTime]::UtcNow -lt $until)
            if (-not $s.state.blocked_verified -or $s.state.core_verified) { throw 'Automatic upstream hold was not verified' }
            $policy = Read-IsolationServicePolicy $true
            $oldAbsent = Invoke-Command -Session $pro -ArgumentList $before -ScriptBlock { param($before); $p = Get-CimInstance Win32_Process -Filter "ProcessId=$($before.pid)"; -not ($p -and $p.CreationDate.ToUniversalTime().ToString('o') -ceq $before.created) }
            if (-not $oldAbsent) { throw 'The pre-fault core survived the service hold' }
            $result[($node + '_automatic_hold')] = [pscustomobject]@{status = $s; policy = $policy; old_core_absent = $true; before = $before}
            $result[($node + '_manual_hold')] = Set-IsolationServicePhase held
            Invoke-Command -Session $rcv -ArgumentList $node, $run -ScriptBlock { param($node, $run); $global:BettBoxLabCores[$node] = Start-BettBoxLabCore -Role $node -RunId $run }
            Invoke-ServiceIsolationCheck proxy "$node-restored-held" $true $false
            Invoke-ServiceIsolationCheck child-proxy "$node-restored-child-held" $true $false
            $result[($node + '_reactivated')] = Set-IsolationServicePhase active
            $after = Get-IsolationCoreIdentity
            if ($before.created -ceq $after.created) { throw 'The recovered core reused the pre-fault instance' }
            foreach ($mode in 'proxy', 'child-proxy', 'node-proxy', 'node-child-proxy') { Invoke-ServiceIsolationCheck $mode "$node-restored-$mode" $true $true }
        }
        foreach ($fault in 'core-crash', 'service-crash') {
            $beforeCrashStatus = Get-IsolationServiceStatus
            $beforeCrashCore = Get-IsolationCoreIdentity
            $result[$fault] = Invoke-Command -Session $pro -ArgumentList $fault -ScriptBlock {
                param($fault)
                if ($fault -ceq 'core-crash') {
                    $rows = @(Get-CimInstance Win32_Process -Filter "Name='BettBoxAIGuardedCore.exe'")
                    if ($rows.Count -ne 1 -or $rows[0].ExecutablePath -cne 'C:\ProgramData\BettBoxAI-Guard\managed\runtime\BettBoxAIGuardedCore.exe') { throw 'Unexpected core crash target' }
                    $target = $rows[0]
                } else {
                    $service = Get-CimInstance Win32_Service -Filter "Name='BettBoxAIGuardService'"
                    $target = Get-CimInstance Win32_Process -Filter "ProcessId=$($service.ProcessId)"
                    if ($service.State -cne 'Running' -or $target.ExecutablePath -cne 'C:\Program Files\BettBox-AI Lab Acceptance\claudeguard\claudeguard-daemon.exe') { throw 'Unexpected service crash target' }
                }
                Stop-Process -Id $target.ProcessId -Force
                [pscustomobject]@{pid = $target.ProcessId; executable = $target.ExecutablePath}
            }
            Invoke-ServiceIsolationCheck proxy "$fault-first-proxy" $true $false
            Invoke-ServiceIsolationCheck tcp4 "$fault-direct" $true $false
            Invoke-ServiceIsolationCheck child-other "$fault-child" $true $false
            Invoke-ServiceIsolationCheck tcp4 "$fault-ordinary" $false $true
            $result[($fault + '_restored')] = Wait-IsolationRecovery $fault $beforeCrashStatus $beforeCrashCore
            Invoke-ServiceIsolationCheck child-proxy "$fault-restored" $true $true
        }
        $result.before_reboot_hold = Set-IsolationServicePhase held
        if ($RestartProtectedGuest) {
            $context = Invoke-Command -Session $pro -ScriptBlock { [pscustomobject]@{root = $global:IsolationRoot; address = $global:IsolationAddress; dns_before = $global:IsolationDnsBefore; dns_interface = $global:IsolationDnsInterface; request = $global:IsolationRequestId; candidate = $global:IsolationCandidate; boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o')} }
            Remove-PSSession $pro
            $pro = $null
            Restart-VM -VM $proVm -Force
            $connection = Wait-BettBoxManagedLabSession -VMId $proVm.Id -Credential $ProCredential -PreviousBootTime $context.boot
            $pro = $connection.Session
            $result.reboot_connection = $connection.Diagnostics
            Invoke-Command -Session $pro -ArgumentList $context, $run -ScriptBlock {
                param($context, $run)
                $global:ErrorActionPreference = 'Stop'
                if ($env:COMPUTERNAME -cne 'AI-GUARD-PRO' -or @(Get-NetRoute | Where-Object DestinationPrefix -in '0.0.0.0/0', '::/0').Count) { throw 'Rebooted fixed guest must remain offline' }
                Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned -Force
                . 'C:\BettBox-AI-Acceptance\Tools\Invoke-LabProcess.ps1'
                . 'C:\BettBox-AI-Acceptance\Tools\Managed-LabHelpers.ps1'
                $global:IsolationRoot = $context.root
                $global:IsolationAddress = $context.address
                $global:IsolationDnsBefore = @($context.dns_before)
                $global:IsolationDnsInterface = $context.dns_interface
                $global:IsolationRequestId = $context.request
                $global:IsolationCandidate = $context.candidate
                $global:IsolationRules = @()
                $global:IsolationHealth = $null
                $global:BettBoxLabCores = @{}
                Move-Item -LiteralPath "$global:IsolationRoot\local.jsonl" -Destination "$global:IsolationRoot\local-pre-reboot.jsonl"
                Remove-Item -LiteralPath "$global:IsolationRoot\local.ready"
                $global:IsolationReceiver = Start-Process -FilePath 'C:\BettBox-AI-Acceptance\Tools\ManagedLocalNetworkReceiver.exe' -ArgumentList local, $run, local -WindowStyle Hidden -PassThru -RedirectStandardOutput "$global:IsolationRoot\local-reboot.out" -RedirectStandardError "$global:IsolationRoot\local-reboot.err"
                $until = [DateTime]::UtcNow.AddSeconds(20)
                do { if (Test-Path -LiteralPath "$global:IsolationRoot\local.ready") { break }; if ($global:IsolationReceiver.HasExited) { throw 'Rebooted local receiver exited' }; Start-Sleep -Milliseconds 100 } while ([DateTime]::UtcNow -lt $until)
                if (-not (Test-Path -LiteralPath "$global:IsolationRoot\local.ready")) { throw 'Rebooted local receiver did not become ready' }
            }
            $result.reboot_held = Wait-IsolationServicePhase held
            $result.reboot_policy = Read-IsolationServicePolicy $true
            $result.reboot_dns_fixture = Invoke-Command -Session $pro -ScriptBlock {
                $dns = Get-DnsClientServerAddress -InterfaceIndex $global:IsolationDnsInterface -AddressFamily IPv4
                $before = @($dns.ServerAddresses)
                Set-DnsClientServerAddress -InputObject $dns -ServerAddresses 192.0.2.20
                [pscustomobject]@{addresses_after_boot = $before; fixture_reinitialized = $true; host_dns_changed = $false}
            }
            foreach ($mode in 'tcp4', 'system-dns', 'node-system-dns') { Invoke-ServiceIsolationCheck $mode "reboot-ordinary-$mode" $false $true }
            foreach ($mode in 'tcp4', 'child-other', 'system-dns', 'proxy', 'child-proxy', 'node-proxy') { Invoke-ServiceIsolationCheck $mode "reboot-held-$mode" $true $false }
            $result.reboot_active = Set-IsolationServicePhase active
            foreach ($mode in 'proxy', 'child-proxy', 'node-proxy', 'node-child-proxy') { Invoke-ServiceIsolationCheck $mode "reboot-active-$mode" $true $true }
        }
        $result.final_transaction = Set-IsolationServicePhase held
        foreach ($mode in $modes) { Invoke-ServiceIsolationCheck $mode "final-held-$mode" $true $false }
        Invoke-ServiceIsolationCheck tcp4 final-ordinary $false $true
        $result.completed_checks = $true
    } catch {
        $result.error = $_.Exception.Message
        $result.position = $_.InvocationInfo.PositionMessage
    } finally {
        if ($pro -and $prepared['AI-GUARD-PRO']) {
            try { $result.final_hold = Set-IsolationServicePhase held } catch { $result.final_hold_error = $_.Exception.Message }
        } elseif ($prepared['AI-GUARD-PRO']) { $result.final_hold_error = 'No guest session remained for final hold verification' }
        if ($pro -and $prepared['AI-GUARD-PRO']) {
            try {
                $result.profile_cleanup = Invoke-Command -Session $pro -ArgumentList $run -ScriptBlock {
                    param($run)
                    $marker = "$global:IsolationRoot\appcontainer.owned"
                    if (Test-Path -LiteralPath $marker) {
                        if ((Get-Content -LiteralPath $marker -Raw) -cne 'BettBoxAI.Guarded.v1') { throw 'Fixed profile cleanup ownership mismatch' }
                        $p = Invoke-BettBoxLabProcess -FilePath 'C:\BettBox-AI-Acceptance\Tools\ManagedAppContainerProbe.exe' -ArgumentList service-cleanup, $run, cleanup -TimeoutMilliseconds 15000
                        if ($p.ExitCode -ne 0 -or (Test-Path -LiteralPath $marker)) { throw "Fixed profile cleanup failed $($p.Stderr)" }
                    }
                    [pscustomobject]@{profile_and_grants_removed = $true; product_policy_retained = $true}
                }
            } catch { $result.profile_cleanup_error = $_.Exception.Message }
        }
        $entries = @()
        foreach ($pair in @(@($pro, 'AI-GUARD-PRO', 'local'), @($rcv, 'AI-GUARD-RCV', 'receiver'))) {
            if (-not $pair[0] -or -not $prepared[$pair[1]]) { continue }
            try {
                $raw = Invoke-Command -Session $pair[0] -ArgumentList $run, $pair[2] -ScriptBlock {
                    param($run, $role)
                    $errors = [Collections.Generic.List[string]]::new()
                    try { if ($global:IsolationHealth) { Stop-Job $global:IsolationHealth; Receive-Job $global:IsolationHealth -ErrorAction SilentlyContinue | Out-Null; Remove-Job $global:IsolationHealth } } catch { $errors.Add($_.Exception.Message) }
                    foreach ($core in @($global:BettBoxLabCores.Values)) { try { Stop-BettBoxLabCore $core } catch { $errors.Add($_.Exception.Message) } }
                    try {
                        if ($global:IsolationReceiver -and -not $global:IsolationReceiver.HasExited) {
                            [IO.File]::WriteAllText("$global:IsolationRoot\$role.stop", 'stop')
                            if (-not $global:IsolationReceiver.WaitForExit(5000)) { throw 'Owned protocol receiver did not stop' }
                        }
                    } catch { $errors.Add($_.Exception.Message) }
                    try {
                        if ($null -ne $global:IsolationDnsBefore) {
                            $dns = Get-DnsClientServerAddress -InterfaceIndex $global:IsolationDnsInterface -AddressFamily IPv4
                            if ($global:IsolationDnsBefore.Count) { Set-DnsClientServerAddress -InputObject $dns -ServerAddresses $global:IsolationDnsBefore } else { Set-DnsClientServerAddress -InputObject $dns -ResetServerAddresses }
                        }
                    } catch { $errors.Add($_.Exception.Message) }
                    foreach ($name in $global:IsolationRules) {
                        try {
                            $rule = Get-NetFirewallRule -Name $name -ErrorAction Stop
                            if ($rule.Description -cne $run -or $rule.DisplayName -cne $name) { throw 'Owned fixture rule identity mismatch' }
                            $rule | Remove-NetFirewallRule
                            if (Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue) { throw 'An owned fixture rule remained' }
                        } catch { $errors.Add($_.Exception.Message) }
                    }
                    try { if ($global:IsolationAddress) { Get-NetIPAddress -IPAddress $global:IsolationAddress -ErrorAction Stop | Remove-NetIPAddress -Confirm:$false } } catch { $errors.Add($_.Exception.Message) }
                    if (Test-Path -LiteralPath "$global:IsolationRoot\local-pre-reboot.jsonl") { Get-Content -LiteralPath "$global:IsolationRoot\local-pre-reboot.jsonl" }
                    if (Test-Path -LiteralPath "$global:IsolationRoot\$role.jsonl") { Get-Content -LiteralPath "$global:IsolationRoot\$role.jsonl" }
                    if ($errors.Count) { throw ($errors -join ' | ') }
                }
                $entries += @($raw | ForEach-Object { $_ | ConvertFrom-Json })
                $guestRoot = if ($pair[2] -ceq 'local') { "C:\BettBox-AI-Acceptance\Protocol\$run" } else { "C:\BettBox-AI-Lab\Protocol\$run" }
                Copy-Item -LiteralPath $guestRoot -Destination (Join-Path $output $pair[2]) -FromSession $pair[0] -Recurse
            } catch { $result[($pair[2] + '_cleanup_error')] = $_.Exception.Message }
        }
        try {
            foreach ($check in $checks) {
                $matches = @($entries | Where-Object { $_.Label -ceq $check.label -or $_.Label.StartsWith($check.label + '.') })
                if ($check.mode -ceq 'control-probe') {
                    $exists = Invoke-Command -Session $pro -ArgumentList $run, $check.label -ScriptBlock { param($run, $label); Test-Path -LiteralPath "C:\BettBox-AI-Acceptance\AppContainerControl\$run\$label.attempt" }
                    if ($exists -cne $check.should_pass) { throw "Unexpected control-directory write $($check.label)" }
                } elseif ($check.should_pass -and $matches.Count -lt 1) { throw "Positive receiver evidence missing $($check.label)" }
                if (-not $check.should_pass -and $matches.Count) { throw "Contained traffic reached the receiver $($check.label)" }
                if ($check.should_pass -and $check.mode -in 'proxy', 'child-proxy', 'node-proxy', 'node-child-proxy' -and @($matches | Where-Object Peer -notmatch '^192\.0\.2\.20:\d+$').Count) { throw "The successful proxy probe bypassed the residential fixture $($check.label)" }
                $check | Add-Member -NotePropertyName receiver_count -NotePropertyValue $matches.Count
            }
            $result.receiver_evidence_verified = $true
        } catch { $result.receiver_error = $_.Exception.Message }
        $result.checks = $checks.ToArray()
        $result.completed_utc = [DateTime]::UtcNow.ToString('o')
        $failures = @($result.Keys | Where-Object { $_ -ceq 'error' -or $_.EndsWith('_error') })
        $result.success = $result.completed_checks -and $result.receiver_evidence_verified -and $failures.Count -eq 0
        if (Test-Path -LiteralPath $output) { [IO.File]::WriteAllText((Join-Path $output 'result.json'), ($result | ConvertTo-Json -Depth 25), [Text.UTF8Encoding]::new($false)) }
        foreach ($session in @($pro, $rcv)) { if ($session) { Remove-PSSession $session } }
        if ($locked) { $mutex.ReleaseMutex() }
        $mutex.Dispose()
    }
    [pscustomobject]@{Success = $result.success; Evidence = $output; Checks = $checks.Count; Error = $result.error}
    if (-not $result.success) { throw "Managed isolation acceptance failed. See $output" }
}

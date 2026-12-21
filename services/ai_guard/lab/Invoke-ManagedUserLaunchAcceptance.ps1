# Runs only synthetic programs through the installed product's ordinary-user launcher.
# The existing product service owns all package and executable network rules.
function Invoke-BettBoxManagedUserLaunchAcceptance {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ApplicationDirectory,
        [Parameter(Mandatory)][string]$ExpectedSourceCommit,
        [Parameter(Mandatory)][string]$ManagedEvidence,
        [Parameter(Mandatory)][string]$Native,
        [Parameter(Mandatory)][string]$Receiver,
        [Parameter(Mandatory)][string]$NodeBinary,
        [Parameter(Mandatory)][string]$ExpectedNativeSha256,
        [Parameter(Mandatory)][string]$ExpectedReceiverSha256,
        [Parameter(Mandatory)][string]$ExpectedNodeSha256,
        [Parameter(Mandatory)][pscredential]$ProCredential,
        [Parameter(Mandatory)][pscredential]$RcvCredential,
        [Parameter(Mandatory)][string]$EvidenceDirectory
    )
    $ErrorActionPreference = 'Stop'
    if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'The fixed offline lab requires administrator PowerShell' }
    . (Join-Path $PSScriptRoot 'Managed-LabHelpers.ps1')
    . (Join-Path $PSScriptRoot 'Managed-UserLaunchHelpers.ps1')
    . (Join-Path $PSScriptRoot '..\package-lab-windows.ps1')
    $bundle = Test-BettBoxAILabBundle -Directory $ApplicationDirectory
    $prior = Read-BettBoxManagedLabJson -LiteralPath $ManagedEvidence
    if ($ExpectedSourceCommit -cnotmatch '^[0-9a-f]{40}$' -or $bundle.Manifest.source_commit -cne $ExpectedSourceCommit -or
        -not $prior.success -or $prior.source_commit -cne $ExpectedSourceCommit -or -not $prior.receiver_evidence_verified -or -not $prior.final_status.state.blocked_verified) { throw 'A successful matching installed-service acceptance and held state are required' }
    foreach ($pair in @(@($Native, $ExpectedNativeSha256), @($Receiver, $ExpectedReceiverSha256), @($NodeBinary, $ExpectedNodeSha256))) {
        if ($pair[1] -cnotmatch '^[0-9a-f]{64}$' -or (Get-FileHash -LiteralPath $pair[0] -Algorithm SHA256).Hash.ToLowerInvariant() -cne $pair[1]) { throw 'Ordinary-user fixture binary identity mismatch' }
    }
    $run = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ')
    $output = Join-Path ([IO.Path]::GetFullPath($EvidenceDirectory)) ('managed-user-launch-' + $run)
    if (Test-Path -LiteralPath $output) { throw 'The ordinary-user launch evidence already exists' }
    $candidate = [IO.File]::ReadAllText((Join-Path $PSScriptRoot '..\..\..\core\testdata\ai_vm_chain.json'))
    $core = Join-Path $bundle.Root 'BettboxCore.exe'
    $coreHash = (Get-FileHash -LiteralPath $core -Algorithm SHA256).Hash.ToLowerInvariant()
    $nodeScript = Join-Path $PSScriptRoot 'ManagedNodeAppContainerProbe.cjs'
    $nodeScriptHash = (Get-FileHash -LiteralPath $nodeScript -Algorithm SHA256).Hash.ToLowerInvariant()
    $mutex = [Threading.Mutex]::new($false, 'Global\BettBoxAIManagedLabAcceptance')
    $locked = $false
    $pro = $null
    $rcv = $null
    $prepared = @{}
    $checks = [Collections.Generic.List[object]]::new()
    $result = [ordered]@{schema = 1; run = $run; source_commit = $ExpectedSourceCommit; success = $false; production_ready = $false; real_accounts_used = $false; launcher = 'installed-product'; session_scope = 'credentialed-process-from-PowerShell-Direct'; input_hashes = @{native = $ExpectedNativeSha256; receiver = $ExpectedReceiverSha256; node = $ExpectedNodeSha256; node_script = $nodeScriptHash; receiver_core = $coreHash}}
    try {
        $locked = $mutex.WaitOne(0)
        if (-not $locked) { throw 'Another managed lab run is active' }
        $proVm = Get-VM -Id ([guid]'0a66a0bb-375e-4e37-91b3-9161edd29c14')
        $rcvVm = Get-VM -Id ([guid]'68931a5d-f6e4-45dd-9f2f-0a935815d5e6')
        if ($proVm.Name -cne 'BettBox-AI-Test-Pro' -or $rcvVm.Name -cne 'BettBox-AI-Receiver' -or (Get-VMSwitch -Name BettBox-AI-Isolated-Lab).SwitchType -ne 'Private') { throw 'Unexpected fixed offline VM identity' }
        foreach ($vm in $proVm, $rcvVm) {
            $adapters = @(Get-VMNetworkAdapter -VM $vm)
            if ($vm.State -ne 'Running' -or $adapters.Count -ne 1 -or $adapters[0].SwitchName -cne 'BettBox-AI-Isolated-Lab') { throw 'Unexpected fixed offline VM attachment' }
        }
        New-Item -ItemType Directory -Path $output | Out-Null
        Checkpoint-VM -VM $proVm -SnapshotName ('Managed-Before-' + $run)
        $preserved = Wait-BettBoxManagedLabCheckpoint -VMId $proVm.Id -Name ('Managed-Before-' + $run)
        $result.preserved_snapshot_id = [string]$preserved.Id
        $pro = (Wait-BettBoxManagedLabSession -VMId $proVm.Id -Credential $ProCredential).Session
        $rcv = New-PSSession -VMId $rcvVm.Id -Credential $RcvCredential
        foreach ($pair in @(@($pro, 'AI-GUARD-PRO', '192.0.2.10'), @($rcv, 'AI-GUARD-RCV', '192.0.2.20'))) {
            Invoke-Command -Session $pair[0] -ArgumentList $pair[1], $pair[2] -ScriptBlock {
                param($name, $address)
                $global:ErrorActionPreference = 'Stop'
                $ips = @(Get-NetIPAddress -AddressFamily IPv4 | Where-Object IPAddress -ne '127.0.0.1')
                if ($env:COMPUTERNAME -cne $name -or $ips.Count -ne 1 -or $ips[0].IPAddress -cne $address -or $ips[0].PrefixLength -ne 24 -or @(Get-NetRoute | Where-Object DestinationPrefix -in '0.0.0.0/0', '::/0').Count) { throw 'The ordinary-user test must remain on its fixed offline guest' }
                Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned -Force
            }
        }
        foreach ($name in 'Invoke-LabProcess.ps1', 'Invoke-LabUserProcess.ps1', 'ManagedUserDesktop.cs', 'Managed-LabHelpers.ps1') { Copy-Item -LiteralPath (Join-Path $PSScriptRoot $name) -Destination ('C:\BettBox-AI-Acceptance\Tools\' + $name) -ToSession $pro -Force }
        foreach ($name in 'Invoke-LabCore.ps1', 'managed-receiver.ps1') { Copy-Item -LiteralPath (Join-Path $PSScriptRoot $name) -Destination ('C:\BettBox-AI-Lab\Tools\' + $name) -ToSession $rcv -Force }
        $result.initial_status = Invoke-Command -Session $pro -ArgumentList $ExpectedSourceCommit, $bundle.Manifest.sha256 -ScriptBlock {
            param($commit, $hashes)
            . 'C:\BettBox-AI-Acceptance\Tools\Invoke-LabProcess.ps1'
            . 'C:\BettBox-AI-Acceptance\Tools\Invoke-LabUserProcess.ps1'
            . 'C:\BettBox-AI-Acceptance\Tools\Managed-LabHelpers.ps1'
            $global:UserLaunchCli = 'C:\Program Files\BettBox-AI Lab Acceptance\claudeguard\claudeguard-cli.exe'
            $backend = Split-Path -Parent $global:UserLaunchCli
            $m = [IO.File]::ReadAllText("$backend\build-info.json") | ConvertFrom-Json
            if ($m.source_commit -cne $commit -or $m.source_dirty -cne $false -or $m.lab_acceptance -cne $true) { throw 'Installed ordinary-user launcher provenance mismatch' }
            foreach ($entry in $hashes.PSObject.Properties) { if ((Get-FileHash -LiteralPath (Join-Path $backend $entry.Name) -Algorithm SHA256).Hash.ToLowerInvariant() -cne $entry.Value) { throw 'Installed ordinary-user launcher hash mismatch' } }
            $p = Invoke-BettBoxLabProcess -FilePath $global:UserLaunchCli -ArgumentList '--managed-status' -TimeoutMilliseconds 12000
            $s = $p.Stdout | ConvertFrom-Json
            if ($p.ExitCode -ne 0 -or -not $s.daemon_online -or $s.state.phase -cne 'held' -or -not $s.state.blocked_verified -or $s.state.core_verified) { throw 'The installed service must initially be verified held' }
            $s
        }
        $prepared.pro = $true
        $result.disposable_user = Invoke-Command -Session $pro -ArgumentList $run -ScriptBlock {
            param($run)
            $name = 'BettBoxAILab' + [guid]::NewGuid().ToString('N').Substring(0, 8)
            if (Get-LocalUser -Name $name -ErrorAction SilentlyContinue) { throw 'Unexpected existing disposable account' }
            $secret = [Security.SecureString]::new()
            $bytes = New-Object byte[] 48
            $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
            try { $rng.GetBytes($bytes); foreach ($ch in ([Convert]::ToBase64String($bytes) + 'Aa1!').ToCharArray()) { $secret.AppendChar($ch) } } finally { [Array]::Clear($bytes, 0, $bytes.Length); $rng.Dispose() }
            $secret.MakeReadOnly()
            $user = New-LocalUser -Name $name -Password $secret -AccountNeverExpires -PasswordNeverExpires -Description ('BettBox-AI disposable launch ' + $run)
            $global:UserLaunchAccount = $name
            $global:UserLaunchSid = [string]$user.SID
            Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $name
            $global:UserLaunchCredential = [pscredential]::new($name, $secret)
            $global:UserLaunchProfile = 'C:\Users\' + $name
            $p = Invoke-BettBoxLabUserProcess -Credential $global:UserLaunchCredential -ProfileDirectory $global:UserLaunchProfile -Operation managed-status
            $profile = Get-CimInstance Win32_UserProfile | Where-Object SID -ceq $global:UserLaunchSid
            if (-not $profile -or $profile.LocalPath -cne $global:UserLaunchProfile) { throw 'Unexpected disposable profile path' }
            [pscustomobject]@{name = $name; sid = $global:UserLaunchSid; profile = $profile.LocalPath; non_administrator_verified = $p.NonAdministratorAccount; status_process = $p}
        }
        if ($result.disposable_user.status_process.ExitCode -ne 0) { throw ('Ordinary-user service authentication failed with exit code ' + $result.disposable_user.status_process.ExitCode) }
        $ordinaryStatus = $result.disposable_user.status_process.Stdout | ConvertFrom-Json
        if (-not $ordinaryStatus.daemon_online -or -not $ordinaryStatus.state.blocked_verified) { throw 'The ordinary account did not authenticate the actual held service' }
        $result.disposable_user | Add-Member -NotePropertyName ordinary_service_authenticated -NotePropertyValue $true
        $result.workspace = Invoke-Command -Session $pro -ArgumentList $run -ScriptBlock {
            param($run)
            $parent = $global:UserLaunchProfile + '\BettBoxAIUserLaunch'
            $global:UserLaunchProject = $parent + '\' + $run
            New-Item -ItemType Directory -Path $global:UserLaunchProject | Out-Null
            foreach ($path in $parent, $global:UserLaunchProject) {
                $acl = [Security.AccessControl.DirectorySecurity]::new()
                $acl.SetAccessRuleProtection($true, $false)
                foreach ($sid in 'S-1-5-18', 'S-1-5-32-544', $global:UserLaunchSid) { $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid), [Security.AccessControl.FileSystemRights]::FullControl, ([Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit), [Security.AccessControl.PropagationFlags]::None, [Security.AccessControl.AccessControlType]::Allow)) }
                $acl.SetOwner([Security.Principal.SecurityIdentifier]::new($global:UserLaunchSid))
                Set-Acl -LiteralPath $path -AclObject $acl
            }
            $global:UserLaunchRequestId = $null
            $global:UserLaunchDnsInterface = (Get-NetAdapter).InterfaceIndex
            $global:UserLaunchDnsBefore = @((Get-DnsClientServerAddress -InterfaceIndex $global:UserLaunchDnsInterface -AddressFamily IPv4).ServerAddresses)
            Set-DnsClientServerAddress -InputObject (Get-DnsClientServerAddress -InterfaceIndex $global:UserLaunchDnsInterface -AddressFamily IPv4) -ServerAddresses 192.0.2.20
            New-Item -ItemType Directory -Path ('C:\BettBox-AI-Acceptance\Protocol\' + $run) | Out-Null
            $global:UserLaunchProject
        }
        foreach ($name in 'ManagedConnectionProbe.exe', 'ManagedUnlistedChildProbe.exe') { Copy-Item -LiteralPath $Native -Destination ('C:\BettBox-AI-Acceptance\Tools\' + $name) -ToSession $pro -Force }
        Copy-Item -LiteralPath $NodeBinary -Destination 'C:\BettBox-AI-Acceptance\Tools\ManagedProtectedProbe.exe' -ToSession $pro -Force
        Copy-Item -LiteralPath $nodeScript -Destination 'C:\BettBox-AI-Acceptance\Tools\ManagedNodeAppContainerProbe.cjs' -ToSession $pro -Force
        Copy-Item -LiteralPath $Receiver -Destination 'C:\BettBox-AI-Lab\Tools\ManagedNetworkReceiver.exe' -ToSession $rcv -Force
        Copy-Item -LiteralPath $core -Destination 'C:\BettBox-AI-Lab\Tools\BettBoxAILabCore.exe' -ToSession $rcv -Force
        Invoke-Command -Session $pro -ArgumentList $ExpectedNativeSha256, $ExpectedNodeSha256, $nodeScriptHash -ScriptBlock {
            param($native, $node, $scriptHash)
            foreach ($entry in @(@('ManagedConnectionProbe.exe', $native), @('ManagedUnlistedChildProbe.exe', $native), @('ManagedProtectedProbe.exe', $node), @('ManagedNodeAppContainerProbe.cjs', $scriptHash))) { if ((Get-FileHash -LiteralPath ('C:\BettBox-AI-Acceptance\Tools\' + $entry[0]) -Algorithm SHA256).Hash.ToLowerInvariant() -cne $entry[1]) { throw 'Copied ordinary-user fixture hash mismatch' } }
        }
        $prepared.rcv = $true
        Invoke-Command -Session $rcv -ArgumentList $run, $ExpectedReceiverSha256, $coreHash -ScriptBlock {
            param($run, $receiverHash, $coreHash)
            . 'C:\BettBox-AI-Lab\Tools\Invoke-LabCore.ps1'
            foreach ($pair in @(@('ManagedNetworkReceiver.exe', $receiverHash), @('BettBoxAILabCore.exe', $coreHash))) { if ((Get-FileHash -LiteralPath ('C:\BettBox-AI-Lab\Tools\' + $pair[0]) -Algorithm SHA256).Hash.ToLowerInvariant() -cne $pair[1]) { throw 'Copied ordinary-user receiver hash mismatch' } }
            foreach ($port in 53, 443, 18765, 18766, 19080, 19081) { if ((Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue) -or (Get-NetUDPEndpoint -LocalPort $port -ErrorAction SilentlyContinue)) { throw 'An ordinary-user test receiver port is occupied' } }
            $global:UserLaunchReceiverRoot = 'C:\BettBox-AI-Lab\Protocol\' + $run
            New-Item -ItemType Directory -Path $global:UserLaunchReceiverRoot | Out-Null
            $global:UserLaunchIpv6 = $null
            if (Get-NetIPAddress -IPAddress 'fd00:be77:b0a1::20' -ErrorAction SilentlyContinue) { throw 'Unexpected existing ordinary-user IPv6 receiver fixture' }
            New-NetIPAddress -InterfaceIndex (Get-NetAdapter).InterfaceIndex -AddressFamily IPv6 -IPAddress 'fd00:be77:b0a1::20' -PrefixLength 64 | Out-Null
            $global:UserLaunchIpv6 = 'fd00:be77:b0a1::20'
            $global:UserLaunchRules = @()
            $global:UserLaunchCores = @{}
            $chain = 'C:\BettBox-AI-Lab\Chain\' + $run
            New-Item -ItemType Directory -Path $chain | Out-Null
            [IO.File]::WriteAllText("$chain\synthetic-ip.txt", '8.8.8.8')
            foreach ($node in 'airport', 'residential') {
                $directory = $chain + '\' + $node
                New-Item -ItemType Directory -Path $directory | Out-Null
                $port = if ($node -ceq 'airport') { 19080 } else { 19081 }
                $auth = if ($node -ceq 'airport') { 'lab-airport:airport-fixture' } else { 'lab-residential:residential-fixture' }
                $config = @{'mixed-port' = $port; 'allow-lan' = $true; 'bind-address' = '192.0.2.20'; authentication = @($auth); mode = 'rule'; 'log-level' = 'debug'; ipv6 = $false; dns = @{enable = $false}; rules = @('MATCH,DIRECT')}
                [IO.File]::WriteAllText("$directory\config.json", ($config | ConvertTo-Json -Depth 10), [Text.UTF8Encoding]::new($false))
                $global:UserLaunchCores[$node] = Start-BettBoxLabCore -Role $node -RunId $run
            }
            foreach ($spec in @(@('Proxy', 'TCP', 'C:\BettBox-AI-Lab\Tools\BettBoxAILabCore.exe', @(19080, 19081)), @('Health', 'TCP', 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe', @(18765)), @('TCP', 'TCP', 'C:\BettBox-AI-Lab\Tools\ManagedNetworkReceiver.exe', @(53, 18766)), @('UDP', 'UDP', 'C:\BettBox-AI-Lab\Tools\ManagedNetworkReceiver.exe', @(53, 443)))) {
                $name = 'BettBoxAI-Lab-UserLaunch-' + $run + '-' + $spec[0]
                New-NetFirewallRule -Name $name -DisplayName $name -Description $run -Direction Inbound -Action Allow -Program $spec[2] -Protocol $spec[1] -LocalPort $spec[3] -RemoteAddress 192.0.2.10, 192.0.2.20 -Profile Any | Out-Null
                $global:UserLaunchRules += $name
            }
            $global:UserLaunchHealth = Start-Job -FilePath 'C:\BettBox-AI-Lab\Tools\managed-receiver.ps1' -ArgumentList $run
            $global:UserLaunchReceiver = Start-Process -FilePath 'C:\BettBox-AI-Lab\Tools\ManagedNetworkReceiver.exe' -ArgumentList receiver, $run, receiver -WindowStyle Hidden -PassThru -RedirectStandardOutput "$global:UserLaunchReceiverRoot\receiver.out" -RedirectStandardError "$global:UserLaunchReceiverRoot\receiver.err"
            $until = [DateTime]::UtcNow.AddSeconds(20)
            do {
                if ($global:UserLaunchReceiver.HasExited -or $global:UserLaunchHealth.State -in 'Failed', 'Completed', 'Stopped') { throw 'The ordinary-user receiver fixture exited before readiness' }
                if ((Test-Path -LiteralPath "$global:UserLaunchReceiverRoot\receiver.ready") -and (Get-NetTCPConnection -LocalPort 18765 -State Listen -ErrorAction SilentlyContinue)) { break }
                Start-Sleep -Milliseconds 100
            } while ([DateTime]::UtcNow -lt $until)
            if (-not (Test-Path -LiteralPath "$global:UserLaunchReceiverRoot\receiver.ready") -or -not (Get-NetTCPConnection -LocalPort 18765 -State Listen -ErrorAction SilentlyContinue)) { throw 'The ordinary-user receiver did not become ready' }
        }
        function Set-UserLaunchServicePhase([ValidateSet('active', 'held')][string]$Phase) {
            Invoke-Command -Session $pro -ArgumentList $Phase, $candidate -ScriptBlock {
                param($phase, $candidate)
                if ($phase -ceq 'held') {
                    if ($global:UserLaunchRequestId) {
                        $p = Invoke-BettBoxLabProcess -FilePath $global:UserLaunchCli -ArgumentList '--managed-request' -InputText (@{op = 'guarded_cancel'; request_id = $global:UserLaunchRequestId} | ConvertTo-Json -Compress) -TimeoutMilliseconds 30000
                        if ($p.ExitCode -ne 0) { throw ('Product hold failed ' + $p.Stdout) }
                    }
                } else {
                    $request = New-BettBoxManagedLabRequest -Candidate $candidate -Programs @('C:\BettBox-AI-Acceptance\Tools\ManagedConnectionProbe.exe', 'C:\BettBox-AI-Acceptance\Tools\ManagedProtectedProbe.exe')
                    $global:UserLaunchRequestId = $request.id
                    $p = Invoke-BettBoxLabProcess -FilePath $global:UserLaunchCli -ArgumentList '--managed-request' -InputText (@{op = 'guarded_begin'; request = $request} | ConvertTo-Json -Compress -Depth 15) -TimeoutMilliseconds 30000
                    if ($p.ExitCode -ne 0) { throw ('Product begin failed ' + $p.Stdout) }
                    $begin = Assert-BettBoxManagedLabReceipt -Response ($p.Stdout | ConvertFrom-Json) -Request $request -Phase blocked
                    $p = Invoke-BettBoxLabProcess -FilePath $global:UserLaunchCli -ArgumentList '--managed-request' -InputText (@{op = 'guarded_apply'; receipt = $begin} | ConvertTo-Json -Compress -Depth 15) -TimeoutMilliseconds 30000
                    if ($p.ExitCode -ne 0) { throw ('Product apply failed ' + $p.Stdout) }
                    $applied = Assert-BettBoxManagedLabReceipt -Response ($p.Stdout | ConvertFrom-Json) -Request $request -Phase applied -BootId $begin.service_boot_id -Generation $begin.generation
                    $p = Invoke-BettBoxLabProcess -FilePath $global:UserLaunchCli -ArgumentList '--managed-request' -InputText (@{op = 'guarded_commit'; receipt = $applied} | ConvertTo-Json -Compress -Depth 15) -TimeoutMilliseconds 30000
                    if ($p.ExitCode -ne 0) { throw ('Product commit failed ' + $p.Stdout) }
                    $null = Assert-BettBoxManagedLabReceipt -Response ($p.Stdout | ConvertFrom-Json) -Request $request -Phase committed -BootId $begin.service_boot_id -Generation $begin.generation
                }
                $p = Invoke-BettBoxLabProcess -FilePath $global:UserLaunchCli -ArgumentList '--managed-status' -TimeoutMilliseconds 12000
                $s = $p.Stdout | ConvertFrom-Json
                if ($p.ExitCode -ne 0 -or -not $s.daemon_online -or $s.state.phase -cne $phase -or ($phase -ceq 'held' -and (-not $s.state.blocked_verified -or $s.state.core_verified)) -or ($phase -ceq 'active' -and ($s.state.blocked_verified -or -not $s.state.core_verified))) { throw 'The requested product phase was not verified' }
                $s
            }
        }
        foreach ($mode in 'tcp4', 'udp4', 'system-dns') {
            $label = 'user-ordinary-' + $mode
            $p = Invoke-Command -Session $pro -ArgumentList $mode, $label, $run -ScriptBlock {
                param($mode, $label, $run)
                Invoke-BettBoxLabProcess -FilePath 'C:\BettBox-AI-Acceptance\Tools\ManagedUnlistedChildProbe.exe' -ArgumentList $mode, $run, $label -TimeoutMilliseconds 15000
            }
            if ($p.ExitCode -ne 0) { throw ('The ordinary control did not prove the synthetic receiver ' + $label + ' ' + $p.Stderr) }
            $checks.Add([pscustomobject]@{label = $label; mode = $mode; contained = $false; proxy = $false; should_pass = $true; identity_only = $false; application_exit = $p.ExitCode})
        }
        $result.active = Set-UserLaunchServicePhase active
        $packageSid = 'S-1-15-2-1027011787-1021153272-946572483-1608475847-398691432-3817309926-2208990679'
        foreach ($mode in 'identity', 'tcp4', 'udp4', 'system-dns', 'child-other', 'proxy', 'child-proxy', 'node-tcp4', 'node-proxy', 'node-child-proxy') {
            $label = 'user-' + $mode
            $applicationExit = if ($mode -in 'identity', 'proxy', 'child-proxy', 'node-proxy', 'node-child-proxy') { 0 } else { 10 }
            $p = Invoke-Command -Session $pro -ArgumentList $mode, $label, $run -ScriptBlock {
                param($mode, $label, $run)
                $node = $mode.StartsWith('node-')
                $program = if ($node) { 'C:\BettBox-AI-Acceptance\Tools\ManagedProtectedProbe.exe' } else { 'C:\BettBox-AI-Acceptance\Tools\ManagedConnectionProbe.exe' }
                $arguments = if ($node) { @('C:\BettBox-AI-Acceptance\Tools\ManagedNodeAppContainerProbe.cjs', $mode.Substring(5), $run, $label) } else { @($mode, $run, $label) }
                $input = @{program = $program; arguments = $arguments; working_directory = $global:UserLaunchProject; allow_directory_access = $true} | ConvertTo-Json -Compress
                Invoke-BettBoxLabUserProcess -Credential $global:UserLaunchCredential -ProfileDirectory $global:UserLaunchProfile -Operation managed-launch -LabWorkspace $global:UserLaunchProject -InputText $input -TimeoutMilliseconds 45000
            }
            $result.last_process = [pscustomobject]@{label = $label; result = $p}
            $receipt = Assert-BettBoxManagedUserLaunchReceipt -ProcessResult $p -ExpectedSid $packageSid -ExpectedProfile $result.disposable_user.profile -ExpectedProject $result.workspace -ExpectedApplicationExit $applicationExit
            $identityLabel = if ($mode.StartsWith('node-')) { $label + '-identity' } else { $label }
            $token = Invoke-Command -Session $pro -ArgumentList $identityLabel -ScriptBlock { param($label); [IO.File]::ReadAllText(($global:UserLaunchProject + '\' + $label + '.started.json')) | ConvertFrom-Json }
            if (-not $token.started -or $token.appcontainer -cne $true -or $token.appcontainer_sid -cne $packageSid) { throw 'The application did not confirm the product container token' }
            if (($mode.StartsWith('node-') -or $mode -in 'child-other', 'child-proxy') -and $token.executable -cne 'C:\BettBox-AI-Acceptance\Tools\ManagedUnlistedChildProbe.exe') { throw 'The product-launched child did not use the unregistered executable' }
            $nodeEvidence = $null
            if ($mode.StartsWith('node-')) {
                $nodeEvidence = Invoke-Command -Session $pro -ArgumentList $label -ScriptBlock {
                    param($label)
                    [pscustomobject]@{startup = ([IO.File]::ReadAllText(($global:UserLaunchProject + '\' + $label + '.node-started.json')) | ConvertFrom-Json); completion = [IO.File]::ReadAllText(($global:UserLaunchProject + '\' + $label + '.node-completed'))}
                }
                if ($nodeEvidence.startup.node -notmatch '^\d+\.\d+\.\d+$' -or $nodeEvidence.startup.executable -cne 'C:\BettBox-AI-Acceptance\Tools\ManagedProtectedProbe.exe' -or $nodeEvidence.startup.mode -cne $mode.Substring(5) -or $nodeEvidence.completion -cne ('finished|' + $mode.Substring(5) + '|' + $run + '|' + $label + '|' + $applicationExit)) { throw 'The product-launched Node runtime did not confirm its completed operation' }
            }
            $checks.Add([pscustomobject]@{label = $label; mode = $mode; contained = $true; proxy = ($mode -in 'proxy', 'child-proxy', 'node-proxy', 'node-child-proxy'); should_pass = ($applicationExit -eq 0); identity_only = ($mode -ceq 'identity'); application_exit = $receipt.application_exit; appcontainer_sid = $token.appcontainer_sid; launch = $receipt; node = $nodeEvidence})
            Write-Host "Verified ordinary-user product launch $label application_exit=$($receipt.application_exit)"
        }
        $result.held = Set-UserLaunchServicePhase held
        $result.held_launch = Invoke-Command -Session $pro -ArgumentList $run -ScriptBlock {
            param($run)
            $input = @{program = 'C:\BettBox-AI-Acceptance\Tools\ManagedConnectionProbe.exe'; arguments = @('identity', $run, 'held-launch'); working_directory = $global:UserLaunchProject; allow_directory_access = $true} | ConvertTo-Json -Compress
            $p = Invoke-BettBoxLabUserProcess -Credential $global:UserLaunchCredential -ProfileDirectory $global:UserLaunchProfile -Operation managed-launch -LabWorkspace $global:UserLaunchProject -InputText $input
            $rows = @($p.Stdout -split '\r?\n' | Where-Object { $_ } | ForEach-Object { $_ | ConvertFrom-Json })
            if ($p.ExitCode -ne 2 -or $rows.Count -ne 1 -or $rows[0].status -cne 'error' -or (Test-Path -LiteralPath ($global:UserLaunchProject + '\held-launch.started.json'))) { throw 'A held ordinary-user launch must fail before application startup' }
            [pscustomobject]@{rejected_before_application_start = $true; response = $rows[0]}
        }
        $result.completed_checks = $true
    } catch {
        $result.error = $_.Exception.Message
        $result.position = $_.InvocationInfo.PositionMessage
        $result.stack = $_.ScriptStackTrace
    } finally {
        if ($pro -and $prepared.pro) {
            try {
                $result.final_status = Invoke-Command -Session $pro -ScriptBlock {
                    if ($global:UserLaunchRequestId) {
                        $p = Invoke-BettBoxLabProcess -FilePath $global:UserLaunchCli -ArgumentList '--managed-request' -InputText (@{op = 'guarded_cancel'; request_id = $global:UserLaunchRequestId} | ConvertTo-Json -Compress) -TimeoutMilliseconds 30000
                        if ($p.ExitCode -ne 0) { throw 'The final ordinary-user experiment hold failed' }
                    }
                    $p = Invoke-BettBoxLabProcess -FilePath $global:UserLaunchCli -ArgumentList '--managed-status' -TimeoutMilliseconds 12000
                    $s = $p.Stdout | ConvertFrom-Json
                    if ($p.ExitCode -ne 0 -or -not $s.daemon_online -or $s.state.phase -cne 'held' -or -not $s.state.blocked_verified -or $s.state.core_verified) { throw 'The final actual service state was not verified held' }
                    $s
                }
            } catch { $result.final_hold_error = $_.Exception.Message }
            try {
                $result.account_cleanup = Invoke-Command -Session $pro -ArgumentList $run -ScriptBlock {
                    param($run)
                    if ($global:UserLaunchAccount) {
                        $user = Get-LocalUser -Name $global:UserLaunchAccount -ErrorAction Stop
                        if ([string]$user.SID -cne $global:UserLaunchSid -or $user.Description -cne ('BettBox-AI disposable launch ' + $run)) { throw 'Disposable account cleanup ownership mismatch' }
                        Disable-LocalUser -InputObject $user
                        if ((Get-LocalUser -Name $global:UserLaunchAccount).Enabled) { throw 'The disposable account remained enabled' }
                    }
                    if ($null -ne $global:UserLaunchDnsBefore) {
                        $dns = Get-DnsClientServerAddress -InterfaceIndex $global:UserLaunchDnsInterface -AddressFamily IPv4
                        if ($global:UserLaunchDnsBefore.Count) { Set-DnsClientServerAddress -InputObject $dns -ServerAddresses $global:UserLaunchDnsBefore } else { Set-DnsClientServerAddress -InputObject $dns -ResetServerAddresses }
                    }
                    $global:UserLaunchCredential = $null
                    [pscustomobject]@{disposable_account_disabled = $true; profile_retained_for_evidence = $true; product_grants_retained_for_inspection = $true; production_cleanup_verified = $false}
                }
                if ($result.workspace) { Copy-Item -LiteralPath $result.workspace -Destination (Join-Path $output 'project') -FromSession $pro -Recurse }
                if ($result.disposable_user.profile) {
                    $logs = $result.disposable_user.profile + '\AppData\Local\BettBoxAI\ManagedLaunches'
                    $hasLogs = Invoke-Command -Session $pro -ArgumentList $logs -ScriptBlock { param($path); Test-Path -LiteralPath $path }
                    if ($hasLogs) { Copy-Item -LiteralPath $logs -Destination (Join-Path $output 'launch-logs') -FromSession $pro -Recurse }
                }
            } catch { $result.account_cleanup_error = $_.Exception.Message }
        }
        $entries = @()
        if ($rcv -and $prepared.rcv) {
            try {
                $entries = @(Invoke-Command -Session $rcv -ArgumentList $run -ScriptBlock {
                    param($run)
                    $errors = [Collections.Generic.List[string]]::new()
                    try { if ($global:UserLaunchHealth) { Stop-Job $global:UserLaunchHealth; Receive-Job $global:UserLaunchHealth -ErrorAction SilentlyContinue | Out-Null; Remove-Job $global:UserLaunchHealth } } catch { $errors.Add($_.Exception.Message) }
                    foreach ($fixtureCore in @($global:UserLaunchCores.Values)) { try { Stop-BettBoxLabCore $fixtureCore } catch { $errors.Add($_.Exception.Message) } }
                    try {
                        if ($global:UserLaunchReceiver -and -not $global:UserLaunchReceiver.HasExited) {
                            [IO.File]::WriteAllText("$global:UserLaunchReceiverRoot\receiver.stop", 'stop')
                            if (-not $global:UserLaunchReceiver.WaitForExit(5000)) { throw 'The owned ordinary-user receiver did not stop' }
                        }
                    } catch { $errors.Add($_.Exception.Message) }
                    foreach ($name in $global:UserLaunchRules) {
                        try {
                            $rule = Get-NetFirewallRule -Name $name -ErrorAction Stop
                            if ($rule.Description -cne $run -or $rule.DisplayName -cne $name) { throw 'Owned ordinary-user firewall fixture mismatch' }
                            $rule | Remove-NetFirewallRule
                            if (Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue) { throw 'An owned ordinary-user fixture rule remained' }
                        } catch { $errors.Add($_.Exception.Message) }
                    }
                    try { if ($global:UserLaunchIpv6) { Get-NetIPAddress -IPAddress $global:UserLaunchIpv6 -ErrorAction Stop | Remove-NetIPAddress -Confirm:$false } } catch { $errors.Add($_.Exception.Message) }
                    if ($errors.Count) { throw ($errors -join ' | ') }
                    if (Test-Path -LiteralPath "$global:UserLaunchReceiverRoot\receiver.jsonl") { Get-Content -LiteralPath "$global:UserLaunchReceiverRoot\receiver.jsonl" | ForEach-Object { $_ | ConvertFrom-Json } }
                })
                if ($entries.Count) { Copy-Item -LiteralPath ('C:\BettBox-AI-Lab\Protocol\' + $run) -Destination (Join-Path $output 'receiver') -FromSession $rcv -Recurse }
                foreach ($check in $checks) {
                    $matches = @($entries | Where-Object { $_.Label -ceq $check.label -or $_.Label.StartsWith($check.label + '.') })
                    if ($check.identity_only) { if ($matches.Count) { throw 'The identity-only application sent network traffic' }; continue }
                    if ($check.should_pass -and $matches.Count -lt 1) { throw ('The product-launched proxy request did not reach the receiver ' + $check.label) }
                    if (-not $check.should_pass -and $matches.Count) { throw ('Product-launched direct traffic reached the receiver ' + $check.label) }
                    $peer = if ($check.proxy) { '^192\.0\.2\.20:\d+$' } else { '^192\.0\.2\.10:\d+$' }
                    if ($check.should_pass -and @($matches | Where-Object Peer -notmatch $peer).Count) { throw ('The product-launched request used an unexpected route ' + $check.label) }
                }
                $result.receiver_evidence_verified = $true
            } catch { $result.receiver_error = $_.Exception.Message }
        }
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
    if (-not $result.success) { throw ('Managed ordinary-user launch acceptance failed. See ' + $output) }
}

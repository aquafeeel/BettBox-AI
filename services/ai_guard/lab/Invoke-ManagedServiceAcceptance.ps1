[CmdletBinding()]
param(
    [string]$Installer,
    [string]$InstallerSha256,
    [string]$ApplicationDirectory,
    [pscredential]$ProtectedCredential,
    [pscredential]$ReceiverCredential,
    [string]$OutputDirectory,
    [string]$PreservationCheckpoint,
    [switch]$ResetDisposableGuest
)

function Invoke-BettBoxManagedServiceAcceptance {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$InstallerPath,
        [Parameter(Mandatory)][string]$ExpectedInstallerSha256,
        [Parameter(Mandatory)][string]$Application,
        [Parameter(Mandatory)][pscredential]$ProCredential,
        [Parameter(Mandatory)][pscredential]$RcvCredential,
        [Parameter(Mandatory)][string]$EvidenceDirectory,
        [string]$ExistingPreservationCheckpoint,
        [switch]$RestoreCleanDisposableGuest
    )
    $ErrorActionPreference = 'Stop'
    if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'The finite Hyper-V lab run requires an administrator PowerShell on the host'
    }
    if (-not $RestoreCleanDisposableGuest) { throw 'Explicit RestoreCleanDisposableGuest is required before resetting the disposable protected VM' }
    if ($ExpectedInstallerSha256 -cnotmatch '^[0-9a-f]{64}$') { throw 'An explicit installer SHA256 is required' }
    . (Join-Path $PSScriptRoot '..\package-lab-windows.ps1')
    . (Join-Path $PSScriptRoot 'Managed-LabHelpers.ps1')
    $bundle = Test-BettBoxAILabBundle -Directory $Application
    $setup = Get-Item -LiteralPath $InstallerPath
    if ($setup.PSIsContainer -or $setup.Name -cnotmatch '^BettBox-AI-LabAcceptance-[0-9.]+-windows-amd64-[0-9a-f]{7}-setup\.exe$' -or
        (Get-FileHash -LiteralPath $setup.FullName -Algorithm SHA256).Hash.ToLowerInvariant() -cne $ExpectedInstallerSha256 -or
        -not $setup.Name.Contains($bundle.Manifest.source_commit.Substring(0, 7))) { throw 'The lab installer does not match its explicit source identity and SHA256' }
    $fixture = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..\..\core\testdata\ai_vm_chain.json'))
    $candidate = [IO.File]::ReadAllText($fixture, [Text.Encoding]::UTF8)
    $request = New-BettBoxManagedLabRequest -Candidate $candidate -Programs @('C:\BettBox-AI-Acceptance\Tools\ManagedProtectedProbe.exe')
    $receiverCore = Join-Path $bundle.Root 'BettboxCore.exe'
    $receiverCoreHash = (Get-FileHash -LiteralPath $receiverCore -Algorithm SHA256).Hash.ToLowerInvariant()
    $id = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ')
    $evidenceRoot = [IO.Path]::GetFullPath($EvidenceDirectory)
    $output = Join-Path $evidenceRoot ("managed-$id")
    if (Test-Path -LiteralPath $output) { throw 'The evidence run directory already exists' }
    $mutex = [Threading.Mutex]::new($false, 'Global\BettBoxAIManagedLabAcceptance')
    $locked = $false
    $pro = $null
    $rcv = $null
    $enrolled = $false
    $receiverPrepared = $false
    $proFilesPrepared = $false
    $checks = [Collections.Generic.List[object]]::new()
    $result = [ordered]@{schema = 1; success = $false; run = $id; source_commit = $bundle.Manifest.source_commit; installer_sha256 = $ExpectedInstallerSha256; receiver_core_sha256 = $receiverCoreHash; synthetic_exit = '8.8.8.8'; real_accounts_used = $false}
    try {
        $locked = $mutex.WaitOne(0)
        if (-not $locked) { throw 'Another managed lab run is active' }
        $proVm = Get-VM -Id ([guid]'0a66a0bb-375e-4e37-91b3-9161edd29c14')
        $rcvVm = Get-VM -Id ([guid]'68931a5d-f6e4-45dd-9f2f-0a935815d5e6')
        if ($proVm.Name -cne 'BettBox-AI-Test-Pro' -or $rcvVm.Name -cne 'BettBox-AI-Receiver' -or
            (Get-VMSwitch -Name BettBox-AI-Isolated-Lab).SwitchType -ne 'Private') { throw 'Unexpected fixed Hyper-V lab identity' }
        foreach ($vm in $proVm, $rcvVm) {
            $adapters = @(Get-VMNetworkAdapter -VM $vm)
            if ($adapters.Count -ne 1) { throw 'Unexpected VM network adapter count' }
            $detachedProtectedBaseline = $vm.Id -eq $proVm.Id -and [string]::IsNullOrEmpty($adapters[0].SwitchName)
            if ($adapters[0].SwitchName -cne 'BettBox-AI-Isolated-Lab' -and -not $detachedProtectedBaseline) { throw 'Unexpected VM network attachment' }
        }
        if ($rcvVm.State -ne 'Running' -or $proVm.CheckpointType -ne 'Standard') { throw 'Receiver must be running and protected VM must use standard checkpoints' }
        $baseline = @(Get-VMSnapshot -VM $proVm | Where-Object { $_.Name -ceq 'Clean-Windows-Offline-Test-Binaries' })
        if ($baseline.Count -ne 1) { throw 'The named clean disposable baseline is missing or ambiguous' }
        New-Item -ItemType Directory -Path $output | Out-Null
        $result.baseline_snapshot_id = [string]$baseline[0].Id
        $result.protected_vm_id = [string]$proVm.Id
        $result.receiver_vm_id = [string]$rcvVm.Id
        Write-Host 'Preserving current protected guest before restoring its clean lab checkpoint'
        if ($ExistingPreservationCheckpoint) {
            $preserved = Wait-BettBoxManagedLabCheckpoint -VMId $proVm.Id -Name $ExistingPreservationCheckpoint
            $result.reused_preservation_checkpoint = $true
        } else {
            Checkpoint-VM -VM $proVm -SnapshotName ("Managed-Before-$id")
            $preserved = Wait-BettBoxManagedLabCheckpoint -VMId $proVm.Id -Name ("Managed-Before-$id")
            $result.reused_preservation_checkpoint = $false
        }
        $result.preserved_snapshot_id = [string]$preserved.Id
        $result.preserved_snapshot_name = $preserved.Name
        [IO.File]::WriteAllText((Join-Path $output 'preserved-state.json'), ($result | ConvertTo-Json -Depth 5), [Text.UTF8Encoding]::new($false))
        Restore-VMSnapshot -VMSnapshot $baseline[0] -Confirm:$false
        $restoredAdapters = @(Get-VMNetworkAdapter -VMName 'BettBox-AI-Test-Pro')
        if ($restoredAdapters.Count -ne 1 -or $restoredAdapters[0].MacAddress -cne '00155D017E0A' -or
            ($restoredAdapters[0].SwitchName -and $restoredAdapters[0].SwitchName -cne 'BettBox-AI-Isolated-Lab')) { throw 'Unexpected restored baseline adapter' }
        Connect-VMNetworkAdapter -VMNetworkAdapter $restoredAdapters[0] -SwitchName 'BettBox-AI-Isolated-Lab'
        if ((Get-VM -Id $proVm.Id).State -ne 'Running') { Start-VM -VM $proVm | Out-Null }
        $until = [DateTime]::UtcNow.AddMinutes(3)
        do {
            try { $pro = New-PSSession -VMId $proVm.Id -Credential $ProCredential -ErrorAction Stop }
            catch { if ([DateTime]::UtcNow -ge $until) { throw }; Start-Sleep -Seconds 3 }
        } until ($null -ne $pro)
        $rcv = New-PSSession -VMId $rcvVm.Id -Credential $RcvCredential
        Write-Host 'Preparing the restored baseline on its single private lab adapter without a gateway'
        $result.network_preparation = Invoke-Command -Session $pro -ScriptBlock {
            $global:ErrorActionPreference = 'Stop'
            if ($env:COMPUTERNAME -cne 'AI-GUARD-PRO' -or @((Get-NetRoute) | Where-Object { $_.DestinationPrefix -in '0.0.0.0/0', '::/0' }).Count) { throw 'Unexpected guest identity or default route before baseline preparation' }
            $adapters = @(Get-NetAdapter)
            if ($adapters.Count -ne 1 -or $adapters[0].MacAddress.Replace('-', '') -cne '00155D017E0A') { throw 'Unexpected guest adapter before baseline preparation' }
            $index = $adapters[0].InterfaceIndex
            $before = @(Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -ne '127.0.0.1' })
            if (@($before | Where-Object { $_.InterfaceIndex -ne $index -or ($_.IPAddress -cne '192.0.2.10' -and $_.IPAddress -notmatch '^169\.254\.\d{1,3}\.\d{1,3}$') }).Count) { throw 'Unexpected existing baseline IPv4 address' }
            Set-NetIPInterface -InterfaceIndex $index -AddressFamily IPv4 -Dhcp Disabled
            foreach ($address in @(Get-NetIPAddress -InterfaceIndex $index -AddressFamily IPv4)) {
                if ($address.IPAddress -match '^169\.254\.') { Remove-NetIPAddress -InputObject $address -Confirm:$false }
                elseif ($address.IPAddress -cne '192.0.2.10' -or $address.PrefixLength -ne 24) { throw 'Unexpected existing fixed baseline address' }
            }
            if (-not (Get-NetIPAddress -InterfaceIndex $index -AddressFamily IPv4 -IPAddress 192.0.2.10 -ErrorAction SilentlyContinue)) {
                New-NetIPAddress -InterfaceIndex $index -AddressFamily IPv4 -IPAddress 192.0.2.10 -PrefixLength 24 | Out-Null
            }
            $until = [DateTime]::UtcNow.AddSeconds(15)
            do {
                $ready = @(Get-NetIPAddress -InterfaceIndex $index -AddressFamily IPv4 | Where-Object { $_.IPAddress -ceq '192.0.2.10' -and $_.PrefixLength -eq 24 -and $_.AddressState -eq 'Preferred' })
                if ($ready.Count -eq 1) { break }
                Start-Sleep -Milliseconds 250
            } while ([DateTime]::UtcNow -lt $until)
            if ($ready.Count -ne 1) { throw 'Static lab IPv4 did not become ready' }
            if (@((Get-NetRoute) | Where-Object { $_.DestinationPrefix -in '0.0.0.0/0', '::/0' }).Count) { throw 'Unexpected default route after baseline preparation' }
            [pscustomobject]@{computer = $env:COMPUTERNAME; adapter_mac = $adapters[0].MacAddress; address = '192.0.2.10/24'; default_routes = 0; prior_addresses = @($before | Select-Object IPAddress, PrefixLength)}
        }
        foreach ($pair in @(@($pro, 'AI-GUARD-PRO', '192.0.2.10', 'C:\BettBox-AI-Acceptance'), @($rcv, 'AI-GUARD-RCV', '192.0.2.20', 'C:\BettBox-AI-Lab'))) {
            # The first command in either guest is read-only isolation validation.
            Invoke-Command -Session $pair[0] -ArgumentList $pair[1], $pair[2] -ScriptBlock {
                param($name, $address)
                $global:ErrorActionPreference = 'Stop'
                $ips = @(Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -ne '127.0.0.1' })
                if ($env:COMPUTERNAME -cne $name -or $name -cnotin @('AI-GUARD-PRO', 'AI-GUARD-RCV') -or
                    @((Get-NetRoute) | Where-Object { $_.DestinationPrefix -in '0.0.0.0/0', '::/0' }).Count -ne 0 -or
                    $ips.Count -ne 1 -or $ips[0].IPAddress -cne $address -or $ips[0].PrefixLength -ne 24) {
                    throw 'The disposable guest is not on its fixed offline network'
                }
            }
            Invoke-Command -Session $pair[0] -ArgumentList $pair[3], $id -ScriptBlock {
                param($root, $run)
                New-Item -ItemType Directory -Path "$root\Tools", "$root\Chain\$run" -Force | Out-Null
                Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned -Force
            }
            if ($pair[1] -ceq 'AI-GUARD-PRO') { $proFilesPrepared = $true }
            foreach ($name in 'Invoke-LabProcess.ps1', 'Managed-LabHelpers.ps1') {
                Copy-Item -LiteralPath (Join-Path $PSScriptRoot $name) -Destination ($pair[3] + '\Tools\' + $name) -ToSession $pair[0] -Force
            }
        }
        $result.initial_guest = Invoke-Command -Session $pro -ScriptBlock {
            $ErrorActionPreference = 'Stop'
            if (Get-Service BettBoxAIGuardService -ErrorAction SilentlyContinue) { throw 'Clean baseline unexpectedly contains a guard service' }
            if (Test-Path 'HKLM:\SOFTWARE\BettBoxAI\Guard') { throw 'Clean baseline unexpectedly contains enrollment' }
            if (@(Get-NetFirewallRule | Where-Object { $_.DisplayName -like 'BettBoxAI*' }).Count) { throw 'Clean baseline unexpectedly contains protection rules' }
            if (Test-Path 'C:\Program Files\BettBox-AI Lab Acceptance') { throw 'Clean baseline unexpectedly contains this application' }
            if (Get-NetTCPConnection -LocalPort 17890 -State Listen -ErrorAction SilentlyContinue) { throw 'Managed proxy port is occupied' }
            . 'C:\BettBox-AI-Acceptance\Tools\Invoke-LabProcess.ps1'
            foreach ($name in 'ManagedProtectedProbe', 'ManagedUnprotectedProbe') {
                Copy-Item -LiteralPath 'C:\Windows\System32\curl.exe' -Destination "C:\BettBox-AI-Acceptance\Tools\$name.exe"
            }
            [pscustomobject]@{computer = $env:COMPUTERNAME; boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o'); clean = $true}
        }
        Invoke-Command -Session $rcv -ScriptBlock {
            foreach ($port in 18765, 19080, 19081) {
                if (Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue) { throw "Receiver fixture port is occupied $port" }
            }
            if (Get-Process BettBoxAILabCore -ErrorAction SilentlyContinue) { throw 'An earlier receiver core needs inspection' }
        }
        Copy-Item -LiteralPath $receiverCore -Destination 'C:\BettBox-AI-Lab\Tools\BettBoxAILabCore.exe' -ToSession $rcv -Force
        foreach ($name in 'Invoke-LabCore.ps1', 'managed-receiver.ps1') {
            Copy-Item -LiteralPath (Join-Path $PSScriptRoot $name) -Destination ('C:\BettBox-AI-Lab\Tools\' + $name) -ToSession $rcv -Force
        }
        $receiverPrepared = $true
        Write-Host 'Starting the run-owned receiver and two synthetic SOCKS nodes'
        Invoke-Command -Session $rcv -ArgumentList $id, $receiverCoreHash -ScriptBlock {
            param($run, $expectedHash)
            $global:ErrorActionPreference = 'Stop'
            if ((Get-FileHash 'C:\BettBox-AI-Lab\Tools\BettBoxAILabCore.exe' -Algorithm SHA256).Hash.ToLowerInvariant() -cne $expectedHash) { throw 'Receiver core hash mismatch' }
            . 'C:\BettBox-AI-Lab\Tools\Invoke-LabCore.ps1'
            $global:BettBoxLabCores = @{}
            $global:ManagedLabFirewall = @()
            $global:ManagedLabReceiver = $null
            foreach ($role in 'airport', 'residential') {
                $nodeDirectory = "C:\BettBox-AI-Lab\Chain\$run\$role"
                New-Item -ItemType Directory -Path $nodeDirectory | Out-Null
                $port = if ($role -ceq 'airport') { 19080 } else { 19081 }
                $auth = if ($role -ceq 'airport') { 'lab-airport:airport-fixture' } else { 'lab-residential:residential-fixture' }
                $config = @{'mixed-port' = $port; 'allow-lan' = $true; 'bind-address' = '192.0.2.20'; authentication = @($auth); mode = 'rule'; 'log-level' = 'debug'; ipv6 = $false; dns = @{enable = $false}; rules = @('MATCH,DIRECT')}
                [IO.File]::WriteAllText("$nodeDirectory\config.json", ($config | ConvertTo-Json -Depth 8), [Text.UTF8Encoding]::new($false))
            }
            [IO.File]::WriteAllText("C:\BettBox-AI-Lab\Chain\$run\synthetic-ip.txt", '8.8.8.8')
            foreach ($rule in @(@('socks', 19080, 'C:\BettBox-AI-Lab\Tools\BettBoxAILabCore.exe'), @('http', 18765, 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'))) {
                $name = "BettBoxAI-Lab-Managed-$run-$($rule[0])"
                if (Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue) { throw 'A run-owned receiver rule already exists' }
                New-NetFirewallRule -Name $name -DisplayName $name -Description $run -Direction Inbound -Action Allow -Protocol TCP -LocalAddress 192.0.2.20 -LocalPort $rule[1] -RemoteAddress 192.0.2.10,192.0.2.20 -Program $rule[2] -Profile Any | Out-Null
                $global:ManagedLabFirewall += $name
            }
            $global:ManagedLabReceiver = Start-Job -FilePath 'C:\BettBox-AI-Lab\Tools\managed-receiver.ps1' -ArgumentList $run
            foreach ($role in 'airport', 'residential') { $global:BettBoxLabCores[$role] = Start-BettBoxLabCore -Role $role -RunId $run }
        }
        $guestSetup = "C:\BettBox-AI-Acceptance\Chain\$id\lab-setup.exe"
        Write-Host 'Installing the verified lab package and managed protection service'
        Copy-Item -LiteralPath $setup.FullName -Destination $guestSetup -ToSession $pro
        $result.install = Invoke-Command -Session $pro -ArgumentList $guestSetup, $ExpectedInstallerSha256, $bundle.Manifest.source_commit, $id -ScriptBlock {
            param($setupPath, $expectedHash, $commit, $run)
            $ErrorActionPreference = 'Stop'
            . 'C:\BettBox-AI-Acceptance\Tools\Invoke-LabProcess.ps1'
            if ((Get-FileHash -LiteralPath $setupPath -Algorithm SHA256).Hash.ToLowerInvariant() -cne $expectedHash) { throw 'Guest installer hash mismatch' }
            $installed = Invoke-BettBoxLabProcess -FilePath $setupPath -ArgumentList @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', '/SP-', "/LOG=C:\BettBox-AI-Acceptance\Chain\$run\install.log") -TimeoutMilliseconds 180000
            if ($installed.ExitCode -ne 0) { throw "Lab setup failed with exit $($installed.ExitCode)" }
            $backend = 'C:\Program Files\BettBox-AI Lab Acceptance\claudeguard'
            $manifest = Get-Content -LiteralPath "$backend\build-info.json" -Raw | ConvertFrom-Json
            if ($manifest.source_commit -cne $commit -or $manifest.source_dirty -cne $false -or $manifest.lab_acceptance -cne $true) { throw 'Installed backend provenance mismatch' }
            foreach ($property in $manifest.sha256.PSObject.Properties) {
                if ((Get-FileHash -LiteralPath (Join-Path $backend $property.Name) -Algorithm SHA256).Hash.ToLowerInvariant() -cne $property.Value) { throw 'Installed backend file hash mismatch' }
            }
            if (Get-Service BettBoxAIGuardService -ErrorAction SilentlyContinue) { throw 'Setup unexpectedly registered a service' }
            $service = Invoke-BettBoxLabProcess -FilePath "$backend\claudeguard-daemon.exe" -ArgumentList @('--install-managed-service') -TimeoutMilliseconds 30000
            if ($service.ExitCode -ne 0) { throw "Managed service installation failed $($service.Stderr)" }
            [pscustomobject]@{setup_exit = $installed.ExitCode; service_exit = $service.ExitCode; commit = $manifest.source_commit; file_hashes_verified = @($manifest.sha256.PSObject.Properties).Count}
        }
        function Initialize-ManagedLabSession {
            Invoke-Command -Session $pro -ScriptBlock {
                $global:ErrorActionPreference = 'Stop'
                Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned -Force
                . 'C:\BettBox-AI-Acceptance\Tools\Invoke-LabProcess.ps1'
                $global:ManagedLabCli = 'C:\Program Files\BettBox-AI Lab Acceptance\claudeguard\claudeguard-cli.exe'
                function global:Invoke-ManagedLabCli($Body) {
                    $process = Invoke-BettBoxLabProcess -FilePath $global:ManagedLabCli -ArgumentList @('--managed-request') -InputText ($Body | ConvertTo-Json -Compress -Depth 20) -TimeoutMilliseconds 25000
                    if ($process.ExitCode -ne 0) { throw "Managed command failed $($process.Stdout) $($process.Stderr)" }
                    return ($process.Stdout | ConvertFrom-Json)
                }
            }
        }
        function Get-ManagedLabStatus {
            return Invoke-Command -Session $pro -ScriptBlock {
                $process = Invoke-BettBoxLabProcess -FilePath $global:ManagedLabCli -ArgumentList @('--managed-status') -TimeoutMilliseconds 10000
                if ($process.ExitCode -ne 0) { throw 'Managed service status is unavailable' }
                return ($process.Stdout | ConvertFrom-Json)
            }
        }
        function Wait-ManagedLabPhase([string]$Phase, [int]$Seconds = 70) {
            $deadline = [DateTime]::UtcNow.AddSeconds($Seconds)
            do {
                try {
                    $status = Get-ManagedLabStatus
                    if ($status.daemon_online -and $status.state.phase -ceq $Phase -and
                        (($Phase -ceq 'active' -and $status.state.core_verified -and -not $status.state.blocked_verified) -or
                        ($Phase -cne 'active' -and $status.state.blocked_verified -and -not $status.state.core_verified))) { return $status }
                } catch { if ([DateTime]::UtcNow -ge $deadline) { throw } }
                Start-Sleep -Milliseconds 500
            } while ([DateTime]::UtcNow -lt $deadline)
            throw "Managed service did not reach verified phase $Phase"
        }
        function Wait-ManagedLabOnline {
            $deadline = [DateTime]::UtcNow.AddSeconds(25)
            do {
                try {
                    $status = Get-ManagedLabStatus
                    if ($status.daemon_online -and $status.state.phase -ceq 'unconfigured' -and $status.state.lab_build) { return $status }
                } catch { if ([DateTime]::UtcNow -ge $deadline) { throw } }
                Start-Sleep -Milliseconds 300
            } while ([DateTime]::UtcNow -lt $deadline)
            throw 'The newly installed lab service did not report an unconfigured lab runtime'
        }
        function Get-ManagedLabCoreIdentity([bool]$AllowMissing = $false) {
            Invoke-Command -Session $pro -ArgumentList $AllowMissing -ScriptBlock {
                param($allowMissing)
                $owned = @(Get-CimInstance Win32_Process -Filter "Name='BettBoxAIGuardedCore.exe'")
                if ($owned.Count -eq 0 -and $allowMissing) { return $null }
                if ($owned.Count -ne 1 -or $owned[0].ExecutablePath -cne 'C:\ProgramData\BettBoxAI-Guard\managed\runtime\BettBoxAIGuardedCore.exe' -or $owned[0].CommandLine -notmatch '--managed-stdio') { throw 'Unexpected managed core identity' }
                [pscustomobject]@{pid=[long]$owned[0].ProcessId;created=$owned[0].CreationDate.ToUniversalTime().ToString('o')}
            }
        }
        function Invoke-ManagedLabProbe([string]$Label, [bool]$Protected, [bool]$Proxy, [bool]$ShouldPass, [bool]$Tunnel = $false) {
            $probe = Invoke-Command -Session $pro -ArgumentList $Label, $Protected, $Proxy, $id, $Tunnel -ScriptBlock {
                param($label, $protected, $proxy, $run, $tunnel)
                if ($label -cnotmatch '^[a-z][a-z0-9-]+$' -or ($tunnel -and -not $proxy)) { throw 'Invalid probe label or tunnel mode' }
                $name = if ($protected) { 'ManagedProtectedProbe' } else { 'ManagedUnprotectedProbe' }
                $arguments = @('--silent', '--show-error', '--fail', '--connect-timeout', '2', '--max-time', '3')
                if ($proxy) { $arguments += @('--proxy', 'http://127.0.0.1:17890', '--noproxy', 'localhost') }
                else { $arguments += @('--noproxy', '*') }
                if ($tunnel) { $arguments += '--proxytunnel' }
                $arguments += "http://192.0.2.20:18765/$label"
                $folder = "C:\BettBox-AI-Acceptance\Chain\$run"
                $process = Invoke-BettBoxLabProcess -FilePath "C:\BettBox-AI-Acceptance\Tools\$name.exe" -ArgumentList $arguments -TimeoutMilliseconds 7000 -OutputFile "$folder\$label.out" -ErrorFile "$folder\$label.err"
                [pscustomobject]@{Label = $label; Protected = $protected; Proxy = $proxy; ExitCode = $process.ExitCode; Body = $process.Stdout}
            }
            $check = [pscustomobject]@{Label = $Label; Protected = $Protected; Proxy = $Proxy; Tunnel = $Tunnel; ShouldPass = $ShouldPass; ExitCode = $probe.ExitCode; Body = $probe.Body}
            $checks.Add($check)
            if (($probe.ExitCode -eq 0) -ne $ShouldPass) { throw "Managed probe failed its expected result $Label, exit $($probe.ExitCode)" }
            Write-Host "Verified $Label"
        }
        function Test-ManagedLabPortReservation([string]$Label) {
            $record = Invoke-Command -Session $pro -ScriptBlock {
                if (Get-CimInstance Win32_Process -Filter "Name='BettBoxAIGuardedCore.exe'") { throw 'Bind reservation checks require the trusted core to be absent' }
                $checks = @()
                foreach ($protocol in 'TCP', 'UDP') {
                    foreach ($address in '127.0.0.1', '0.0.0.0', '::1', '::') {
                        $ip = [Net.IPAddress]::Parse($address)
                        $type = if ($protocol -ceq 'TCP') { [Net.Sockets.SocketType]::Stream } else { [Net.Sockets.SocketType]::Dgram }
                        $transport = if ($protocol -ceq 'TCP') { [Net.Sockets.ProtocolType]::Tcp } else { [Net.Sockets.ProtocolType]::Udp }
                        foreach ($port in 17890, 17891) {
                            $socket = [Net.Sockets.Socket]::new($ip.AddressFamily, $type, $transport)
                            $errorCode = 0
                            $bound = $false
                            try {
                                $socket.ExclusiveAddressUse = $true
                                try { $socket.Bind([Net.IPEndPoint]::new($ip, $port)); $bound = $true }
                                catch {
                                    $exception = $_.Exception
                                    while ($exception.InnerException) { $exception = $exception.InnerException }
                                    if ($exception -isnot [Net.Sockets.SocketException]) { throw }
                                    $errorCode = $exception.NativeErrorCode
                                }
                                if ($port -eq 17890 -and ($bound -or $errorCode -ne 10013)) { throw "Untrusted reserved bind was not denied by policy $protocol $address $errorCode" }
                                if ($port -eq 17891 -and -not $bound) { throw "Ordinary bind positive control failed $protocol $address $errorCode" }
                                $checks += [pscustomobject]@{protocol=$protocol;address=$address;port=$port;bound=$bound;error_code=$errorCode}
                            } finally { $socket.Dispose() }
                        }
                    }
                }
                [pscustomobject]@{success=$true;checks=$checks}
            }
            if (-not $record.success -or $record.checks.Count -ne 16) { throw 'Incomplete managed bind reservation proof' }
            $result["${Label}_bind_reservation"] = $record
            Write-Host "Verified $Label bind reservation and ordinary-port controls"
        }
        Initialize-ManagedLabSession
        $result.initial_service = Wait-ManagedLabOnline
        $enrolled = $true
        $result.initial_runtime_prepared = Invoke-Command -Session $pro -ArgumentList $bundle.Manifest.sha256.'BettBoxAIGuardedCore.exe' -ScriptBlock {
            param($expectedHash)
            $runtime = 'C:\ProgramData\BettBoxAI-Guard\managed\runtime\BettBoxAIGuardedCore.exe'
            if (-not (Test-Path -LiteralPath $runtime -PathType Leaf)) { throw 'Runtime core was not staged before the first guarded request' }
            $hash = (Get-FileHash -LiteralPath $runtime -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($hash -cne $expectedHash) { throw 'The staged runtime core does not match the installed manifest' }
            if (@(Get-CimInstance Win32_Process -Filter "Name='BettBoxAIGuardedCore.exe'").Count -or
                @(Get-NetTCPConnection -LocalPort 17890 -State Listen -ErrorAction SilentlyContinue).Count -or
                @(Get-NetUDPEndpoint -LocalPort 17890 -ErrorAction SilentlyContinue).Count) { throw 'Unconfigured preparation unexpectedly launched a core or occupied its port' }
            [pscustomobject]@{staged_before_first_transaction=$true;sha256=$hash;bytes=(Get-Item -LiteralPath $runtime).Length;core_running=$false;listener_present=$false}
        }
        $result.preexisting_listener_conflicts = Invoke-Command -Session $pro -ScriptBlock {
            # Both conflicting sockets must exist before the first reservation.
            $global:ManagedLabConflictSockets = @{}
            try {
                foreach ($protocol in 'TCP', 'UDP') {
                    $type = if ($protocol -ceq 'TCP') { [Net.Sockets.SocketType]::Stream } else { [Net.Sockets.SocketType]::Dgram }
                    $transport = if ($protocol -ceq 'TCP') { [Net.Sockets.ProtocolType]::Tcp } else { [Net.Sockets.ProtocolType]::Udp }
                    $socket = [Net.Sockets.Socket]::new([Net.Sockets.AddressFamily]::InterNetwork, $type, $transport)
                    $global:ManagedLabConflictSockets[$protocol] = $socket
                    $socket.ExclusiveAddressUse = $true
                    $socket.Bind([Net.IPEndPoint]::new([Net.IPAddress]::Loopback, 17890))
                    if ($protocol -ceq 'TCP') { $socket.Listen(1) }
                }
                [pscustomobject]@{tcp=[string]$global:ManagedLabConflictSockets['TCP'].LocalEndPoint;udp=[string]$global:ManagedLabConflictSockets['UDP'].LocalEndPoint}
            } catch {
                foreach ($socket in @($global:ManagedLabConflictSockets.Values)) { $socket.Dispose() }
                $global:ManagedLabConflictSockets = @{}
                throw
            }
        }
        foreach ($protocol in 'TCP', 'UDP') {
            $kind = $protocol.ToLowerInvariant()
            $conflictBegin = Invoke-Command -Session $pro -ArgumentList $request -ScriptBlock { param($r); Invoke-ManagedLabCli @{op = 'guarded_begin'; request = $r} }
            $conflictBlocked = Assert-BettBoxManagedLabReceipt -Response $conflictBegin -Request $request -Phase blocked
            try {
                $result["listener_${kind}_bound"] = Invoke-Command -Session $pro -ArgumentList $protocol -ScriptBlock {
                    param($protocol)
                    if (-not $global:ManagedLabConflictSockets.ContainsKey($protocol)) { throw 'Missing owned pre-existing conflict socket' }
                    [pscustomobject]@{protocol = $protocol; endpoint = [string]$global:ManagedLabConflictSockets[$protocol].LocalEndPoint}
                }
                $failure = Invoke-Command -Session $pro -ArgumentList $conflictBlocked -ScriptBlock {
                    param($receipt)
                    $body = @{op = 'guarded_apply'; receipt = $receipt} | ConvertTo-Json -Compress -Depth 12
                    $call = Invoke-BettBoxLabProcess -FilePath $global:ManagedLabCli -ArgumentList '--managed-request' -InputText $body -TimeoutMilliseconds 25000
                    [pscustomobject]@{exit_code = $call.ExitCode; response = ($call.Stdout | ConvertFrom-Json)}
                }
                if ($failure.exit_code -eq 0 -or $failure.response.status -cne 'error') { throw 'A managed listener failure was incorrectly accepted' }
                $result["listener_${kind}_apply"] = $failure
                $result["listener_${kind}_hold"] = Wait-ManagedLabPhase held -Seconds 15
                Invoke-Command -Session $pro -ArgumentList $protocol -ScriptBlock {
                    param($protocol)
                    if (Get-CimInstance Win32_Process -Filter "Name='BettBoxAIGuardedCore.exe'") { throw 'A failed managed core remained running' }
                    if ($protocol -ceq 'UDP' -and (Get-NetTCPConnection -LocalPort 17890 -State Listen -ErrorAction SilentlyContinue)) { throw 'A failed mixed listener left its TCP socket open' }
                }
                Invoke-ManagedLabProbe "listener-conflict-$protocol-direct".ToLowerInvariant() $true $false $false
                Invoke-ManagedLabProbe "listener-conflict-$protocol-proxy".ToLowerInvariant() $true $true $false
                Invoke-ManagedLabProbe "listener-conflict-$protocol-ordinary".ToLowerInvariant() $false $false $true
            } finally {
                Invoke-Command -Session $pro -ArgumentList $protocol -ScriptBlock {
                    param($protocol)
                    if ($global:ManagedLabConflictSockets.ContainsKey($protocol)) { $global:ManagedLabConflictSockets[$protocol].Dispose(); $global:ManagedLabConflictSockets.Remove($protocol) }
                }
            }
            $request = New-BettBoxManagedLabRequest -Candidate $candidate -Programs @('C:\BettBox-AI-Acceptance\Tools\ManagedProtectedProbe.exe')
        }
        Test-ManagedLabPortReservation initial-held
        $begin = Invoke-Command -Session $pro -ArgumentList $request -ScriptBlock { param($r); Invoke-ManagedLabCli @{op = 'guarded_begin'; request = $r} }
        $blocked = Assert-BettBoxManagedLabReceipt -Response $begin -Request $request -Phase blocked
        $result.begin = $begin
        Invoke-ManagedLabProbe before-commit-direct $true $false $false
        Invoke-ManagedLabProbe before-commit-proxy $true $true $false
        Invoke-ManagedLabProbe before-commit-ordinary $false $false $true
        $apply = Invoke-Command -Session $pro -ArgumentList $blocked -ScriptBlock { param($r); Invoke-ManagedLabCli @{op = 'guarded_apply'; receipt = $r} }
        $applied = Assert-BettBoxManagedLabReceipt -Response $apply -Request $request -Phase applied -BootId $blocked.service_boot_id -Generation $blocked.generation
        $result.apply = $apply
        Invoke-ManagedLabProbe applied-proxy-held $true $true $false
        $commit = Invoke-Command -Session $pro -ArgumentList $applied -ScriptBlock { param($r); Invoke-ManagedLabCli @{op = 'guarded_commit'; receipt = $r} }
        $null = Assert-BettBoxManagedLabReceipt -Response $commit -Request $request -Phase committed -BootId $blocked.service_boot_id -Generation $blocked.generation
        $result.commit = $commit
        $result.initial_active = Wait-ManagedLabPhase active
        Invoke-ManagedLabProbe healthy-protected $true $true $true
        Invoke-ManagedLabProbe healthy-tunnel $true $true $true $true
        Invoke-ManagedLabProbe healthy-unlisted-proxy $false $true $true
        Invoke-ManagedLabProbe healthy-unlisted-tunnel $false $true $true $true
        Invoke-ManagedLabProbe healthy-direct-blocked $true $false $false
        Invoke-ManagedLabProbe healthy-ordinary $false $false $true
        foreach ($role in 'residential', 'airport') {
            $before = Get-ManagedLabCoreIdentity
            Invoke-Command -Session $rcv -ArgumentList $role -ScriptBlock { param($r); Stop-BettBoxLabCore $global:BettBoxLabCores[$r]; $global:BettBoxLabCores.Remove($r) }
            Invoke-ManagedLabProbe "$role-first-request" $true $true $false
            Invoke-ManagedLabProbe "$role-tunnel-first-request" $true $true $false $true
            Invoke-ManagedLabProbe "$role-unlisted-first-request" $false $true $false
            Invoke-ManagedLabProbe "$role-unlisted-tunnel-first-request" $false $true $false $true
            Invoke-ManagedLabProbe "$role-direct-blocked" $true $false $false
            Invoke-ManagedLabProbe "$role-ordinary" $false $false $true
            $result["${role}_fault"] = Wait-ManagedLabPhase recovering
            $held = Get-ManagedLabCoreIdentity $true
            if ($held -and $held.pid -eq $before.pid -and $held.created -ceq $before.created) { throw 'A pre-fault managed core survived the verified hold' }
            Invoke-ManagedLabProbe "$role-held-proxy" $true $true $false
            Invoke-Command -Session $rcv -ArgumentList $role, $id -ScriptBlock { param($r, $run); $global:BettBoxLabCores[$r] = Start-BettBoxLabCore -Role $r -RunId $run }
            $result["${role}_recovered"] = Wait-ManagedLabPhase active
            $after = Get-ManagedLabCoreIdentity
            if ($after.pid -eq $before.pid -and $after.created -ceq $before.created) { throw 'A recovered managed core reused the pre-fault process' }
            $result["${role}_core_identity"] = [pscustomobject]@{before=$before;held=$held;after=$after}
            Invoke-ManagedLabProbe "$role-restored" $true $true $true
            Invoke-ManagedLabProbe "$role-tunnel-restored" $true $true $true $true
            Invoke-ManagedLabProbe "$role-unlisted-restored" $false $true $true
            Invoke-ManagedLabProbe "$role-unlisted-tunnel-restored" $false $true $true $true
        }
        Invoke-Command -Session $rcv -ArgumentList $id -ScriptBlock { param($run); [IO.File]::WriteAllText("C:\BettBox-AI-Lab\Chain\$run\synthetic-ip.txt", '1.1.1.1') }
        $result.ip_mismatch = Wait-ManagedLabPhase recovering
        Invoke-ManagedLabProbe changed-ip-held $true $true $false
        Invoke-ManagedLabProbe changed-ip-ordinary $false $false $true
        Start-Sleep -Seconds 6
        $mismatch = Get-ManagedLabStatus
        if ($mismatch.state.phase -cne 'recovering' -or -not $mismatch.state.blocked_verified -or $mismatch.state.observed_ip -cne '1.1.1.1') { throw 'Changed synthetic exit was unexpectedly released' }
        Invoke-Command -Session $rcv -ArgumentList $id -ScriptBlock { param($run); [IO.File]::WriteAllText("C:\BettBox-AI-Lab\Chain\$run\synthetic-ip.txt", '8.8.8.8') }
        $result.ip_recovered = Wait-ManagedLabPhase active
        Invoke-ManagedLabProbe pinned-ip-restored $true $true $true
        $result.core_crash = Invoke-Command -Session $pro -ScriptBlock {
            $owned = @(Get-CimInstance Win32_Process -Filter "Name='BettBoxAIGuardedCore.exe'")
            if ($owned.Count -ne 1 -or $owned[0].ExecutablePath -cne 'C:\ProgramData\BettBoxAI-Guard\managed\runtime\BettBoxAIGuardedCore.exe' -or $owned[0].CommandLine -notmatch '--managed-stdio') { throw 'Unexpected managed core ownership' }
            Stop-Process -Id $owned[0].ProcessId -Force
            [pscustomobject]@{terminated_process = $owned[0].ProcessId}
        }
        Invoke-ManagedLabProbe core-crash-first $true $true $false
        Invoke-ManagedLabProbe core-crash-direct $true $false $false
        Invoke-ManagedLabProbe core-crash-ordinary $false $false $true
        # The managed monitor runs asynchronously. Require an observed fault
        # transition so a stale active snapshot cannot be mistaken for recovery.
        $result.core_fault = Wait-ManagedLabPhase recovering
        $result.core_recovered = Wait-ManagedLabPhase active
        Invoke-ManagedLabProbe core-restored $true $true $true
        $result.service_crash = Invoke-Command -Session $pro -ScriptBlock {
            $service = Get-CimInstance Win32_Service -Filter "Name='BettBoxAIGuardService'"
            if ($service.ProcessId -le 0 -or $service.PathName -notmatch '^"C:\\Program Files\\BettBox-AI Lab Acceptance\\claudeguard\\claudeguard-daemon\.exe"$') { throw 'Unexpected service binary ownership' }
            Stop-Process -Id $service.ProcessId -Force
            [pscustomobject]@{terminated_process = $service.ProcessId}
        }
        Invoke-ManagedLabProbe service-crash-first $true $true $false
        Invoke-ManagedLabProbe service-crash-direct $true $false $false
        Invoke-ManagedLabProbe service-crash-ordinary $false $false $true
        $result.service_fault = Wait-ManagedLabPhase recovering -Seconds 100
        $result.service_recovered = Wait-ManagedLabPhase active -Seconds 100
        Invoke-ManagedLabProbe service-restored $true $true $true
        $bootBefore = Invoke-Command -Session $pro -ScriptBlock { (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o') }
        Remove-PSSession $pro
        $pro = $null
        Restart-VM -VM $proVm -Force
        $until = [DateTime]::UtcNow.AddMinutes(4)
        do {
            try { $pro = New-PSSession -VMId $proVm.Id -Credential $ProCredential -ErrorAction Stop }
            catch { if ([DateTime]::UtcNow -ge $until) { throw }; Start-Sleep -Seconds 3 }
        } until ($null -ne $pro)
        Initialize-ManagedLabSession
        $bootAfter = Invoke-Command -Session $pro -ScriptBlock { (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o') }
        if ($bootBefore -ceq $bootAfter) { throw 'Protected guest boot time did not change' }
        $result.reboot = [ordered]@{before = $bootBefore; after = $bootAfter; status = (Wait-ManagedLabPhase active -Seconds 100)}
        Invoke-ManagedLabProbe reboot-direct-blocked $true $false $false
        Invoke-ManagedLabProbe reboot-protected $true $true $true
        Invoke-ManagedLabProbe reboot-ordinary $false $false $true
        $result.success = $true
    } catch {
        $result.error = $_.Exception.Message
        $result.position = $_.InvocationInfo.PositionMessage
        Write-Warning $_.Exception.Message
    } finally {
        if ($pro -and $proFilesPrepared) {
            try {
                Invoke-Command -Session $pro -ScriptBlock {
                    if ($global:ManagedLabConflictSockets) {
                        foreach ($socket in @($global:ManagedLabConflictSockets.Values)) { $socket.Dispose() }
                        $global:ManagedLabConflictSockets = @{}
                    }
                }
            } catch { $result.success = $false; $result.conflict_cleanup_error = $_.Exception.Message }
        }
        if ($pro -and $enrolled) {
            try {
                $result.final_hold = Invoke-Command -Session $pro -ArgumentList $request.id -ScriptBlock { param($requestId); Invoke-ManagedLabCli @{op = 'guarded_cancel'; request_id = $requestId} }
                $result.final_status = Get-ManagedLabStatus
                if ($result.final_hold.status -cne 'guarded_hold' -or -not $result.final_hold.receipt.blocked -or
                    -not $result.final_status.state.blocked_verified -or $result.final_status.state.phase -cne 'held') { throw 'Final application hold was not verified' }
                Invoke-ManagedLabProbe final-held-proxy $true $true $false
                Invoke-ManagedLabProbe final-held-direct $true $false $false
                Invoke-ManagedLabProbe final-ordinary $false $false $true
                Test-ManagedLabPortReservation final-held
                $result.final_native = Invoke-Command -Session $pro -ArgumentList $id -ScriptBlock {
                    param($run)
                    $folder = "C:\BettBox-AI-Acceptance\Chain\$run"
                    $runtime = 'C:\ProgramData\BettBoxAI-Guard\managed\runtime'
                    if (Test-Path -LiteralPath "$runtime\core-lab.log") { Copy-Item -LiteralPath "$runtime\core-lab.log" -Destination "$folder\backend-core-lab.log" }
                    $marker = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\BettBoxAI\Guard'
                    $record = Get-Item -LiteralPath 'C:\ProgramData\BettBoxAI-Guard\managed\managed-config.dpapi'
                    [pscustomobject]@{service = [string](Get-Service BettBoxAIGuardService).Status; machine_enrolled = $marker.Enrolled; machine_intent = $marker.State; encrypted_record_bytes = $record.Length; encrypted_record_sha256 = (Get-FileHash -LiteralPath $record.FullName -Algorithm SHA256).Hash.ToLowerInvariant()}
                }
            } catch { $result.success = $false; $result.final_hold_error = $_.Exception.Message }
        }
        if ($rcv -and $receiverPrepared) {
            try {
                $result.receiver_cleanup = Invoke-Command -Session $rcv -ArgumentList $id -ScriptBlock {
                    param($run)
                    $ErrorActionPreference = 'Stop'
                    if ($global:ManagedLabReceiver) { Stop-Job $global:ManagedLabReceiver; Receive-Job $global:ManagedLabReceiver -ErrorAction SilentlyContinue | Out-Null; Remove-Job $global:ManagedLabReceiver }
                    foreach ($core in @($global:BettBoxLabCores.Values)) { Stop-BettBoxLabCore $core }
                    foreach ($name in $global:ManagedLabFirewall) {
                        $rule = Get-NetFirewallRule -Name $name -ErrorAction Stop
                        if ($rule.Description -cne $run -or $rule.DisplayName -cne $name) { throw 'Receiver cleanup rule ownership mismatch' }
                        $rule | Remove-NetFirewallRule
                        if (Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue) { throw 'An owned receiver allowance remained after cleanup' }
                    }
                    foreach ($port in 18765, 19080, 19081) {
                        if (Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue) { throw 'A receiver listener remained after cleanup' }
                    }
                    [pscustomobject]@{owned_jobs_stopped = $true; owned_cores_stopped = $true; owned_allow_rules_removed = $true}
                }
                $raw = Invoke-Command -Session $rcv -ArgumentList $id -ScriptBlock { param($run); Get-Content -LiteralPath "C:\BettBox-AI-Lab\Chain\$run\managed-receiver.jsonl" }
                $entries = @($raw | ForEach-Object { $_ | ConvertFrom-Json })
                Assert-BettBoxManagedLabEvidence -Entries $entries -Checks $checks.ToArray()
                $result.receiver_evidence_verified = $true
                if (Test-Path -LiteralPath $output) { Copy-Item -LiteralPath "C:\BettBox-AI-Lab\Chain\$id" -Destination (Join-Path $output 'receiver') -FromSession $rcv -Recurse }
            } catch { $result.success = $false; $result.receiver_error = $_.Exception.Message }
        }
        if ($pro -and $proFilesPrepared -and (Test-Path -LiteralPath $output)) {
            try { Copy-Item -LiteralPath "C:\BettBox-AI-Acceptance\Chain\$id" -Destination (Join-Path $output 'protected') -FromSession $pro -Recurse }
            catch { $result.success = $false; $result.evidence_copy_error = $_.Exception.Message }
        }
        $result.checks = $checks.ToArray()
        $result.completed_utc = [DateTime]::UtcNow.ToString('o')
        $result.pending = @('First-run UI wizard', 'IPv6, UDP, QUIC, DNS and child processes', 'Existing live connections and sleep resume', 'Feishu delivery over a real independent network', 'Ordinary-user installation, upgrade and uninstall')
        if (Test-Path -LiteralPath $output) { [IO.File]::WriteAllText((Join-Path $output 'result.json'), ($result | ConvertTo-Json -Depth 25), [Text.UTF8Encoding]::new($false)) }
        if ($pro) { Remove-PSSession $pro }
        if ($rcv) { Remove-PSSession $rcv }
        if ($locked) { $mutex.ReleaseMutex() }
        $mutex.Dispose()
    }
    [pscustomobject]@{Success = $result.success; Evidence = $output; PreservedCheckpoint = $result.preserved_snapshot_name; Checks = $checks.Count; Error = $result.error}
    if (-not $result.success) { throw 'Managed lab acceptance failed. Preserve the guest hold and inspect result.json' }
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-BettBoxManagedServiceAcceptance -InstallerPath $Installer -ExpectedInstallerSha256 $InstallerSha256 -Application $ApplicationDirectory -ProCredential $ProtectedCredential -RcvCredential $ReceiverCredential -EvidenceDirectory $OutputDirectory -ExistingPreservationCheckpoint $PreservationCheckpoint -RestoreCleanDisposableGuest:$ResetDisposableGuest
}

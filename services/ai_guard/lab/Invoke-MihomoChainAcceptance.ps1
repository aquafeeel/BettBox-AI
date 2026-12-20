#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory)][pscredential]$ProtectedCredential,
    [Parameter(Mandatory)][pscredential]$ReceiverCredential,
    [Parameter(Mandatory)][string]$ProductCoreBinary,
    [Parameter(Mandatory)][string]$OutputDirectory
)

$ErrorActionPreference = 'Stop'
$runId = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ')
$output = Join-Path ([IO.Path]::GetFullPath($OutputDirectory)) "chain-$runId"
New-Item -ItemType Directory -Path $output -ErrorAction Stop | Out-Null
$pro = $null
$rcv = $null
$result = $null
$failure = $null
$cleanup = [Collections.Generic.List[object]]::new()
$coreHash = (Get-FileHash -LiteralPath $ProductCoreBinary -Algorithm SHA256).Hash
$fixture = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../../../core/testdata/ai_vm_chain.json'))

try {
    if (-not (Test-Path -LiteralPath $fixture -PathType Leaf)) { throw 'Missing product-generator chain fixture' }
    if ((Get-VMSwitch BettBox-AI-Isolated-Lab).SwitchType -ne 'Private') { throw 'Expected private lab switch' }
    foreach ($name in 'BettBox-AI-Test-Pro', 'BettBox-AI-Receiver') {
        if ((Get-VM $name).State -ne 'Running') { throw "Lab VM is not running $name" }
        $adapters = @(Get-VMNetworkAdapter -VMName $name)
        if ($adapters.Count -ne 1 -or $adapters[0].SwitchName -ne 'BettBox-AI-Isolated-Lab') { throw 'Unexpected lab network' }
    }
    $pro = New-PSSession -VMName BettBox-AI-Test-Pro -Credential $ProtectedCredential
    $rcv = New-PSSession -VMName BettBox-AI-Receiver -Credential $ReceiverCredential
    foreach ($pair in @(@($pro, 'AI-GUARD-PRO', 'C:\BettBox-AI-Test-Pro'), @($rcv, 'AI-GUARD-RCV', 'C:\BettBox-AI-Lab'))) {
        Invoke-Command -Session $pair[0] -ArgumentList $pair[1], $pair[2], $runId -ScriptBlock {
            param($expected, $root, $id)
            $global:ErrorActionPreference = 'Stop'
            if ($env:COMPUTERNAME -ne $expected) { throw 'Unexpected guest identity' }
            if (@(Get-NetRoute | Where-Object DestinationPrefix -In '0.0.0.0/0', '::/0').Count) { throw 'Unexpected default route' }
            if (Get-Process BettBoxAILabCore -ErrorAction SilentlyContinue) { throw 'Existing lab core requires inspection' }
            Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned -Force
            New-Item -ItemType Directory -Path "$root\Tools", "$root\Chain\$id" -Force | Out-Null
        }
        Copy-Item -LiteralPath $ProductCoreBinary -Destination "$($pair[2])\Tools\BettBoxAILabCore.exe" -ToSession $pair[0] -Force
        foreach ($script in 'Invoke-LabCore.ps1', 'Invoke-LabProcess.ps1') {
            Copy-Item -LiteralPath (Join-Path $PSScriptRoot $script) -Destination "$($pair[2])\Tools\$script" -ToSession $pair[0] -Force
        }
        Invoke-Command -Session $pair[0] -ArgumentList $pair[2], $coreHash -ScriptBlock {
            param($root, $hash)
            if ((Get-FileHash "$root\Tools\BettBoxAILabCore.exe" -Algorithm SHA256).Hash -ne $hash) { throw 'Product core copy mismatch' }
            . "$root\Tools\Invoke-LabCore.ps1"
            . "$root\Tools\Invoke-LabProcess.ps1"
            $global:BettBoxLabCores = @{}
        }
    }
    Invoke-Command -Session $pro -ArgumentList $runId -ScriptBlock {
        param($id)
        if (Get-NetTCPConnection -LocalPort 7890 -State Listen -ErrorAction SilentlyContinue) { throw 'Proxy port already in use' }
        $rules = @(Get-NetFirewallRule | Where-Object DisplayName -Like 'BettBoxAI-StrictEgress-*')
        if ($rules.Count -ne 3 -or @($rules | Where-Object { $_.Enabled -ne 'True' -or $_.Action -ne 'Block' }).Count) { throw 'Three enabled strict block rules required' }
        foreach ($rule in $rules) {
            if (($rule | Get-NetFirewallApplicationFilter).Program -ne 'C:\BettBox-AI-Test-Pro\Tools\ProtectedProbe.exe') { throw 'Unexpected protected program' }
        }
        foreach ($name in 'ProtectedProbe', 'UnprotectedProbe') {
            if (-not (Test-Path "C:\BettBox-AI-Test-Pro\Tools\$name.exe")) { throw 'Missing built-in curl test copy' }
        }
        New-Item -ItemType Directory -Path "C:\BettBox-AI-Test-Pro\Chain\$id\client" -Force | Out-Null
    }
    Copy-Item -LiteralPath $fixture -Destination "C:\BettBox-AI-Test-Pro\Chain\$runId\client\config.json" -ToSession $pro
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'lab-receiver.ps1') -Destination 'C:\BettBox-AI-Lab\Tools\lab-receiver.ps1' -ToSession $rcv -Force
    $null = Invoke-Command -Session $rcv -ArgumentList $runId -ScriptBlock {
        param($id)
        foreach ($port in 18765, 19080, 19081) {
            if (Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue) { throw 'Lab receiver port already in use' }
        }
        if (Get-NetFirewallRule -Name BettBoxAI-Lab-Chain-Socks -ErrorAction SilentlyContinue) { throw 'Unexpected existing chain firewall rule' }
        if (-not (Get-NetFirewallRule -Name BettBoxAI-Lab-Receiver -ErrorAction SilentlyContinue)) { throw 'Private HTTP receiver allowance missing' }
        foreach ($role in 'airport', 'residential') {
            $coreDirectory = "C:\BettBox-AI-Lab\Chain\$id\$role"
            New-Item -ItemType Directory -Path $coreDirectory -Force | Out-Null
            $port = if ($role -eq 'airport') { 19080 } else { 19081 }
            $auth = if ($role -eq 'airport') { 'lab-airport:airport-fixture' } else { 'lab-residential:residential-fixture' }
            $config = @{'mixed-port' = $port; 'allow-lan' = $true; 'bind-address' = '192.0.2.20'; authentication = @($auth); mode = 'rule'; 'log-level' = 'debug'; ipv6 = $false; dns = @{enable = $false}; rules = @('MATCH,DIRECT')}
            [IO.File]::WriteAllText("$coreDirectory\config.json", ($config | ConvertTo-Json -Depth 10), [Text.UTF8Encoding]::new($false))
        }
        New-NetFirewallRule -Name BettBoxAI-Lab-Chain-Socks -DisplayName BettBoxAI-Lab-Chain-Socks -Description "BettBox-AI disposable chain run $id" -Direction Inbound -Action Allow -Protocol TCP -LocalAddress 192.0.2.20 -LocalPort 19080 -RemoteAddress 192.0.2.10 -Program 'C:\BettBox-AI-Lab\Tools\BettBoxAILabCore.exe' -Profile Any | Out-Null
        return $true
    }
    Invoke-Command -Session $rcv -ArgumentList $runId -ScriptBlock {
        param($id)
        $global:BettBoxChainReceiver = Start-Job -FilePath 'C:\BettBox-AI-Lab\Tools\lab-receiver.ps1' -ArgumentList '192.0.2.20', 18765, "C:\BettBox-AI-Lab\Chain\$id\receiver.jsonl"
        foreach ($role in 'airport', 'residential') { $global:BettBoxLabCores[$role] = Start-BettBoxLabCore -Role $role -RunId $id }
    }
    Invoke-Command -Session $pro -ArgumentList $runId -ScriptBlock {
        param($id)
        $global:BettBoxLabCores.client = Start-BettBoxLabCore -Role client -RunId $id
        function global:Invoke-BettBoxChainProbe([string]$Label, [bool]$Protected, [bool]$Proxy) {
            if ($Label -notmatch '^[a-z-]+$') { throw 'Invalid probe label' }
            $program = if ($Protected) { 'ProtectedProbe' } else { 'UnprotectedProbe' }
            $arguments = @('--silent', '--show-error', '--fail', '--connect-timeout', '2', '--max-time', '5')
            if ($Proxy) { $arguments += @('--proxy', 'http://127.0.0.1:7890', '--noproxy', 'localhost') }
            else { $arguments += @('--noproxy', '*') }
            $arguments += "http://192.0.2.20:18765/$Label"
            $folder = $global:BettBoxLabCores.client.Home
            $p = Invoke-BettBoxLabProcess -FilePath "C:\BettBox-AI-Test-Pro\Tools\$program.exe" -ArgumentList $arguments -TimeoutMilliseconds 8000 -OutputFile "$folder\$Label.out" -ErrorFile "$folder\$Label.err"
            return [pscustomobject]@{Label = $Label; Protected = $Protected; Proxy = $Proxy; Exit = $p.ExitCode; Body = $p.Stdout}
        }
    }
    $checks = [Collections.Generic.List[object]]::new()
    function Invoke-CheckedChainProbe([string]$Label, [bool]$Protected, [bool]$Proxy, [bool]$ShouldPass) {
        $probe = Invoke-Command -Session $pro -ArgumentList $Label, $Protected, $Proxy -ScriptBlock { param($l, $p, $x); Invoke-BettBoxChainProbe $l $p $x }
        $checks.Add($probe)
        if (($probe.Exit -eq 0) -ne $ShouldPass) { throw "Chain probe assertion failed $Label, exit $($probe.Exit)" }
    }
    Invoke-CheckedChainProbe healthy-protected $true $true $true
    Invoke-CheckedChainProbe healthy-unprotected $false $false $true
    Invoke-CheckedChainProbe direct-blocked $true $false $false
    $invalidReceipt = Invoke-Command -Session $pro -ScriptBlock {
        $core = $global:BettBoxLabCores.client
        $params = @{'profile-path' = (Join-Path $core.Home 'missing-profile.json')} | ConvertTo-Json -Compress
        $receipt = Invoke-BettBoxLabCoreAction $core setupConfig $params
        if (-not $receipt.message) { throw 'Missing profile was unexpectedly accepted' }
        $selection = @{'group-name' = 'Default'; 'proxy-name' = 'DIRECT'} | ConvertTo-Json -Compress
        $change = Invoke-BettBoxLabCoreAction $core changeProxy $selection
        if ($change) { throw 'Default group selection failed' }
        return [pscustomobject]@{Rejected = $true; Message = $receipt.message; UnrelatedGroup = 'DIRECT'}
    }
    Invoke-CheckedChainProbe after-rejected-config $true $true $true
    Invoke-Command -Session $rcv -ScriptBlock {
        foreach ($role in 'airport', 'residential') { Save-BettBoxLabCoreLogs $global:BettBoxLabCores[$role] healthy }
        Stop-BettBoxLabCore $global:BettBoxLabCores.residential
        $global:BettBoxLabCores.Remove('residential')
    }
    Invoke-CheckedChainProbe first-residential-down $true $true $false
    Invoke-CheckedChainProbe residential-down-direct $true $false $false
    Invoke-CheckedChainProbe residential-down-unprotected $false $false $true
    Invoke-Command -Session $rcv -ArgumentList $runId -ScriptBlock { param($id); $global:BettBoxLabCores.residential = Start-BettBoxLabCore residential $id }
    Invoke-CheckedChainProbe residential-restored $true $true $true
    Invoke-Command -Session $rcv -ScriptBlock {
        Save-BettBoxLabCoreLogs $global:BettBoxLabCores.airport before-airport-fault
        Stop-BettBoxLabCore $global:BettBoxLabCores.airport
        $global:BettBoxLabCores.Remove('airport')
    }
    Invoke-CheckedChainProbe first-airport-down $true $true $false
    Invoke-CheckedChainProbe airport-down-unprotected $false $false $true
    Invoke-Command -Session $rcv -ArgumentList $runId -ScriptBlock { param($id); $global:BettBoxLabCores.airport = Start-BettBoxLabCore airport $id }
    Invoke-CheckedChainProbe airport-restored $true $true $true
    Invoke-Command -Session $pro -ScriptBlock {
        Save-BettBoxLabCoreLogs $global:BettBoxLabCores.client before-client-fault
        Stop-BettBoxLabCore $global:BettBoxLabCores.client
        $global:BettBoxLabCores.Remove('client')
    }
    # Keep the output folder available after intentionally terminating the client.
    Invoke-Command -Session $pro -ArgumentList $runId -ScriptBlock { param($id); $global:BettBoxLabCores.client = [pscustomobject]@{Home = "C:\BettBox-AI-Test-Pro\Chain\$id\client"} }
    Invoke-CheckedChainProbe first-client-down $true $true $false
    Invoke-CheckedChainProbe client-down-direct $true $false $false
    Invoke-CheckedChainProbe client-down-unprotected $false $false $true
    Invoke-Command -Session $pro -ScriptBlock { $global:BettBoxLabCores.Remove('client') }
    foreach ($role in 'airport', 'residential') {
        Invoke-Command -Session $rcv -ArgumentList $role -ScriptBlock { param($r); Save-BettBoxLabCoreLogs $global:BettBoxLabCores[$r] restored }
    }
    $result = [pscustomobject]@{Success = $true; Time = [DateTime]::UtcNow.ToString('o'); ProductCoreSHA256 = $coreHash; FixtureSHA256 = (Get-FileHash $fixture -Algorithm SHA256).Hash; Checks = $checks.ToArray(); InvalidConfig = $invalidReceipt; Scope = 'Actual BettboxCore IPC and Mihomo, authenticated SOCKS5 airport plus residential fixtures, isolated IPv4 HTTP only. Synthetic address and credentials. Guard remains unconfigured. No accounts.'}
} catch { $failure = $_ }
finally {
    foreach ($session in @($pro, $rcv)) {
        if ($session) {
            try {
                $state = Invoke-Command -Session $session -ScriptBlock {
                    if ($global:BettBoxChainReceiver) { Stop-Job $global:BettBoxChainReceiver; Remove-Job $global:BettBoxChainReceiver; $global:BettBoxChainReceiver = $null }
                    foreach ($core in @($global:BettBoxLabCores.Values)) { if ($core.Process) { Stop-BettBoxLabCore $core } }
                    $global:BettBoxLabCores = @{}
                    $remaining = @(Get-Process BettBoxAILabCore -ErrorAction SilentlyContinue).Count
                    if ($remaining) { throw 'Temporary product cores remain running' }
                    $ports = if ($env:COMPUTERNAME -eq 'AI-GUARD-PRO') { @(7890) } else { @(18765, 19080, 19081) }
                    if (@(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object LocalPort -In $ports).Count) { throw 'Temporary test listener remains' }
                    if (@(Get-NetRoute | Where-Object DestinationPrefix -In '0.0.0.0/0', '::/0').Count) { throw 'Unexpected default route after test' }
                    if ($env:COMPUTERNAME -eq 'AI-GUARD-PRO') {
                        $rules = @(Get-NetFirewallRule | Where-Object DisplayName -Like 'BettBoxAI-StrictEgress-*')
                        if ($rules.Count -ne 3 -or @($rules | Where-Object { $_.Enabled -ne 'True' -or $_.Action -ne 'Block' }).Count) { throw 'Strict protection rules changed' }
                    }
                    [pscustomobject]@{Computer = $env:COMPUTERNAME; LabCoreCount = 0; TestListenerCount = 0; DefaultRouteCount = 0}
                }
                $cleanup.Add($state)
            } catch { if (-not $failure) { $failure = $_ } }
        }
    }
    if ($rcv) {
        try {
            Invoke-Command -Session $rcv -ArgumentList $runId -ScriptBlock {
                param($id)
                $rule = Get-NetFirewallRule -Name BettBoxAI-Lab-Chain-Socks -ErrorAction SilentlyContinue
                if ($rule -and $rule.Description -eq "BettBox-AI disposable chain run $id") {
                    $rule | Remove-NetFirewallRule -ErrorAction Stop
                    if (Get-NetFirewallRule -Name BettBoxAI-Lab-Chain-Socks -ErrorAction SilentlyContinue) { throw 'Temporary chain allowance remains' }
                }
            }
        }
        catch { if (-not $failure) { $failure = $_ } }
    }
    foreach ($pair in @(@($pro, 'C:\BettBox-AI-Test-Pro', 'protected'), @($rcv, 'C:\BettBox-AI-Lab', 'receiver'))) {
        if ($pair[0]) {
            try { Copy-Item -Path "$($pair[1])\Chain\$runId" -Destination (Join-Path $output $pair[2]) -FromSession $pair[0] -Recurse -ErrorAction Stop }
            catch { if (-not $failure) { $failure = $_ } }
        }
    }
    if ($pro) { Remove-PSSession $pro }
    if ($rcv) { Remove-PSSession $rcv }
}
if (-not $failure) {
    try {
        $requests = @(Get-Content (Join-Path $output 'receiver/receiver.jsonl') -Encoding UTF8 | ForEach-Object { $_ | ConvertFrom-Json })
        if ($requests.Count -ne @($result.Checks | Where-Object Exit -eq 0).Count) { throw 'Unexpected receiver request count' }
        foreach ($check in $result.Checks) {
            $matching = @($requests | Where-Object Request -eq "GET /$($check.Label) HTTP/1.1")
            $count = $matching.Count
            $expected = if ($check.Exit -eq 0) { 1 } else { 0 }
            if ($count -ne $expected) { throw "Receiver assertion failed $($check.Label)" }
            if ($expected) {
                $peer = if ($check.Protected) { '^192\.0\.2\.20:' } else { '^192\.0\.2\.10:' }
                if ($matching[0].Peer -notmatch $peer) { throw "Unexpected request source $($check.Label)" }
            }
        }
        $clientLog = Get-Content (Join-Path $output 'protected/client/logs-before-client-fault.json') -Raw -Encoding UTF8
        $airportLog = Get-Content (Join-Path $output 'receiver/airport/logs-healthy.json') -Raw -Encoding UTF8
        $residentialLog = Get-Content (Join-Path $output 'receiver/residential/logs-healthy.json') -Raw -Encoding UTF8
        if ($clientLog -notmatch 'ProcessName\(protectedprobe.exe\).*BettBox-AI-Residential' -or $airportLog -notmatch '192\.0\.2\.20:19081' -or $residentialLog -notmatch '192\.0\.2\.20:18765') { throw 'Missing evidence of protected process routing through both SOCKS5 hops' }
        $result | Add-Member -NotePropertyName ReceiverRequestCount -NotePropertyValue $requests.Count
        $result | Add-Member -NotePropertyName Cleanup -NotePropertyValue $cleanup.ToArray()
    } catch { $failure = $_ }
}
if ($failure) {
    [pscustomobject]@{Success = $false; Time = [DateTime]::UtcNow.ToString('o'); Error = $failure.Exception.Message; Position = $failure.InvocationInfo.PositionMessage} | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $output 'error.json') -Encoding UTF8
    throw $failure
}
$result | ConvertTo-Json -Depth 10 | Set-Content (Join-Path $output 'result.json') -Encoding UTF8
Write-Output $output

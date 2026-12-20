#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory)][pscredential]$ProtectedCredential,
    [Parameter(Mandatory)][pscredential]$ReceiverCredential,
    [Parameter(Mandatory)][string]$FirewallTestBinary,
    [Parameter(Mandatory)][string]$OutputDirectory
)

$ErrorActionPreference = 'Stop'
$protectedVM = 'BettBox-AI-Test-Pro'
$receiverVM = 'BettBox-AI-Receiver'
$switchName = 'BettBox-AI-Isolated-Lab'
$protectedRoot = 'C:\BettBox-AI-Test-Pro'
$receiverRoot = 'C:\BettBox-AI-Lab'
$runId = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ')
$output = Join-Path ([IO.Path]::GetFullPath($OutputDirectory)) $runId
New-Item -ItemType Directory -Path $output -ErrorAction Stop | Out-Null
$protectedSession = $null
$receiverSession = $null
$captureStarted = $false
$evidenceCollected = $false

try {
    if (-not (Test-Path -LiteralPath $FirewallTestBinary -PathType Leaf)) {
        throw 'Build the statically linked vm_strict_egress test binary first'
    }
    foreach ($name in $protectedVM, $receiverVM) {
        $vm = Get-VM -Name $name
        if ($vm.State -ne 'Running') { throw "Disposable VM is not running: $name" }
        if (@(Get-VMNetworkAdapter -VM $vm).Count -ne 1) {
            throw "Expected one adapter on the disposable VM: $name"
        }
    }
    $switch = Get-VMSwitch -Name $switchName -ErrorAction SilentlyContinue
    if ($switch -and $switch.SwitchType -ne 'Private') { throw 'Lab switch must be Private' }
    if (-not $switch) { New-VMSwitch -Name $switchName -SwitchType Private | Out-Null }
    $protectedSession = New-PSSession -VMName $protectedVM -Credential $ProtectedCredential
    $receiverSession = New-PSSession -VMName $receiverVM -Credential $ReceiverCredential
    foreach ($pair in @(@($protectedSession, 'AI-GUARD-PRO'), @($receiverSession, 'AI-GUARD-RCV'))) {
        Invoke-Command -Session $pair[0] -ArgumentList $pair[1] -ScriptBlock {
            param($expected)
            if ($env:COMPUTERNAME -ne $expected) { throw 'Unexpected guest computer name' }
        }
    }
    foreach ($name in $protectedVM, $receiverVM) {
        Connect-VMNetworkAdapter -VMName $name -SwitchName $switchName
    }
    foreach ($pair in @(@($protectedSession, '192.0.2.10'), @($receiverSession, '192.0.2.20'))) {
        Invoke-Command -Session $pair[0] -ArgumentList $pair[1] -ScriptBlock {
            param($ip)
            $adapters = @(Get-NetAdapter | Where-Object Status -eq Up)
            if ($adapters.Count -ne 1) { throw 'Expected one active private adapter' }
            $index = $adapters[0].ifIndex
            Set-NetIPInterface -InterfaceIndex $index -AddressFamily IPv4 -Dhcp Disabled
            if (-not (Get-NetIPAddress -InterfaceIndex $index -IPAddress $ip -ErrorAction SilentlyContinue)) {
                New-NetIPAddress -InterfaceIndex $index -IPAddress $ip -PrefixLength 24 | Out-Null
            }
            if ((Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue) -or
                (Get-NetRoute -DestinationPrefix '::/0' -ErrorAction SilentlyContinue)) {
                throw 'Lab guests must have no default route'
            }
        }
    }
    Invoke-Command -Session $protectedSession -ArgumentList $protectedRoot, $runId -ScriptBlock {
        param($root, $id)
        if (@(Get-NetFirewallRule | Where-Object DisplayName -Like 'BettBoxAI*').Count) {
            throw 'Use the clean service-installed checkpoint. Existing protection rules are preserved.'
        }
        if ((Get-Service BettBoxAIGuardService).Status -ne 'Running') { throw 'Guard service is not running' }
        New-Item -ItemType Directory -Path "$root\Tools", "$root\Evidence\$id" -Force | Out-Null
        foreach ($name in 'ProtectedProbe', 'UnprotectedProbe') {
            Copy-Item -LiteralPath "$env:SystemRoot\System32\curl.exe" -Destination "$root\Tools\$name.exe" -Force
        }
    }
    Invoke-Command -Session $receiverSession -ArgumentList $receiverRoot -ScriptBlock {
        param($root)
        New-Item -ItemType Directory -Path $root -Force | Out-Null
        if (-not (Get-NetFirewallRule -Name BettBoxAI-Lab-Receiver -ErrorAction SilentlyContinue)) {
            New-NetFirewallRule -Name BettBoxAI-Lab-Receiver -DisplayName BettBoxAI-Lab-Receiver -Direction Inbound -Action Allow -Protocol TCP -LocalPort 18765 -RemoteAddress 192.0.2.10 -Profile Any | Out-Null
        }
    }
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'lab-receiver.ps1') -Destination "$receiverRoot\receiver.ps1" -ToSession $receiverSession
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'lab-proxy.ps1') -Destination "$protectedRoot\Tools\lab-proxy.ps1" -ToSession $protectedSession
    Copy-Item -LiteralPath $FirewallTestBinary -Destination "$protectedRoot\Tools\vm_strict_egress.exe" -ToSession $protectedSession
    Invoke-Command -Session $receiverSession -ArgumentList $receiverRoot, $runId -ScriptBlock {
        param($root, $id)
        $global:LabReceiverJob = Start-Job -FilePath "$root\receiver.ps1" -ArgumentList '192.0.2.20', 18765, "$root\receiver-$id.jsonl"
    }
    Invoke-Command -Session $protectedSession -ArgumentList $protectedRoot, $runId -ScriptBlock {
        param($root, $id)
        $global:LabProxyJob = Start-Job -FilePath "$root\Tools\lab-proxy.ps1" -ArgumentList "$root\Evidence\$id\proxy.jsonl"
        & pktmon.exe start --capture --comp nics --pkt-size 128 --file-name "$root\Evidence\$id\private-network.etl" 2>&1 | Set-Content "$root\Evidence\$id\pktmon-start.txt"
        if ($LASTEXITCODE -ne 0) { throw 'Guest packet capture could not start' }
    }
    $captureStarted = $true
    Start-Sleep -Seconds 3
    $result = Invoke-Command -Session $protectedSession -ArgumentList $protectedRoot, $runId -ScriptBlock {
        param($root, $id)
        $ErrorActionPreference = 'Stop'
        $evidence = "$root\Evidence\$id"
        $protected = "$root\Tools\ProtectedProbe.exe"
        $other = "$root\Tools\UnprotectedProbe.exe"
        function Invoke-LabProbe([string]$Program, [string]$Label, [bool]$Proxy) {
            $arguments = @('--silent', '--show-error', '--fail', '--connect-timeout', '2', '--max-time', '4')
            if ($Proxy) { $arguments += @('--proxy', 'http://127.0.0.1:7890', '--noproxy', 'localhost') }
            else { $arguments += @('--noproxy', '*') }
            $arguments += "http://192.0.2.20:18765/$Label"
            $process = Start-Process -FilePath $Program -ArgumentList $arguments -PassThru -WindowStyle Hidden -RedirectStandardOutput "$evidence\$Label.out" -RedirectStandardError "$evidence\$Label.err"
            if (-not $process.WaitForExit(7000)) { Stop-Process -Id $process.Id -Force; throw "Probe timed out: $Label" }
            $body = Get-Content -LiteralPath "$evidence\$Label.out" -Encoding UTF8 -Raw
            [pscustomobject]@{ Label = $Label; Exit = $process.ExitCode; Body = [string]$body; Proxy = $Proxy }
        }
        $baseline = @(
            (Invoke-LabProbe $protected 'baseline-protected-direct' $false),
            (Invoke-LabProbe $other 'baseline-unprotected-direct' $false),
            (Invoke-LabProbe $protected 'baseline-protected-proxy' $true)
        )
        if (@($baseline | Where-Object Exit -ne 0).Count) { throw 'Private network baseline failed' }
        $env:BETTBOX_AI_DISPOSABLE_VM = 'BettBox-AI-Test-Pro'
        $installer = Start-Process -FilePath "$root\Tools\vm_strict_egress.exe" -ArgumentList '--ignored', '--test-threads=1', '--nocapture' -PassThru -WindowStyle Hidden -RedirectStandardOutput "$evidence\strict-rule-test.out" -RedirectStandardError "$evidence\strict-rule-test.err"
        if (-not $installer.WaitForExit(30000)) { Stop-Process -Id $installer.Id -Force; throw 'Rule installation timed out' }
        if ($installer.ExitCode -ne 0) { throw 'Product firewall installation or readback failed. Inspect strict-rule-test logs.' }
        $healthy = Invoke-LabProbe $protected 'healthy-protected-proxy' $true
        $direct = Invoke-LabProbe $protected 'healthy-protected-direct-attempt' $false
        if ($healthy.Exit -ne 0 -or $direct.Exit -eq 0) { throw 'Healthy route assertion failed' }
        Stop-Job -Job $global:LabProxyJob
        $first = Invoke-LabProbe $protected 'FIRST-after-proxy-failure' $true
        $failedDirect = Invoke-LabProbe $protected 'after-failure-direct-attempt' $false
        $otherAfterFailure = Invoke-LabProbe $other 'after-failure-unprotected' $false
        if ($first.Exit -eq 0 -or $failedDirect.Exit -eq 0 -or $otherAfterFailure.Exit -ne 0) { throw 'Proxy failure containment assertion failed' }
        $service = Get-CimInstance Win32_Service -Filter "Name='BettBoxAIGuardService'"
        if ($service.ProcessId -eq 0) { throw 'Guard service is not running before crash injection' }
        Stop-Process -Id $service.ProcessId -Force
        $afterCrash = Invoke-LabProbe $protected 'after-service-crash-direct-attempt' $false
        $otherAfterCrash = Invoke-LabProbe $other 'after-service-crash-unprotected' $false
        if ($afterCrash.Exit -eq 0 -or $otherAfterCrash.Exit -ne 0) { throw 'Service crash containment assertion failed' }
        [pscustomobject]@{
            Success = $true; Time = [DateTime]::UtcNow.ToString('o'); Baseline = $baseline
            HealthyProxy = $healthy; HealthyDirectAttempt = $direct; FirstAfterProxyFailure = $first
            DirectAfterProxyFailure = $failedDirect; UnprotectedAfterProxyFailure = $otherAfterFailure
            DirectAfterServiceCrash = $afterCrash; UnprotectedAfterServiceCrash = $otherAfterCrash
            Rules = @(Get-NetFirewallRule | Where-Object DisplayName -Like 'BettBoxAI*' | Select-Object DisplayName, Enabled, Action)
            Scope = 'Isolated IPv4 HTTP, product platform rules, unconfigured daemon. Synthetic IP fixture. No AI accounts.'
        }
    }
    $receiverLog = @(Invoke-Command -Session $receiverSession -ArgumentList $receiverRoot, $runId -ScriptBlock {
        param($root, $id)
        Get-Content -LiteralPath "$root\receiver-$id.jsonl" -Encoding UTF8 -ErrorAction Stop
    })
    $receiverLog | Set-Content (Join-Path $output 'receiver.jsonl') -Encoding UTF8
    if (@($receiverLog | Where-Object { $_ -match 'FIRST-after-proxy-failure|after-failure-direct-attempt|after-service-crash-direct-attempt|healthy-protected-direct-attempt' }).Count) {
        throw 'Receiver observed a forbidden request'
    }
    foreach ($label in 'baseline-protected-direct', 'baseline-unprotected-direct', 'baseline-protected-proxy', 'healthy-protected-proxy', 'after-failure-unprotected', 'after-service-crash-unprotected') {
        if (-not ($receiverLog | Where-Object { $_ -match [regex]::Escape("GET /$label ") })) { throw "Receiver evidence is incomplete: $label" }
    }
    $result | Add-Member -NotePropertyName ReceiverEvidenceCount -NotePropertyValue $receiverLog.Count
    Invoke-Command -Session $protectedSession -ArgumentList $protectedRoot, $runId -ScriptBlock {
        param($root, $id)
        & pktmon.exe stop 2>&1 | Set-Content "$root\Evidence\$id\pktmon-stop.txt"
        if ($LASTEXITCODE -ne 0) { throw 'Guest packet capture could not stop cleanly' }
        if ((Get-Item -LiteralPath "$root\Evidence\$id\private-network.etl").Length -eq 0) { throw 'Packet capture is empty' }
    }
    $captureStarted = $false
    Copy-Item -LiteralPath "$protectedRoot\Evidence\$runId" -Destination (Join-Path $output 'guest') -FromSession $protectedSession -Recurse
    $evidenceCollected = $true
    $result | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $output 'result.json') -Encoding UTF8
    Write-Output "Private network assertions passed. Evidence at $output"
} catch {
    [pscustomobject]@{ Success = $false; Time = [DateTime]::UtcNow.ToString('o'); Error = $_.Exception.Message } | ConvertTo-Json | Set-Content (Join-Path $output 'error.json') -Encoding UTF8
    throw
} finally {
    if ($protectedSession) {
        try {
            Invoke-Command -Session $protectedSession -ArgumentList $protectedRoot, $runId, $captureStarted -ScriptBlock {
                param($root, $id, $capturing)
                if ($capturing) { & pktmon.exe stop 2>&1 | Set-Content "$root\Evidence\$id\pktmon-stop.txt" }
                if ($global:LabProxyJob) { Stop-Job $global:LabProxyJob -ErrorAction SilentlyContinue }
            }
            if (-not $evidenceCollected) { Copy-Item -LiteralPath "$protectedRoot\Evidence\$runId" -Destination (Join-Path $output 'guest') -FromSession $protectedSession -Recurse }
        } catch { Write-Warning "Guest evidence collection or proxy cleanup failed: $($_.Exception.Message)" }
        finally { Remove-PSSession $protectedSession -ErrorAction Continue }
    }
    if ($receiverSession) {
        try { Invoke-Command -Session $receiverSession -ScriptBlock { if ($global:LabReceiverJob) { Stop-Job $global:LabReceiverJob -ErrorAction SilentlyContinue } } }
        catch { Write-Warning "Receiver cleanup failed: $($_.Exception.Message)" }
        finally { Remove-PSSession $receiverSession -ErrorAction Continue }
    }
}

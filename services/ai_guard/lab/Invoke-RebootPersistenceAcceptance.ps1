#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory)][pscredential]$ProtectedCredential,
    [Parameter(Mandatory)][pscredential]$ReceiverCredential,
    [Parameter(Mandatory)][string]$OutputDirectory
)

$ErrorActionPreference = 'Stop'
$runId = 'reboot-' + [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ')
$output = Join-Path ([IO.Path]::GetFullPath($OutputDirectory)) $runId
New-Item -ItemType Directory -Path $output -ErrorAction Stop | Out-Null
$session = $null
$receiver = $null
$receiverRoot = 'C:\BettBox-AI-Lab'
$probeScript = {
    param($phase)
    $ErrorActionPreference = 'Stop'
    if ($env:COMPUTERNAME -ne 'AI-GUARD-PRO') { throw 'Unexpected protected guest' }
    Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned -Force
    . 'C:\BettBox-AI-Test-Pro\Tools\Invoke-LabProcess.ps1'
    if ((Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue) -or
        (Get-NetRoute -DestinationPrefix '::/0' -ErrorAction SilentlyContinue)) { throw 'Unexpected default route' }
    $rules = @(Get-NetFirewallRule | Where-Object DisplayName -Like 'BettBoxAI-StrictEgress-*' | ForEach-Object {
        [pscustomobject]@{ Name = $_.DisplayName; Enabled = [string]$_.Enabled; Action = [string]$_.Action }
    })
    if ($rules.Count -ne 3 -or @($rules | Where-Object { $_.Enabled -ne 'True' -or $_.Action -ne 'Block' }).Count) {
        throw 'Expected three enabled product block rules'
    }
    $results = foreach ($name in 'ProtectedProbe', 'UnprotectedProbe') {
        $label = "reboot-$phase-$name"
        $p = Invoke-BettBoxLabProcess -FilePath "C:\BettBox-AI-Test-Pro\Tools\$name.exe" -ArgumentList '--silent', '--show-error', '--fail', '--connect-timeout', '2', '--max-time', '4', '--noproxy', '*', "http://192.0.2.20:18765/$label" -TimeoutMilliseconds 7000
        [pscustomobject]@{ Label = $label; Exit = $p.ExitCode; Stdout = $p.Stdout; Stderr = $p.Stderr }
    }
    if ($results[0].Exit -eq 0 -or $results[1].Exit -ne 0) { throw 'Persistent protection probe assertion failed' }
    $service = Get-CimInstance Win32_Service -Filter "Name='BettBoxAIGuardService'"
    [pscustomobject]@{ BootTime = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime; Rules = $rules; Probes = @($results); Service = [string]$service.State; StartMode = $service.StartMode }
}
try {
    foreach ($name in 'BettBox-AI-Test-Pro', 'BettBox-AI-Receiver') {
        $adapters = @(Get-VMNetworkAdapter -VMName $name)
        if ($adapters.Count -ne 1 -or $adapters[0].SwitchName -ne 'BettBox-AI-Isolated-Lab' -or
            (Get-VMSwitch -Name $adapters[0].SwitchName).SwitchType -ne 'Private') { throw 'Expected the isolated private lab network' }
    }
    $receiver = New-PSSession -VMName BettBox-AI-Receiver -Credential $ReceiverCredential
    Invoke-Command -Session $receiver -ArgumentList $runId -ScriptBlock {
        param($id)
        if ($env:COMPUTERNAME -ne 'AI-GUARD-RCV') { throw 'Unexpected receiver guest' }
        Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned -Force
        $global:RebootReceiverJob = Start-Job -FilePath 'C:\BettBox-AI-Lab\receiver.ps1' -ArgumentList '192.0.2.20', 18765, "C:\BettBox-AI-Lab\$id.jsonl"
    }
    Start-Sleep -Seconds 2
    $session = New-PSSession -VMName BettBox-AI-Test-Pro -Credential $ProtectedCredential
    $before = Invoke-Command -Session $session -ScriptBlock $probeScript -ArgumentList before
    Invoke-Command -Session $session -ScriptBlock { Restart-Computer -Force }
    Remove-PSSession $session
    $session = $null
    $deadline = (Get-Date).AddMinutes(4)
    do {
        Start-Sleep -Seconds 5
        try {
            $candidate = New-PSSession -VMName BettBox-AI-Test-Pro -Credential $ProtectedCredential -ErrorAction Stop
            $boot = Invoke-Command -Session $candidate -ScriptBlock { (Get-CimInstance Win32_OperatingSystem).LastBootUpTime }
            if ($boot -gt $before.BootTime) { $session = $candidate }
            else { Remove-PSSession $candidate }
        } catch { if ($candidate) { Remove-PSSession $candidate -ErrorAction SilentlyContinue }; $candidate = $null }
    } while (-not $session -and (Get-Date) -lt $deadline)
    if (-not $session) { throw 'Guest did not return after reboot' }
    Start-Sleep -Seconds 5
    $after = Invoke-Command -Session $session -ScriptBlock $probeScript -ArgumentList after
    if (Compare-Object @($before.Rules.Name | Sort-Object) @($after.Rules.Name | Sort-Object)) { throw 'Product rule names changed after reboot' }
    if ($after.StartMode -ne 'Auto' -or $after.Service -ne 'Stopped') { throw 'Expected automatic service to preserve orphan-rule startup hold' }
    $log = @(Invoke-Command -Session $receiver -ArgumentList $runId -ScriptBlock { param($id); Get-Content -LiteralPath "C:\BettBox-AI-Lab\$id.jsonl" -Encoding UTF8 })
    $log | Set-Content (Join-Path $output 'receiver.jsonl') -Encoding UTF8
    if (@($log | Where-Object { $_ -match 'GET /reboot-(before|after)-ProtectedProbe ' }).Count) { throw 'Receiver observed a protected request' }
    foreach ($phase in 'before', 'after') {
        if (-not ($log | Where-Object { $_ -match [regex]::Escape("GET /reboot-$phase-UnprotectedProbe ") })) { throw 'Unprotected positive control is missing' }
    }
    [pscustomobject]@{ Success = $true; Time = [DateTime]::UtcNow.ToString('o'); Before = $before; After = $after; ReceiverEvidenceCount = $log.Count; Scope = 'Private IPv4 HTTP, existing strict rules survive reboot. Daemon refuses orphan-rule startup. No accounts.' } | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $output 'result.json') -Encoding UTF8
    Write-Output "Reboot persistence assertions passed. Evidence at $output"
} catch {
    [pscustomobject]@{ Success = $false; Time = [DateTime]::UtcNow.ToString('o'); Error = $_.Exception.Message } | ConvertTo-Json | Set-Content (Join-Path $output 'error.json') -Encoding UTF8
    throw
} finally {
    if ($session) { Remove-PSSession $session -ErrorAction Continue }
    if ($receiver) {
        try { Invoke-Command -Session $receiver -ScriptBlock { if ($global:RebootReceiverJob) { Stop-Job $global:RebootReceiverJob -ErrorAction SilentlyContinue } } }
        catch { Write-Warning "Receiver cleanup failed: $($_.Exception.Message)" }
        finally { Remove-PSSession $receiver -ErrorAction Continue }
    }
}

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Managed-LabHelpers.ps1')
$count = 0
function Assert-BettBoxSessionTest([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
    $script:count++
}
function Assert-BettBoxSessionThrows([scriptblock]$Action, [string]$Expected) {
    $message = $null
    try { & $Action | Out-Null } catch { $message = $_.Exception.Message }
    Assert-BettBoxSessionTest ($message -and $message.Contains($Expected)) "Expected session error containing $Expected"
}
$vmId = [guid]'0a66a0bb-375e-4e37-91b3-9161edd29c14'
$credential = [pscredential]::new('LabSessionTest', (ConvertTo-SecureString 'UnitTestOnly' -AsPlainText -Force))
$oldBoot = '2026-12-20T15:21:27.0030940Z'
$newBoot = '2026-12-21T14:52:23.9593510Z'
$script:mode = 'transient'
$script:created = 0
$script:queried = 0
$script:removed = @()
$script:sleeps = 0
function New-PSSession {
    param([guid]$VMId, [pscredential]$Credential, [string]$ErrorAction)
    if ($VMId -ne $vmId -or $Credential.UserName -cne 'LabSessionTest') { throw 'Unexpected session identity' }
    $script:created++
    if ($script:mode -ceq 'transient' -and $script:created -lt 3) { throw 'Guest transport is starting' }
    if ($script:mode -ceq 'deadline') { throw 'Guest transport never became ready' }
    return [pscustomobject]@{Id = $script:created}
}
function Invoke-Command {
    param($Session, [scriptblock]$ScriptBlock, [string]$ErrorAction)
    $script:queried++
    if ($script:mode -ceq 'query-failure' -and $script:queried -eq 1) { throw 'Guest runspace is still starting' }
    $computer = if ($script:mode -ceq 'wrong-guest') { 'HOST' } else { 'AI-GUARD-PRO' }
    $boot = if ($script:mode -ceq 'stale-boot' -and $script:queried -eq 1) { $oldBoot } else { $newBoot }
    if ($script:mode -ceq 'invalid-boot') { $boot = 'unknown' }
    return [pscustomobject]@{computer = $computer; boot = $boot}
}
function Remove-PSSession { param($Session, [string]$ErrorAction) $script:removed += $Session.Id }
function Start-Sleep {
    param([int]$Milliseconds)
    $script:sleeps++
    if ($script:mode -ceq 'deadline') { [Threading.Thread]::Sleep(100) }
}
try {
    $connection = Wait-BettBoxManagedLabSession -VMId $vmId -Credential $credential
    Assert-BettBoxSessionTest ($connection.Session.Id -eq 3 -and $script:created -eq 3 -and $script:sleeps -eq 2) 'Initial connection must tolerate transient guest transport errors'
    Assert-BettBoxSessionTest ($connection.BootTime -ceq $newBoot -and $connection.Diagnostics.attempts -eq 3 -and $connection.Diagnostics.last_transport_error -ceq 'Guest transport is starting') 'Connection evidence must retain attempts, boot and the last transient error'
    Assert-BettBoxSessionTest ($script:removed.Count -eq 0) 'A successful returned session must remain owned by its caller'
    $script:mode = 'stale-boot'; $script:created = 0; $script:queried = 0; $script:removed = @(); $script:sleeps = 0
    $connection = Wait-BettBoxManagedLabSession -VMId $vmId -Credential $credential -PreviousBootTime $oldBoot
    Assert-BettBoxSessionTest ($connection.Session.Id -eq 2 -and $script:removed.Count -eq 1 -and $script:removed[0] -eq 1) 'A pre-restart session must close before retrying'
    Assert-BettBoxSessionTest ($connection.BootTime -ceq $newBoot -and $script:sleeps -eq 1) 'Restart readiness must require a later guest boot'
    $script:mode = 'query-failure'; $script:created = 0; $script:queried = 0; $script:removed = @()
    $connection = Wait-BettBoxManagedLabSession -VMId $vmId -Credential $credential
    Assert-BettBoxSessionTest ($connection.Session.Id -eq 2 -and $script:removed.Count -eq 1 -and $script:removed[0] -eq 1) 'An opened session whose first guest command fails must close before retrying'
    $script:mode = 'wrong-guest'; $script:created = 0; $script:queried = 0; $script:removed = @()
    Assert-BettBoxSessionThrows { Wait-BettBoxManagedLabSession -VMId $vmId -Credential $credential } 'Unexpected managed lab guest identity'
    Assert-BettBoxSessionTest ($script:created -eq 1 -and $script:removed.Count -eq 1) 'A wrong guest identity must fail immediately and close the candidate'
    $script:mode = 'invalid-boot'; $script:created = 0; $script:removed = @()
    Assert-BettBoxSessionThrows { Wait-BettBoxManagedLabSession -VMId $vmId -Credential $credential } 'Invalid managed lab guest boot time'
    Assert-BettBoxSessionTest ($script:created -eq 1 -and $script:removed.Count -eq 1) 'Invalid guest evidence must never be accepted as readiness'
    $script:created = 0
    Assert-BettBoxSessionThrows { Wait-BettBoxManagedLabSession -VMId ([guid]::Empty) -Credential $credential } 'Unexpected managed lab VM identity'
    Assert-BettBoxSessionThrows { Wait-BettBoxManagedLabSession -VMId $vmId -Credential $credential -PreviousBootTime 'unknown' } 'Invalid previous managed lab boot time'
    Assert-BettBoxSessionTest ($script:created -eq 0) 'Invalid fixed inputs must fail before attempting a session'
    $script:mode = 'deadline'; $script:created = 0; $script:sleeps = 0
    Assert-BettBoxSessionThrows { Wait-BettBoxManagedLabSession -VMId $vmId -Credential $credential -TimeoutSeconds 1 } 'Guest transport never became ready'
    Assert-BettBoxSessionTest ($script:created -gt 1 -and $script:created -lt 20) 'Transport failure must stop at the configured deadline'
} finally {
    Remove-Item Function:\New-PSSession
    Remove-Item Function:\Invoke-Command
    Remove-Item Function:\Remove-PSSession
    Remove-Item Function:\Start-Sleep
}
Write-Output "$count managed lab session checks passed"

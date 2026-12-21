$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Managed-LabHelpers.ps1')
$count = 0
function Assert-BettBoxRecovery([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
    $script:count++
}
function New-RecoveryStatus([string]$Boot, [long]$Checked) {
    [pscustomobject]@{daemon_online=$true;state=[pscustomobject]@{
        service_boot_id=$Boot;generation=6;phase='active';core_verified=$true;
        blocked_verified=$false;expected_ip='8.8.8.8';observed_ip='8.8.8.8';
        proxy_port=17890;checked_at=$Checked
    }}
}
$before=New-RecoveryStatus boot-a 100
$old=[pscustomobject]@{pid=100;created='1970-01-01T00:01:30.0000000Z'}
$new=[pscustomobject]@{pid=101;created='1970-01-01T00:01:50.0000000Z'}
$after=New-RecoveryStatus boot-a 111
Assert-BettBoxRecovery (-not (Test-BettBoxManagedRecoveryIdentity -Fault core-crash -BeforeStatus $before -BeforeCore $old -Status $before -Core $old)) 'Pre-crash cached active status must never prove recovery'
Assert-BettBoxRecovery (-not (Test-BettBoxManagedRecoveryIdentity -Fault core-crash -BeforeStatus $before -BeforeCore $old -Status $before -Core $new)) 'A new core with a stale pre-start probe must remain unverified'
Assert-BettBoxRecovery (Test-BettBoxManagedRecoveryIdentity -Fault core-crash -BeforeStatus $before -BeforeCore $old -Status $after -Core $new) 'Fresh active proof and a new core must confirm core recovery'
Assert-BettBoxRecovery (-not (Test-BettBoxManagedRecoveryIdentity -Fault service-crash -BeforeStatus $before -BeforeCore $old -Status $after -Core $new)) 'Service recovery requires a new boot identity'
$after.state.service_boot_id='boot-b'
Assert-BettBoxRecovery (Test-BettBoxManagedRecoveryIdentity -Fault service-crash -BeforeStatus $before -BeforeCore $old -Status $after -Core $new) 'Fresh service boot and core proof must confirm service recovery'
Assert-BettBoxRecovery (-not (Test-BettBoxManagedRecoveryIdentity -Fault core-crash -BeforeStatus $before -BeforeCore $old -Status $after -Core $new)) 'A core-only test cannot silently count a service restart'
foreach($field in 'daemon_online','phase','core_verified','blocked_verified','expected_ip','observed_ip','proxy_port','generation','service_boot_id','checked_at') {
    $changed=New-RecoveryStatus boot-a 111
    switch($field) {
        daemon_online {$changed.daemon_online=$false}
        phase {$changed.state.phase='recovering'}
        core_verified {$changed.state.core_verified=$false}
        blocked_verified {$changed.state.blocked_verified=$true}
        expected_ip {$changed.state.expected_ip='8.8.4.4'}
        observed_ip {$changed.state.observed_ip='8.8.4.4'}
        proxy_port {$changed.state.proxy_port=7890}
        generation {$changed.state.generation=7}
        service_boot_id {$changed.state.service_boot_id=''}
        checked_at {$changed.state.checked_at=109}
    }
    Assert-BettBoxRecovery (-not (Test-BettBoxManagedRecoveryIdentity -Fault core-crash -BeforeStatus $before -BeforeCore $old -Status $changed -Core $new)) "Invalid recovery field must be rejected $field"
}
foreach($core in @([pscustomobject]@{pid=0;created=$new.created},[pscustomobject]@{pid=101;created=$old.created},[pscustomobject]@{pid=101;created='invalid'},$null)) {
    Assert-BettBoxRecovery (-not (Test-BettBoxManagedRecoveryIdentity -Fault core-crash -BeforeStatus $before -BeforeCore $old -Status (New-RecoveryStatus boot-a 111) -Core $core)) 'Missing, stale or malformed core identity must be rejected'
}
$reused=[pscustomobject]@{pid=100;created=$new.created}
Assert-BettBoxRecovery (Test-BettBoxManagedRecoveryIdentity -Fault core-crash -BeforeStatus $before -BeforeCore $old -Status (New-RecoveryStatus boot-a 111) -Core $reused) 'PID reuse must be distinguished by creation time'
Write-Output "$count recovery identity checks passed"

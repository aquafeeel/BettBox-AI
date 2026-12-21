$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Managed-LabHelpers.ps1')
. (Join-Path $PSScriptRoot 'Managed-UserLaunchHelpers.ps1')
$count = 0
function Assert-BettBoxUserConfiguration([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
    $script:count++
}
$request = New-BettBoxManagedLabRequest -Candidate '{}' -Programs @('C:\BettBox-AI-Acceptance\Tools\ManagedProtectedProbe.exe')
$script:calls = [Collections.Generic.List[object]]::new()
$invoke = {
    param($argument, $body, $timeout)
    $script:calls.Add([pscustomobject]@{argument = $argument; body = $body; timeout = $timeout})
    $phase = if ($argument -ceq '--managed-configure' -or $body.op -ceq 'guarded_commit') { 'committed' } elseif ($body.op -ceq 'guarded_begin') { 'blocked' } else { 'applied' }
    [pscustomobject]@{ExitCode = 0; Stdout = (@{status = 'guarded_receipt'; receipt = @{request_id = $request.id; digest = $request.digest; generation = 7; service_boot_id = 'boot'; phase = $phase}} | ConvertTo-Json -Depth 6 -Compress)}
}
$receipt = Invoke-BettBoxManagedUserConfiguration -Request $request -Call $invoke -UseAdministratorBroker
Assert-BettBoxUserConfiguration ($calls.Count -eq 1) 'The installed broker must own the complete transaction in one invocation'
Assert-BettBoxUserConfiguration ($calls[0].argument -ceq '--managed-configure' -and $calls[0].body.op -ceq 'guarded_begin') 'The broker invocation must use the fixed configuration entry point'
Assert-BettBoxUserConfiguration ($calls[0].timeout -eq 105000) 'The finite fixture must accommodate the bounded native approval channel'
Assert-BettBoxUserConfiguration ($receipt.phase -ceq 'committed' -and $receipt.generation -eq 7) 'Only a verified committed receipt may authorize the fixture'
$calls.Clear()
$receipt = Invoke-BettBoxManagedUserConfiguration -Request $request -Call $invoke
Assert-BettBoxUserConfiguration ($calls.Count -eq 3) 'The existing direct protocol control must retain three ordered calls'
Assert-BettBoxUserConfiguration (($calls.body.op -join '|') -ceq 'guarded_begin|guarded_apply|guarded_commit') 'Direct protocol calls must preserve their order'
Assert-BettBoxUserConfiguration (@($calls | Where-Object argument -CNE '--managed-request').Count -eq 0) 'The control must keep using the explicit raw protocol entry point'
Assert-BettBoxUserConfiguration ($calls[1].body.receipt.phase -ceq 'blocked' -and $calls[2].body.receipt.phase -ceq 'applied') 'The control must forward each validated receipt'

foreach ($change in 'wrong-request', 'wrong-digest', 'held', 'wrong-phase', 'offline', 'oversized') {
    $script:change = $change
    $bad = {
        param($argument, $body, $timeout)
        $receipt = @{request_id = $request.id; digest = $request.digest; generation = 7; service_boot_id = 'boot'; phase = 'committed'}
        if ($script:change -ceq 'wrong-request') { $receipt.request_id = '0' * 64 }
        if ($script:change -ceq 'wrong-digest') { $receipt.digest = '0' * 64 }
        if ($script:change -ceq 'wrong-phase') { $receipt.phase = 'applied' }
        $status = if ($script:change -ceq 'held') { 'guarded_hold' } else { 'guarded_receipt' }
        $output = @{status = $status; receipt = $receipt} | ConvertTo-Json -Depth 6 -Compress
        if ($script:change -ceq 'oversized') { $output += ' ' * 262145 }
        [pscustomobject]@{ExitCode = $(if ($script:change -ceq 'offline') { 2 } else { 0 }); Stdout = $output}
    }
    $thrown = $false
    try { Invoke-BettBoxManagedUserConfiguration -Request $request -Call $bad -UseAdministratorBroker | Out-Null } catch { $thrown = $true }
    Assert-BettBoxUserConfiguration $thrown ('Unverified administrator configuration must fail ' + $change)
}
Write-Output "$count managed user configuration checks passed"

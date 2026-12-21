$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Managed-UserLaunchHelpers.ps1')
$count = 0
function Assert-BettBoxUserLaunch([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
    $script:count++
}
$profile = 'C:\Users\BettBoxAILab1234abcd'
$project = $profile + '\BettBoxAIUserLaunch\20261222T003000Z'
$sid = 'S-1-15-2-1027011787-1021153272-946572483-1608475847-398691432-3817309926-2208990679'
$logs = $profile + '\AppData\Local\BettBoxAI\ManagedLaunches\launch-owned'
function New-UserLaunchReceipt([int]$ApplicationExit = 0) {
    $start = @{ok = $true; status = 'started'; process_id = 42; appcontainer_sid = $sid; generation = 2; service_boot_id = 'boot'; logs_directory = $logs; shared_workspace_write = $project; production_ready = $false}
    $end = @{ok = ($ApplicationExit -eq 0); status = 'exited'; exit_code = $ApplicationExit; logs_directory = $logs; production_ready = $false}
    return [pscustomobject]@{ExitCode = $(if ($ApplicationExit -eq 0) { 0 } else { 2 }); Stdout = (($start | ConvertTo-Json -Compress) + "`n" + ($end | ConvertTo-Json -Compress)); Stderr = ''}
}
foreach ($code in 0, 10) {
    $p = New-UserLaunchReceipt $code
    $r = Assert-BettBoxManagedUserLaunchReceipt -ProcessResult $p -ExpectedSid $sid -ExpectedProfile $profile -ExpectedProject $project -ExpectedApplicationExit $code
    Assert-BettBoxUserLaunch ($r.started -and $r.application_exit -eq $code) 'A matching started and exited receipt should be accepted'
}
$pretty = New-UserLaunchReceipt
$objects = @($pretty.Stdout -split "`n" | ForEach-Object { $_ | ConvertFrom-Json })
$pretty.Stdout = (($objects[0] | ConvertTo-Json -Compress) + "`n" + ($objects[1] | ConvertTo-Json))
$parsed = Assert-BettBoxManagedUserLaunchReceipt -ProcessResult $pretty -ExpectedSid $sid -ExpectedProfile $profile -ExpectedProject $project -ExpectedApplicationExit 0
Assert-BettBoxUserLaunch ($parsed.started) 'The real compact started event and formatted exited receipt must both parse'
foreach ($output in @('{', '{"status":"error"}', ($pretty.Stdout + "`n{}"))) {
    $p = New-UserLaunchReceipt
    $p.Stdout = $output
    $rejected = $false
    try { $null = Assert-BettBoxManagedUserLaunchReceipt -ProcessResult $p -ExpectedSid $sid -ExpectedProfile $profile -ExpectedProject $project -ExpectedApplicationExit 0 } catch { $rejected = $true }
    Assert-BettBoxUserLaunch $rejected 'Incomplete, error-only and extra receipts must fail'
}
foreach ($change in @(
    @{Field = 'appcontainer_sid'; Value = 'S-1-15-2-1'},
    @{Field = 'generation'; Value = 0},
    @{Field = 'service_boot_id'; Value = ''},
    @{Field = 'process_id'; Value = 0},
    @{Field = 'production_ready'; Value = $true},
    @{Field = 'logs_directory'; Value = 'C:\Temp\other'},
    @{Field = 'shared_workspace_write'; Value = 'C:\Users\Administrator'}
)) {
    $p = New-UserLaunchReceipt
    $rows = @($p.Stdout -split "`n" | ForEach-Object { $_ | ConvertFrom-Json })
    $rows[0].($change.Field) = $change.Value
    $p.Stdout = ($rows | ForEach-Object { $_ | ConvertTo-Json -Compress }) -join "`n"
    $rejected = $false
    try { $null = Assert-BettBoxManagedUserLaunchReceipt -ProcessResult $p -ExpectedSid $sid -ExpectedProfile $profile -ExpectedProject $project -ExpectedApplicationExit 0 } catch { $rejected = $true }
    Assert-BettBoxUserLaunch $rejected ('A changed launch receipt must be rejected ' + $change.Field)
}
$runnerPath = Join-Path $PSScriptRoot 'Invoke-ManagedUserLaunchAcceptance.ps1'
$tokens = $null
$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($runnerPath, [ref]$tokens, [ref]$errors)
Assert-BettBoxUserLaunch ($errors.Count -eq 0) 'The finite ordinary-user acceptance must parse'
$source = [IO.File]::ReadAllText($runnerPath)
Assert-BettBoxUserLaunch ($source.Contains('Invoke-BettBoxLabUserProcess') -and $source.Contains('managed-launch') -and $source.Contains('non_administrator_verified')) 'The acceptance must exercise the installed product as an ordinary account'
Assert-BettBoxUserLaunch ($source.Contains('receiver_evidence_verified') -and $source.Contains('appcontainer_sid') -and $source.Contains('held-launch')) 'The acceptance must check actual token, receiver evidence and startup refusal'
Assert-BettBoxUserLaunch ($source -notmatch 'ManagedAppContainerProbe.exe|FwpmFilter|CheckNetIsolation|Register-ScheduledTask|schtasks|Restore-VMSnapshot|Remove-VM\s|Remove-VMSnapshot') 'The product launch test must not substitute a test launcher or change the package policy directly'
$sensitive = @('New-LocalUser', 'Add-LocalGroupMember', 'Disable-LocalUser', 'New-NetFirewallRule', 'Remove-NetFirewallRule', 'Set-DnsClientServerAddress', 'Start-Process', 'Stop-Job', 'Start-Job', 'Stop-Process', 'Set-Acl', 'New-NetIPAddress', 'Remove-NetIPAddress')
foreach ($command in @($ast.FindAll({param($node) $node -is [Management.Automation.Language.CommandAst]}, $true))) {
    if ($command.GetCommandName() -notin $sensitive) { continue }
    $parent = $command.Parent
    $remote = $false
    while ($parent) {
        if ($parent -is [Management.Automation.Language.CommandAst] -and $parent.GetCommandName() -ceq 'Invoke-Command') { $remote = $true; break }
        $parent = $parent.Parent
    }
    Assert-BettBoxUserLaunch $remote ('A mutating lab operation escaped a fixed guest ' + $command.GetCommandName())
}
Write-Output "$count ordinary-user launch acceptance checks passed"

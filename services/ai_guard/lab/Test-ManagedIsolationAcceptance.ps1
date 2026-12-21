$ErrorActionPreference = 'Stop'
$count = 0
function Assert-BettBoxIsolationRunner([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
    $script:count++
}
$launcher = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'ManagedAppContainerProbe.cs'))
Assert-BettBoxIsolationRunner ($launcher.Contains('BettBoxAI.Guarded.v1') -and $launcher.Contains('service-')) 'The lab launcher needs an explicit fixed service-profile mode'
$runner = Join-Path $PSScriptRoot 'Invoke-ManagedIsolationAcceptance.ps1'
$text = [IO.File]::ReadAllText($runner)
. (Join-Path $PSScriptRoot 'Managed-LabHelpers.ps1')
$evidencePath = Join-Path ([IO.Path]::GetTempPath()) ('BettBoxAI-utf8-evidence-' + [guid]::NewGuid().ToString('N') + '.json')
try {
    $message = [string][char]0x51fa + [char]0x73b0 + ' Windows PowerShell ' + [char]0x9519 + [char]0x8bef
    [IO.File]::WriteAllText($evidencePath, ('{"success":true,"last_transport_error":"' + $message + '"}'), [Text.UTF8Encoding]::new($false, $true))
    $evidence = Read-BettBoxManagedLabJson -LiteralPath $evidencePath
    Assert-BettBoxIsolationRunner ($evidence.success -and $evidence.last_transport_error -ceq $message) 'UTF-8 evidence must preserve non-ASCII errors on both PowerShell versions'
    [IO.File]::WriteAllBytes($evidencePath, [byte[]]@(0x7b, 0x22, 0x78, 0x22, 0x3a, 0x22, 0xff, 0x22, 0x7d))
    $invalidRejected = $false
    try { $null = Read-BettBoxManagedLabJson -LiteralPath $evidencePath } catch { $invalidRejected = $true }
    Assert-BettBoxIsolationRunner $invalidRejected 'Malformed UTF-8 evidence must be rejected'
} finally { Remove-Item -LiteralPath $evidencePath -ErrorAction SilentlyContinue }
Assert-BettBoxIsolationRunner ($text.Contains('Read-BettBoxManagedLabJson -LiteralPath $ManagedEvidence')) 'The prior service evidence must use the explicit UTF-8 reader'
$tokens = $null
$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($runner, [ref]$tokens, [ref]$errors)
Assert-BettBoxIsolationRunner ($errors.Count -eq 0) 'The service isolation runner must parse'
$argumentExpression = @($ast.FindAll({param($node) $node -is [Management.Automation.Language.ArrayExpressionAst] -and $node.Extent.Text.Contains("'service-' + `$mode")}, $true))
Assert-BettBoxIsolationRunner ($argumentExpression.Count -eq 1) 'The contained launcher argument expression must be unambiguous'
$mode = 'proxy'
$run = '20261221T150000Z'
$label = 'argument-boundaries'
$arguments = @(& ([scriptblock]::Create($argumentExpression[0].Extent.Text)))
Assert-BettBoxIsolationRunner ($arguments.Count -eq 3 -and $arguments[0] -ceq 'service-proxy' -and $arguments[1] -ceq $run -and $arguments[2] -ceq $label) 'The contained launcher must receive three separate arguments'
$script:unexpectedCalls = 0
function Get-VM { $script:unexpectedCalls++; throw 'Import must be passive' }
function Checkpoint-VM { $script:unexpectedCalls++; throw 'Import must be passive' }
try { . $runner } finally { Remove-Item Function:\Get-VM; Remove-Item Function:\Checkpoint-VM }
Assert-BettBoxIsolationRunner ($script:unexpectedCalls -eq 0 -and $null -ne (Get-Command Invoke-BettBoxManagedIsolationAcceptance -CommandType Function)) 'Import must expose the finite entry point without using Hyper-V'
Assert-BettBoxIsolationRunner ($text.Contains("'0a66a0bb-375e-4e37-91b3-9161edd29c14'") -and $text.Contains("'68931a5d-f6e4-45dd-9f2f-0a935815d5e6'") -and $text.Contains("SwitchType -ne 'Private'")) 'Both fixed private guests must be validated'
Assert-BettBoxIsolationRunner ($text.Contains('ExpectedSourceCommit') -and $text.Contains('Installed backend file hash mismatch') -and $text.Contains('Experiment binary identity mismatch')) 'Installed product and all experiment executables must be independently pinned'
Assert-BettBoxIsolationRunner ($text.Contains('Copied experiment file hash mismatch') -and $text.Contains('copied_files_verified')) 'Copied guest experiment files must retain the reviewed identities before execution'
Assert-BettBoxIsolationRunner ($text.Contains('node-started.json') -and $text.Contains('node-completed') -and $text.Contains('node_version')) 'Node startup and its explicit completed result must support the token and receiver evidence'
Assert-BettBoxIsolationRunner ($text.Contains("op = 'guarded_begin'") -and $text.Contains("op = 'guarded_apply'") -and $text.Contains("op = 'guarded_commit'") -and $text.Contains("op = 'guarded_cancel'")) 'Only the actual product service may change protection state'
Assert-BettBoxIsolationRunner ($text.Contains('ManagedIsolationRead.exe') -and $text -notmatch 'ManagedAppContainerPolicy|persistent-active|persistent-held|FwpmFilter|FwpmProvider|CheckNetIsolation.*-c') 'A read-only policy helper must never replace the product policy controller'
Assert-BettBoxIsolationRunner ($text.Contains('service-prepare') -and $text.Contains('service-loopback-enable') -and $text.Contains('service-cleanup') -and $text.Contains('BettBoxAI.Guarded.v1')) 'Only the fixed service profile can be prepared and cleaned'
Assert-BettBoxIsolationRunner ($text.Contains('child-other') -and $text.Contains('system-dns') -and $text.Contains('node-child-proxy') -and $text.Contains('node-system-dns')) 'Native and Node child process and system DNS cases must be explicit'
Assert-BettBoxIsolationRunner ($text.Contains('first-proxy') -and $text.Contains('core-crash') -and $text.Contains('service-crash') -and $text.Contains('old_core_absent')) 'Upstream, core and service faults must verify first requests and old-core removal'
Assert-BettBoxIsolationRunner ($text.Contains('Test-BettBoxManagedRecoveryIdentity -Fault $Fault') -and $text.Contains('fresh_identity_verified=$true') -and $text.Contains('Wait-IsolationRecovery $fault $beforeCrashStatus $beforeCrashCore')) 'Crash recovery must require a new core and fresh probe before a successful request'
Assert-BettBoxIsolationRunner ($text.Contains('Wait-BettBoxManagedLabSession') -and $text.Contains('reboot-held') -and $text.Contains('reboot-active')) 'Reboot testing must preserve fixed guest readiness and both policy states'
Assert-BettBoxIsolationRunner ($text.Contains('receiver_evidence_verified') -and $text.Contains('The successful proxy probe bypassed the residential fixture') -and $text.Contains('Contained traffic reached the receiver')) 'The receiver must prove both fixed-route success and absence of blocked traffic'
Assert-BettBoxIsolationRunner ($text.Contains('profile_cleanup_error') -and $text.Contains('final_hold_error') -and $text.Contains('owned fixture rule remained')) 'Final hold and owned cleanup must each be verified'
Assert-BettBoxIsolationRunner ($text -notmatch '(?i)New-ScheduledTask|Register-ScheduledTask|schtasks|Invoke-Expression|scriptblock\]::Create|Remove-VMSnapshot|Remove-VM\s|Restore-VMSnapshot|Set-VMSwitch|Set-NetRoute|Remove-NetRoute|Remove-NetFirewallRule.*BettBoxAI-Strict') 'The experiment must not reset guests, create automations or remove product protection'
$sensitive = @('New-NetFirewallRule', 'Remove-NetFirewallRule', 'Stop-Process', 'Stop-Job', 'Start-Job', 'Set-ExecutionPolicy', 'Remove-NetIPAddress', 'New-NetIPAddress', 'Set-DnsClientServerAddress')
foreach ($command in @($ast.FindAll({param($node) $node -is [Management.Automation.Language.CommandAst]}, $true))) {
    if ($command.GetCommandName() -notin $sensitive) { continue }
    $insideRemote = $false
    $parent = $command.Parent
    while ($parent) {
        if ($parent -is [Management.Automation.Language.CommandAst] -and $parent.GetCommandName() -ceq 'Invoke-Command') { $insideRemote = $true; break }
        $parent = $parent.Parent
    }
    Assert-BettBoxIsolationRunner $insideRemote "Mutation must stay inside a fixed guest $($command.GetCommandName())"
}
Write-Output "$count service isolation runner checks passed"

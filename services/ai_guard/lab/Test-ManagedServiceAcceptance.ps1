$ErrorActionPreference = 'Stop'
$count = 0
function Assert-BettBoxManagedRunner([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
    $script:count++
}
$runner = Join-Path $PSScriptRoot 'Invoke-ManagedServiceAcceptance.ps1'
$receiver = Join-Path $PSScriptRoot 'managed-receiver.ps1'
$text = [IO.File]::ReadAllText($runner)
$tokens = $null
$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($runner, [ref]$tokens, [ref]$errors)
Assert-BettBoxManagedRunner ($errors.Count -eq 0) 'Managed runner syntax must parse'
$null = [Management.Automation.Language.Parser]::ParseFile($receiver, [ref]$tokens, [ref]$errors)
Assert-BettBoxManagedRunner ($errors.Count -eq 0) 'Managed receiver syntax must parse'
$script:unexpectedCalls = 0
function Get-VM { $script:unexpectedCalls++; throw 'Dot sourcing must be passive' }
function Checkpoint-VM { $script:unexpectedCalls++; throw 'Dot sourcing must be passive' }
function Restore-VMSnapshot { $script:unexpectedCalls++; throw 'Dot sourcing must be passive' }
try { . $runner } finally {
    Remove-Item Function:\Get-VM
    Remove-Item Function:\Checkpoint-VM
    Remove-Item Function:\Restore-VMSnapshot
}
Assert-BettBoxManagedRunner ($script:unexpectedCalls -eq 0) 'Importing a runner must not touch Hyper-V'
Assert-BettBoxManagedRunner ($null -ne (Get-Command Invoke-BettBoxManagedServiceAcceptance -CommandType Function)) 'Runner function must be available after passive import'
Assert-BettBoxManagedRunner ($text.Contains("'0a66a0bb-375e-4e37-91b3-9161edd29c14'") -and $text.Contains("'68931a5d-f6e4-45dd-9f2f-0a935815d5e6'")) 'Both VM IDs must be pinned'
Assert-BettBoxManagedRunner ($text.Contains("'BettBox-AI-Test-Pro'") -and $text.Contains("'BettBox-AI-Receiver'") -and $text.Contains("'Private'")) 'VM names and private switch must be checked'
Assert-BettBoxManagedRunner ($text.IndexOf('if (-not $RestoreCleanDisposableGuest)') -lt $text.IndexOf('Checkpoint-VM -VM $proVm')) 'A reset must require explicit opt-in before VM mutation'
Assert-BettBoxManagedRunner ($text.IndexOf("'preserved-state.json'") -lt $text.IndexOf('Restore-VMSnapshot -VMSnapshot')) 'Preservation evidence must be written before restoring'
Assert-BettBoxManagedRunner ($text.Contains('$preserved = Wait-BettBoxManagedLabCheckpoint -VMId $proVm.Id') -and $text.IndexOf('$preserved = Wait-BettBoxManagedLabCheckpoint') -lt $text.IndexOf('Restore-VMSnapshot -VMSnapshot')) 'A preservation checkpoint must be verified before restoring'
Assert-BettBoxManagedRunner ($text.Contains("'Clean-Windows-Offline-Test-Binaries'")) 'Only the known clean baseline may be restored'
Assert-BettBoxManagedRunner ($text.Contains('ExpectedInstallerSha256') -and $text.Contains('Guest installer hash mismatch') -and $text.Contains('Installed backend file hash mismatch')) 'The installer and copied backend need independent hash checks'
Assert-BettBoxManagedRunner ($text -notmatch '(?i)New-ScheduledTask|Register-ScheduledTask|schtasks|Invoke-Expression|scriptblock\]::Create|Remove-VMSnapshot|Remove-VM\s|Set-VMNetworkAdapter|Set-VMSwitch|Set-NetRoute|Remove-NetRoute') 'Runner must not create persistent tasks, accept executable callbacks, or weaken lab isolation'
$sensitive = @('New-NetFirewallRule', 'Remove-NetFirewallRule', 'Stop-Process', 'Stop-Job', 'Start-Job', 'Set-ExecutionPolicy', 'Set-NetIPInterface', 'Remove-NetIPAddress', 'New-NetIPAddress')
$commands = @($ast.FindAll({ param($node) $node -is [Management.Automation.Language.CommandAst] }, $true))
foreach ($command in $commands) {
    if ($command.GetCommandName() -notin $sensitive) { continue }
    $insideRemote = $false
    $parent = $command.Parent
    while ($null -ne $parent) {
        if ($parent -is [Management.Automation.Language.CommandAst] -and $parent.GetCommandName() -eq 'Invoke-Command') { $insideRemote = $true; break }
        $parent = $parent.Parent
    }
    Assert-BettBoxManagedRunner $insideRemote ("Network and process mutations must be confined to a guest $($command.GetCommandName())")
}
Assert-BettBoxManagedRunner ($text.Contains('if ($rule.Description -cne $run -or $rule.DisplayName -cne $name)')) 'Receiver rule cleanup must verify this run owns the rule'
Assert-BettBoxManagedRunner ($text.Contains('Wait-ManagedLabPhase recovering') -and $text.Contains('Wait-ManagedLabPhase active')) 'Recovery must use verified service readback'
Assert-BettBoxManagedRunner ($text.Contains('core-crash-first') -and $text.Contains('service-crash-first') -and $text.Contains('"$role-first-request"')) 'Fault cases must probe the first request after explicit local termination'
Assert-BettBoxManagedRunner ($text.Contains('"$role-tunnel-first-request"') -and $text.Contains("'--proxytunnel'") -and $text.Contains('A pre-fault managed core survived the verified hold')) 'Each upstream fault must test a CONNECT request and prove the old managed process cannot retain it after hold'
Assert-BettBoxManagedRunner ($text.Contains('A recovered managed core reused the pre-fault process') -and $text.Contains('before=$before;held=$held;after=$after')) 'Recovery must record and verify a fresh managed process identity'
Assert-BettBoxManagedRunner ($text.Contains('Invoke-ManagedLabProbe healthy-unlisted-proxy $false $true $true') -and $text.Contains('Invoke-ManagedLabProbe healthy-unlisted-tunnel $false $true $true $true')) 'Unlisted executables must use the same dedicated residential path for HTTP and CONNECT'
Assert-BettBoxManagedRunner ($text.Contains('Invoke-ManagedLabProbe "$role-unlisted-first-request" $false $true $false') -and $text.Contains('Invoke-ManagedLabProbe "$role-unlisted-tunnel-first-request" $false $true $false $true') -and $text.Contains('Invoke-ManagedLabProbe "$role-unlisted-restored" $false $true $true') -and $text.Contains('Invoke-ManagedLabProbe "$role-unlisted-tunnel-restored" $false $true $true $true')) 'Each upstream fault must reject the first unlisted HTTP and CONNECT requests and verify residential recovery'
Assert-BettBoxManagedRunner ($text.Contains('changed-ip-held') -and $text.Contains("'1.1.1.1'")) 'Synthetic changed-exit hold must be covered'
Assert-BettBoxManagedRunner ($text.Contains("foreach (`$protocol in 'TCP', 'UDP')") -and $text.Contains('listener-conflict-$protocol') -and $text.Contains('managed listener failure was incorrectly accepted')) 'Both TCP and UDP listener conflicts must reject apply and preserve a verified hold'
Assert-BettBoxManagedRunner ($text.Contains('$global:ManagedLabConflictSockets[$protocol].Dispose()') -and $text.Contains('A failed managed core remained running')) 'Port conflict cleanup must close only its owned socket and require the failed core to stop'
Assert-BettBoxManagedRunner ($text.IndexOf('$global:ManagedLabConflictSockets = @{}') -lt $text.IndexOf('$conflictBegin = Invoke-Command') -and $text.Contains('Both conflicting sockets must exist before the first reservation')) 'Pre-existing TCP and UDP conflicts must be created before bind reservation is installed'
Assert-BettBoxManagedRunner ($text.Contains('Test-ManagedLabPortReservation initial-held') -and $text.Contains('Test-ManagedLabPortReservation final-held') -and $text.Contains('$errorCode -ne 10013')) 'Bind protection must reject untrusted IPv4 and IPv6 sockets with WSAEACCES while the trusted core is absent'
Assert-BettBoxManagedRunner ($text.Contains('final-held-proxy') -and $text.Contains('final-held-direct') -and $text.Contains('final-ordinary')) 'Final hold needs real traffic and an ordinary positive control'
Assert-BettBoxManagedRunner ($text.Contains('Assert-BettBoxManagedLabEvidence -Entries $entries -Checks $checks.ToArray()')) 'Receiver evidence must confirm both positive and blocked requests'
Assert-BettBoxManagedRunner ($text.Contains("Connect-VMNetworkAdapter -VMNetworkAdapter `$restoredAdapters[0] -SwitchName 'BettBox-AI-Isolated-Lab'") -and $text.Contains("'00155D017E0A'")) 'Restored hardware may only connect the pinned MAC to the private lab switch'
Assert-BettBoxManagedRunner ($text.Contains(".State -ne 'Running') { Start-VM -VM `$proVm") -and $text.Contains('$nodeDirectory =') -and $text -notmatch '(?im)^\s*\$home\s*=') 'Restored saved-state guests must start and receiver setup must avoid the read-only HOME variable'
Assert-BettBoxManagedRunner ($text.Contains("if (`$adapters.Count -ne 1) { throw 'Unexpected VM network adapter count' }") -and $text.Contains("New-NetIPAddress -InterfaceIndex `$index -AddressFamily IPv4 -IPAddress 192.0.2.10 -PrefixLength 24") -and $text.Contains("if (@((Get-NetRoute) | Where-Object { `$_.DestinationPrefix -in '0.0.0.0/0', '::/0' }).Count) { throw 'Unexpected default route after baseline preparation' }")) 'Baseline network preparation must validate adapter count and remain private without a default route'
Assert-BettBoxManagedRunner ($text.Contains('if ($rcv -and $receiverPrepared)') -and $text.Contains('$proFilesPrepared')) 'Cleanup must not act on guest resources that this run never prepared'
Assert-BettBoxManagedRunner ($text.LastIndexOf('foreach ($socket in @($global:ManagedLabConflictSockets.Values))') -lt $text.IndexOf("op = 'guarded_cancel'")) 'All run-owned conflict sockets must close before final hold and bind verification even when begin fails'
Assert-BettBoxManagedRunner ($text.Contains('$result.initial_runtime_prepared =') -and $text.Contains('Runtime core was not staged before the first guarded request') -and $text.IndexOf('$result.initial_runtime_prepared =') -lt $text.IndexOf('$result.preexisting_listener_conflicts =')) 'The actual installed service must prove core staging before the first guarded request'
Assert-BettBoxManagedRunner ($text.Contains('$result.initial_connection = $connection.Diagnostics') -and $text.Contains('$result.reboot_connection = $connection.Diagnostics') -and $text.Contains('-PreviousBootTime $bootBefore')) 'Initial and restarted sessions must use validated retry and retain connection timing evidence'
Assert-BettBoxManagedRunner ($text.Contains('No verified guest session was available for final hold verification')) 'Missing guest access must be recorded as an unverified final hold'
$receiverText = [IO.File]::ReadAllText($receiver)
Assert-BettBoxManagedRunner ($receiverText.Contains("'192.0.2.20'") -and $receiverText.Contains("'AI-GUARD-RCV'") -and $receiverText.Contains("@('8.8.8.8', '1.1.1.1')")) 'Receiver must stay fixed to offline synthetic data'
Write-Output "$count managed service runner checks passed"

$ErrorActionPreference = 'Stop'
$count = 0
function Assert-BettBoxProtocolRunner([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
    $script:count++
}
$runner = Join-Path $PSScriptRoot 'Invoke-ManagedProtocolAcceptance.ps1'
$source = Join-Path $PSScriptRoot 'ManagedNetworkProbe.cs'
$tokens = $null
$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($runner, [ref]$tokens, [ref]$errors)
Assert-BettBoxProtocolRunner ($errors.Count -eq 0) 'Protocol runner syntax must parse'
$script:unexpectedCalls = 0
function Get-VM { $script:unexpectedCalls++; throw 'Import must be passive' }
function New-PSSession { $script:unexpectedCalls++; throw 'Import must be passive' }
try { . $runner } finally { Remove-Item Function:\Get-VM; Remove-Item Function:\New-PSSession }
Assert-BettBoxProtocolRunner ($script:unexpectedCalls -eq 0) 'Import must leave Hyper-V untouched'
Assert-BettBoxProtocolRunner ($null -ne (Get-Command Invoke-BettBoxManagedProtocolAcceptance -CommandType Function)) 'Protocol entry point must be available'
$text = [IO.File]::ReadAllText($runner)
Assert-BettBoxProtocolRunner ($text.Contains("'0a66a0bb-375e-4e37-91b3-9161edd29c14'") -and $text.Contains("'68931a5d-f6e4-45dd-9f2f-0a935815d5e6'")) 'Both VM IDs must be fixed'
Assert-BettBoxProtocolRunner ($text.Contains("'Private'") -and $text.Contains("'BettBox-AI-Isolated-Lab'")) 'Protocol traffic must stay on the private switch'
Assert-BettBoxProtocolRunner ($text.Contains('prior.success -cne $true') -and $text.Contains('source_dirty -cne $false') -and $text.Contains('The installed backend identity changed')) 'Protocol tests must bind to a successful clean managed build'
Assert-BettBoxProtocolRunner ($text.IndexOf("'preserved-state.json'") -lt $text.IndexOf('New-NetIPAddress')) 'Checkpoint evidence must precede guest network changes'
Assert-BettBoxProtocolRunner ($text -notmatch '(?i)Restore-VMSnapshot|Remove-VMSnapshot|Remove-VM\s|Set-VMSwitch|New-ScheduledTask|Register-ScheduledTask|Invoke-Expression|scriptblock\]::Create|Set-NetRoute|Remove-NetRoute') 'The supplemental runner must preserve existing VM history and routing'
$sensitive = @('New-NetIPAddress', 'Remove-NetIPAddress', 'Set-DnsClientServerAddress', 'New-NetFirewallRule', 'Remove-NetFirewallRule', 'Start-Process', 'Stop-Process', 'Start-Job', 'Stop-Job', 'Set-ExecutionPolicy')
foreach ($command in @($ast.FindAll({ param($node) $node -is [Management.Automation.Language.CommandAst] }, $true))) {
    if ($command.GetCommandName() -notin $sensitive) { continue }
    $remote = $false
    for ($parent = $command.Parent; $null -ne $parent; $parent = $parent.Parent) {
        if ($parent -is [Management.Automation.Language.CommandAst] -and $parent.GetCommandName() -ceq 'Invoke-Command') { $remote = $true; break }
    }
    Assert-BettBoxProtocolRunner $remote ("Network and process changes must remain guest-scoped $($command.GetCommandName())")
}
Assert-BettBoxProtocolRunner ($text.Contains('ProtocolDnsBefore') -and $text.Contains('-ResetServerAddresses') -and $text.Contains('ProtocolAddressAdded')) 'Temporary DNS and IPv6 settings must have owned cleanup'
Assert-BettBoxProtocolRunner ($text.Contains('The protocol preservation checkpoint was not verified') -and $text.Contains('A previous protocol run requires explicit checkpoint recovery before retry')) 'Retries must preserve an unprotected existing-socket baseline'
Assert-BettBoxProtocolRunner ($text.Contains('Complete-ProtocolStream existing-direct') -and $text.Contains('Complete-ProtocolStream existing-proxy')) 'Both pre-enrollment and proxy sockets must be observed across policy transitions'
Assert-BettBoxProtocolRunner ($text.Contains('active-unlisted-child') -and $text.Contains('held-unlisted-child') -and $text.Contains('held-protected-system-dns')) 'Unlisted children and delegated DNS must be measured explicitly'
Assert-BettBoxProtocolRunner ($text.Contains('ReceiverCount') -and $text.Contains('received_forbidden_labels') -and $text.Contains('receiver_evidence_verified')) 'A process error alone must not count as a traffic block'
$fixture = [IO.File]::ReadAllText($source)
Assert-BettBoxProtocolRunner ($fixture.Contains('This fixture requires a disposable lab guest') -and $fixture.Contains('AI-GUARD-PRO') -and $fixture.Contains('AI-GUARD-RCV')) 'The fixture must reject a normal host invocation'
Assert-BettBoxProtocolRunner ($fixture.Contains('192.0.2.20') -and $fixture.Contains('fd00:be77:b0a1::20') -and $fixture.Contains('.bettbox-ai.test')) 'All fixture destinations must be reserved lab addresses'
Assert-BettBoxProtocolRunner ($fixture.Contains('TimeSpan') -or $fixture.Contains('lifetime.Elapsed.TotalMinutes < 25')) 'Listeners must have a finite lifetime'
Write-Output "$count managed protocol runner checks passed"

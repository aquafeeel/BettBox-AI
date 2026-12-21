[CmdletBinding()]
param(
    [string]$Go,
    [string]$CSharp,
    [string]$OutputDirectory
)

$ErrorActionPreference = 'Stop'
$count = 0
function Assert-BettBoxAppContainerProbe([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
    $script:count++
}
$launcher = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'ManagedAppContainerProbe.cs'))
$native = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'ManagedAppContainerNetworkProbe.go'))
Assert-BettBoxAppContainerProbe ($launcher.Contains('COMPUTERNAME') -and $launcher.Contains('AI-GUARD-PRO') -and $native.Contains('This native probe requires the disposable protected guest')) 'Both executables must reject a normal host'
Assert-BettBoxAppContainerProbe ($launcher.IndexOf('This experiment requires the disposable protected guest') -lt $launcher.IndexOf('Check(CreateAppContainerProfile(')) 'The profile guard must run before profile creation'
Assert-BettBoxAppContainerProbe ($launcher.Contains('BettBoxAI.Lab.') -and $launcher.Contains('appcontainer.owned') -and $launcher.Contains('The current run does not own this profile')) 'Profile mutations must bind to a fixed per-run lab identity'
Assert-BettBoxAppContainerProbe ($launcher.Contains('caps.AppContainerSid = sid; // Deliberately no network capabilities.') -and $launcher.Contains('new IntPtr(0x20009)')) 'The native launch must supply AppContainer security capabilities without network capabilities'
Assert-BettBoxAppContainerProbe ($launcher.Contains('JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE') -and $launcher.IndexOf('AssignProcessToJobObject(job, process.Process)') -lt $launcher.IndexOf('ResumeThread(process.Thread)')) 'The suspended probe must join its owned terminating job before it runs'
Assert-BettBoxAppContainerProbe ($launcher.Contains('WaitForSingleObject(process.Process, 10000)') -and $launcher.Contains('DeleteAppContainerProfile(Name)') -and $launcher.Contains('RemoveGrant(binaryRoot')) 'A bounded run must support owned profile and ACL cleanup'
Assert-BettBoxAppContainerProbe ($launcher.Contains('LoopbackExempt ') -and $launcher.Contains('"-a" : "-d"') -and -not $launcher.Contains('LoopbackExempt -c')) 'Loopback changes must name only this run profile and never clear the exemption list'
Assert-BettBoxAppContainerProbe ($launcher.Contains('BeginOutputReadLine()') -and $launcher.Contains('BeginErrorReadLine()') -and -not $launcher.Contains('StandardOutput.ReadToEnd()')) 'Native utility output must not bypass the process timeout'
Assert-BettBoxAppContainerProbe ($launcher.Contains('CreateWindowStation(') -and $launcher.Contains('CloseWindowStation(') -and $launcher.Contains('startup.Startup.Desktop = desktop.Path') -and $launcher.Contains('S:(ML;;NW;;;LW)')) 'Service-session runtime tests require an owned low-integrity desktop with bounded cleanup'
Assert-BettBoxAppContainerProbe ($launcher.Contains('new IntPtr(0x20002)') -and $launcher.Contains('startup.Startup.Flags = 0x100') -and $launcher.Contains('.launcher.err')) 'Runtime diagnostics must inherit only the explicit three owned standard handles'
Assert-BettBoxAppContainerProbe ($launcher.Contains('GrantAncestorMetadata') -and $launcher.Contains('FileSystemRights.ReadAttributes, InheritanceFlags.None') -and $launcher.Contains('foreach (string path in MetadataAncestors) RemoveGrant(path, identity)')) 'Node path canonicalization may receive only non-inherited ancestor metadata permission with owned cleanup'
Assert-BettBoxAppContainerProbe ($native.StartsWith('//go:build windows') -and -not $launcher.Contains('dns-udp|dns-tcp')) 'The Windows-only native probe and launcher must expose matching implemented modes'
Assert-BettBoxAppContainerProbe ($native.Contains('GetTokenInformation') -and $native.Contains('29,') -and $native.Contains('"appcontainer": contained') -and $native.Contains('.started.json')) 'The probe must record its actual token and successful program startup'
Assert-BettBoxAppContainerProbe ($native.Contains('31,') -and $native.Contains('"appcontainer_sid": packageSid')) 'The native probe must record the actual package SID as well as its restricted-token flag'
Assert-BettBoxAppContainerProbe ($native.Contains('3*time.Second') -and $native.Contains('LookupHost(ctx,') -and $native.Contains('ManagedUnlistedChildProbe.exe')) 'DNS and child execution must have explicit observable tests'
Assert-BettBoxAppContainerProbe ($native.Contains('192.0.2.20:18766') -and $native.Contains('[fd00:be77:b0a1::20]:18766') -and $native.Contains('.bettbox-ai.test')) 'The native probe must stay on reserved lab destinations'
Assert-BettBoxAppContainerProbe ($launcher -notmatch 'DownloadString|HttpClient|WebClient|Invoke-Expression' -and $native -notmatch 'https?://') 'The experiment must not download or contact public destinations'
$runnerPath=Join-Path $PSScriptRoot 'Invoke-AppContainerAcceptance.ps1'
$runner=[IO.File]::ReadAllText($runnerPath)
Assert-BettBoxAppContainerProbe ($runner.Contains('$marker.appcontainer_sid -cne $result.package_sid') -and $runner.Contains('$result.package_sid=')) 'Contained parent and child tokens must match the SID created for this exact run'
$policy=[IO.File]::ReadAllText((Join-Path $PSScriptRoot '..\crates\cg-platform\examples\appcontainer_policy_lab.rs'))
Assert-BettBoxAppContainerProbe ($policy.Contains('AppContainerControl') -and $runner.Contains('SetAccessRuleProtection($true,$false)') -and $native.Contains('control-probe')) 'Policy control files must be outside the AppContainer write grant and tested for denied writes'
Assert-BettBoxAppContainerProbe ($policy.Contains('FWPM_FILTER_FLAG_PERSISTENT') -and $policy.Contains('FWPM_PROVIDER_FLAG_PERSISTENT') -and $policy.Contains('FWPM_SUBLAYER_FLAG_PERSISTENT') -and $policy.Contains('BettBoxAIGuardService')) 'Explicit persistent experiments must persist the filters and their containers with an auto-start lab service identity'
Assert-BettBoxAppContainerProbe ($policy.Contains('FWPM_FILTER_FLAG_DISABLED.0') -and $policy.Contains('Lab provider persistence or service readback mismatch') -and $policy.Contains('Lab sublayer persistence or ownership readback mismatch')) 'Persistent readback must reject disabled rules and mismatched container ownership'
Assert-BettBoxAppContainerProbe ($runner.Contains('$PersistentPolicy') -and $runner.Contains('persistent-read-') -and $runner.Contains('controller_exited_verified')) 'A separate process must read policy after the writer exits'
Assert-BettBoxAppContainerProbe ($runner.Contains('$Phase,$run,([bool]$PersistentPolicy)')) 'The remote policy mode must be passed as a boolean expression so the dynamic mode remains false'
Assert-BettBoxAppContainerProbe ($policy.Contains('fn cleanup(') -and $policy.Contains('Delete owned lab provider') -and $runner.Contains('persistent-cleanup')) 'Cleanup must remove only exact validated run policy before deleting its profile'
Assert-BettBoxAppContainerProbe ($runner.Contains('persistent-pause-active') -and $runner.Contains('uncommitted_release=$true') -and $policy.Contains('The finite uncommitted lab transaction expired')) 'The finite crash test must interrupt an uncommitted release and retain the prior hold'
Assert-BettBoxAppContainerProbe ($runner.Contains('$RestartProtectedGuest') -and $runner.Contains('read_before_write=$true') -and $runner.Contains('local-pre-reboot.jsonl')) 'The optional guest reboot must read persisted protection before writing policy and preserve earlier receiver evidence'
$tokens=$null
$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($runnerPath,[ref]$tokens,[ref]$errors)
Assert-BettBoxAppContainerProbe ($errors.Count -eq 0) 'The finite runner must parse'
$script:unexpected=0
function Get-VM {$script:unexpected++;throw 'Import must be passive'}
function New-PSSession {$script:unexpected++;throw 'Import must be passive'}
try{. $runnerPath}finally{Remove-Item Function:\Get-VM;Remove-Item Function:\New-PSSession}
Assert-BettBoxAppContainerProbe ($script:unexpected -eq 0 -and $null -ne (Get-Command Invoke-BettBoxAppContainerAcceptance -CommandType Function)) 'Import must expose the runner without touching Hyper-V'
$fixtureCredential=[pscredential]::new('UnusedLabTest',(ConvertTo-SecureString 'unused-test-fixture' -AsPlainText -Force))
$invalidRebootRejected=$false
try{
    Invoke-BettBoxAppContainerAcceptance -Fixture unused -Launcher unused -Native unused -Policy unused -Core unused -ExpectedFixtureSha256 unused -ExpectedLauncherSha256 unused -ExpectedNativeSha256 unused -ExpectedPolicySha256 unused -ExpectedCoreSha256 unused -ProCredential $fixtureCredential -RcvCredential $fixtureCredential -EvidenceDirectory unused -RestartProtectedGuest|Out-Null
}catch{$invalidRebootRejected=$_.Exception.Message -ceq 'Guest reboot verification requires the explicit persistent lab policy'}
Assert-BettBoxAppContainerProbe $invalidRebootRejected 'A reboot request without persistent policy must stop before any host or guest operations'
Assert-BettBoxAppContainerProbe ($runner.Contains('Global\BettBoxAIManagedLabAcceptance') -and $runner.Contains('$mutex.ReleaseMutex()')) 'The supplemental run must share the finite lab lock'
Assert-BettBoxAppContainerProbe ($runner.Contains("'0a66a0bb-375e-4e37-91b3-9161edd29c14'") -and $runner.Contains("'68931a5d-f6e4-45dd-9f2f-0a935815d5e6'") -and $runner.Contains("'Private'")) 'Only the two fixed private guests may be used'
Assert-BettBoxAppContainerProbe ($runner.Contains('$ExpectedPolicySha256') -and $runner.Contains('$ExpectedCoreSha256') -and $runner.Contains('Experiment binary identity mismatch')) 'All executables must have caller-pinned hashes'
Assert-BettBoxAppContainerProbe ($runner.Contains('$ExpectedNodeSha256') -and $runner.Contains('node_version') -and $launcher.Contains('bool nodeOperation')) 'Optional Node tests must pin their executable and distinguish runtime startup from network errors'
Assert-BettBoxAppContainerProbe ($runner.Contains("rules=@('MATCH,Residential')") -and $runner.Contains("'dialer-proxy'='Airport'")) 'All traffic on the isolated proxy must retain the fixed two-hop chain'
Assert-BettBoxAppContainerProbe ($runner.Contains('contained-held-') -and $runner.Contains('contained-active-') -and $runner.Contains('contained-final-') -and $runner.Contains('child-proxy')) 'The inherited child must be tested across held and active package policy'
Assert-BettBoxAppContainerProbe ($runner.Contains('requests queued by the previous core') -and $runner.Contains("Stop-BettBoxLabCore `$core;`$global:ExperimentCores.Remove('client')") -and $runner.Contains('$node-restored-child-held')) 'Fault recovery must discard the old core and prove both probes remain held before release'
Assert-BettBoxAppContainerProbe ($runner.Contains('receiver_evidence_verified') -and $runner.Contains('Probe token or child identity mismatch') -and $runner.Contains('The successful proxy probe bypassed')) 'Token, child path and receiver source must support each conclusion'
Assert-BettBoxAppContainerProbe ($runner -notmatch '(?i)Restore-VMSnapshot|Remove-VMSnapshot|Remove-VM\s|Set-VMSwitch|Set-NetRoute|Remove-NetRoute|Register-ScheduledTask|Invoke-Expression|Import-Clixml') 'The runner must preserve VM history and routing and receive credentials explicitly'
$sensitive=@('New-NetIPAddress','Remove-NetIPAddress','Set-DnsClientServerAddress','New-NetFirewallRule','Remove-NetFirewallRule','Start-Process','Stop-Process','Set-ExecutionPolicy')
foreach($command in @($ast.FindAll({param($node)$node -is [Management.Automation.Language.CommandAst]},$true))){
    if($command.GetCommandName() -notin $sensitive){continue}
    $remote=$false
    for($parent=$command.Parent;$null -ne $parent;$parent=$parent.Parent){if($parent -is [Management.Automation.Language.CommandAst] -and $parent.GetCommandName() -ceq 'Invoke-Command'){$remote=$true;break}}
    Assert-BettBoxAppContainerProbe $remote ('Network and process changes must remain guest-scoped '+$command.GetCommandName())
}
if ($Go -or $CSharp -or $OutputDirectory) {
    if (-not $Go -or -not $CSharp -or -not $OutputDirectory) { throw 'Provide all explicit compiler and output paths' }
    if ($env:COMPUTERNAME -in 'AI-GUARD-PRO', 'AI-GUARD-RCV') { throw 'Host refusal checks require the build host' }
    $output = [IO.Path]::GetFullPath($OutputDirectory)
    New-Item -ItemType Directory -Path $output -Force | Out-Null
    $launcherExe = Join-Path $output 'ManagedAppContainerProbe.exe'
    $nativeExe = Join-Path $output 'ManagedAppContainerNetworkProbe.exe'
    & $CSharp /nologo /warnaserror+ /optimize+ /target:exe /platform:x64 ("/out:$launcherExe") (Join-Path $PSScriptRoot 'ManagedAppContainerProbe.cs')
    Assert-BettBoxAppContainerProbe ($LASTEXITCODE -eq 0) 'The launcher must compile with warnings treated as errors'
    & $Go build -trimpath -ldflags '-s -w' -o $nativeExe (Join-Path $PSScriptRoot 'ManagedAppContainerNetworkProbe.go')
    Assert-BettBoxAppContainerProbe ($LASTEXITCODE -eq 0) 'The native probe must compile'
    $process = [Diagnostics.Process]::Start([Diagnostics.ProcessStartInfo]@{FileName = $launcherExe; Arguments = 'prepare 20261221T000000Z host-refusal'; UseShellExecute = $false; CreateNoWindow = $true})
    try { Assert-BettBoxAppContainerProbe ($process.WaitForExit(5000) -and $process.ExitCode -eq 20) 'The launcher must reject profile preparation on the host' } finally { $process.Dispose() }
    $process = [Diagnostics.Process]::Start([Diagnostics.ProcessStartInfo]@{FileName = $nativeExe; Arguments = 'tcp4 20261221T000000Z host-refusal'; UseShellExecute = $false; CreateNoWindow = $true})
    try { Assert-BettBoxAppContainerProbe ($process.WaitForExit(5000) -and $process.ExitCode -eq 20) 'The native probe must reject a network operation on the host' } finally { $process.Dispose() }
}
Write-Output "$count AppContainer probe checks passed"

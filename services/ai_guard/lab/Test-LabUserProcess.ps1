$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Invoke-LabUserProcess.ps1')
$count = 0
function Assert-BettBoxUserProcess([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
    $script:count++
}
$valid = @{
    ComputerName = 'AI-GUARD-PRO'
    FilePath = 'C:\Program Files\BettBox-AI Lab Acceptance\claudeguard\claudeguard-cli.exe'
    UserName = 'BettBoxAILab1234abcd'
    ProfileDirectory = 'C:\Users\BettBoxAILab1234abcd'
    Operation = 'managed-launch'
}
Assert-BettBoxUserProcess (Test-BettBoxLabUserProcessInput @valid) 'The fixed disposable user and product entry point should be accepted'
foreach ($change in @(
    @{ ComputerName = 'HOST' },
    @{ FilePath = 'C:\Temp\claudeguard-cli.exe' },
    @{ UserName = 'Administrator' },
    @{ UserName = 'AI-GUARD-PRO\BettBoxAILab1234abcd' },
    @{ ProfileDirectory = 'C:\Users\Administrator' },
    @{ ProfileDirectory = 'C:\Users\BettBoxAILab1234abcd\..\Administrator' },
    @{ Operation = 'managed-request' },
    @{ Operation = '--managed-launch --pipe other' }
)) {
    $candidate = $valid.Clone()
    foreach ($key in $change.Keys) { $candidate[$key] = $change[$key] }
    Assert-BettBoxUserProcess (-not (Test-BettBoxLabUserProcessInput @candidate)) ('Unexpected lab process input was accepted ' + ($change.Keys -join ','))
}
$valid.Operation = 'managed-status'
Assert-BettBoxUserProcess (Test-BettBoxLabUserProcessInput @valid) 'The ordinary-user service status probe should be accepted'
$tokens = $null
$errors = $null
$path = Join-Path $PSScriptRoot 'Invoke-LabUserProcess.ps1'
$ast = [Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
Assert-BettBoxUserProcess ($errors.Count -eq 0) 'The ordinary-user process helper must parse on Windows PowerShell'
$source = [IO.File]::ReadAllText($path)
Assert-BettBoxUserProcess ($source.Contains('LoadUserProfile = $true') -and $source.Contains('Password = $Credential.Password')) 'The helper must load a disposable profile and keep its password in SecureString form'
Assert-BettBoxUserProcess ($source.Contains('Get-LocalGroupMember') -and $source.Contains('S-1-5-32-544')) 'The helper must reject an account with administrator group membership'
Assert-BettBoxUserProcess ($source.Contains('ReadToEndAsync') -and $source.Contains('TimeoutMilliseconds') -and $source.Contains('$process.Kill()')) 'The ordinary-user helper must drain streams and enforce a finite timeout'
Assert-BettBoxUserProcess ($source -notmatch 'PasswordInClearText|GetNetworkCredential|Start-Transcript|Export-Clixml|ConvertFrom-SecureString') 'The helper must not materialize or persist the disposable password'
Assert-BettBoxUserProcess ($source.Contains('BettBoxAILabUserDesktop') -and $source.Contains('$desktop.Dispose()')) 'A credentialed Session 0 process needs its own user-accessible desktop and finite cleanup'
$desktopSource = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'ManagedUserDesktop.cs'))
Assert-BettBoxUserProcess ($desktopSource.Contains('CreateWindowStation') -and $desktopSource.Contains('CreateDesktop') -and $desktopSource.Contains('CreateProcessWithLogonW') -and $desktopSource.Contains('Desktop = stationName + "\\Default"')) 'The ordinary process must explicitly select its separately owned desktop'
Assert-BettBoxUserProcess ($desktopSource.Contains('SecureStringToGlobalAllocUnicode') -and $desktopSource.Contains('ZeroFreeGlobalAllocUnicode')) 'The native credential API must zero its temporary password buffer'
Assert-BettBoxUserProcess ($desktopSource -notmatch 'SetThreadDesktop|Process.Start\(info\)') 'The fixture must avoid implicit desktop inheritance and switching the remoting thread desktop'
Assert-BettBoxUserProcess ($desktopSource -notmatch 'SetUserObjectSecurity|SetSecurityInfo|CreateAppContainerProfile|SECURITY_CAPABILITIES') 'The ordinary desktop fixture must neither modify existing desktop ACLs nor contain the product launcher'
$outsideRejected = $false
try {
    $credential = [pscredential]::new('BettBoxAILab1234abcd', (ConvertTo-SecureString 'unit-test-only' -AsPlainText -Force))
    Invoke-BettBoxLabUserProcess -Credential $credential -ProfileDirectory 'C:\Users\BettBoxAILab1234abcd' -Operation managed-status | Out-Null
} catch { $outsideRejected = $true }
Assert-BettBoxUserProcess $outsideRejected 'Import and validation must never start a process outside the disposable guest'
Write-Output "$count ordinary-user process helper checks passed"

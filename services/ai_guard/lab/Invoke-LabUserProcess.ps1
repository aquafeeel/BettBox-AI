# Finite credentialed process creation for the fixed offline protected guest.
# Importing this file only defines functions.
function Test-BettBoxLabUserProcessInput {
    [CmdletBinding()]
    param(
        [string]$ComputerName,
        [string]$FilePath,
        [string]$UserName,
        [string]$ProfileDirectory,
        [string]$Operation
    )
    return $ComputerName -ceq 'AI-GUARD-PRO' -and
        $FilePath -ceq 'C:\Program Files\BettBox-AI Lab Acceptance\claudeguard\claudeguard-cli.exe' -and
        $UserName -cmatch '^BettBoxAILab[0-9a-f]{8}$' -and
        $ProfileDirectory -ceq ('C:\Users\' + $UserName) -and
        $Operation -cin @('managed-status', 'managed-launch')
}

function Invoke-BettBoxLabUserProcess {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][pscredential]$Credential,
        [Parameter(Mandatory)][string]$ProfileDirectory,
        [Parameter(Mandatory)][ValidateSet('managed-status', 'managed-launch')][string]$Operation,
        [string]$LabWorkspace,
        [AllowEmptyString()][string]$InputText,
        [ValidateRange(1000, 120000)][int]$TimeoutMilliseconds = 30000
    )
    $file = 'C:\Program Files\BettBox-AI Lab Acceptance\claudeguard\claudeguard-cli.exe'
    $inputParameters = @{
        ComputerName = $env:COMPUTERNAME
        FilePath = $file
        UserName = $Credential.UserName
        ProfileDirectory = $ProfileDirectory
        Operation = $Operation
    }
    if (-not (Test-BettBoxLabUserProcessInput @inputParameters)) { throw 'Unexpected ordinary-user lab process identity' }
    if ($LabWorkspace -and $LabWorkspace -cnotmatch ('^C:\\Users\\' + [regex]::Escape($Credential.UserName) + '\\BettBoxAIUserLaunch\\[0-9]{8}T[0-9]{6}Z$')) { throw 'Unexpected ordinary-user fixture workspace' }
    if ([Text.Encoding]::UTF8.GetByteCount($InputText) -gt 262144) { throw 'Ordinary-user lab input exceeds the allowed size' }
    $account = Get-LocalUser -Name $Credential.UserName -ErrorAction Stop
    if (-not $account.Enabled -or @((Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop) | Where-Object { $_.SID -eq $account.SID }).Count) { throw 'The disposable launch account must be enabled and outside Administrators' }
    $info = New-Object Diagnostics.ProcessStartInfo
    $info.FileName = $file
    $info.Arguments = '--' + $Operation
    $info.UserName = $Credential.UserName
    $info.Domain = 'AI-GUARD-PRO'
    $info.Password = $Credential.Password
    $info.LoadUserProfile = $true
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardInput = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.StandardOutputEncoding = [Text.UTF8Encoding]::new($false)
    $info.StandardErrorEncoding = [Text.UTF8Encoding]::new($false)
    $info.WorkingDirectory = 'C:\Windows\System32'
    foreach ($entry in @{
        USERNAME = $Credential.UserName
        USERDOMAIN = 'AI-GUARD-PRO'
        USERPROFILE = $ProfileDirectory
        HOMEDRIVE = 'C:'
        HOMEPATH = ('\Users\' + $Credential.UserName)
        APPDATA = ($ProfileDirectory + '\AppData\Roaming')
        LOCALAPPDATA = ($ProfileDirectory + '\AppData\Local')
        TEMP = ($ProfileDirectory + '\AppData\Local\Temp')
        TMP = ($ProfileDirectory + '\AppData\Local\Temp')
    }.GetEnumerator()) { $info.EnvironmentVariables[$entry.Key] = $entry.Value }
    if ($LabWorkspace) { $info.EnvironmentVariables['BETTBOX_AI_LAB_WORKSPACE'] = $LabWorkspace }
    if (-not ('BettBoxAILabUserDesktop' -as [type])) { Add-Type -Path (Join-Path $PSScriptRoot 'ManagedUserDesktop.cs') }
    $desktop = $null
    $process = $null
    try {
        $desktop = [BettBoxAILabUserDesktop]::Start($info, [string]$account.SID)
        $process = $desktop.Process
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        if ($InputText) {
            $bytes = [Text.Encoding]::UTF8.GetBytes($InputText)
            $process.StandardInput.BaseStream.Write($bytes, 0, $bytes.Length)
            $process.StandardInput.BaseStream.Flush()
        }
        $process.StandardInput.Close()
        if (-not $process.WaitForExit($TimeoutMilliseconds)) {
            $process.Kill()
            $process.WaitForExit()
            throw 'The disposable ordinary-user process exceeded its deadline'
        }
        [pscustomobject]@{
            ExitCode = $process.ExitCode
            ProcessId = $process.Id
            UserSid = [string]$account.SID
            NonAdministratorAccount = $true
            Stdout = $stdout.GetAwaiter().GetResult()
            Stderr = $stderr.GetAwaiter().GetResult()
        }
    } finally {
        if ($process) { $process.Dispose() }
        if ($desktop) { $desktop.Dispose() }
    }
}

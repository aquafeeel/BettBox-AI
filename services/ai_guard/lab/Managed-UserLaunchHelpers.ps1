function Invoke-BettBoxManagedUserConfiguration {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Request,
        [Parameter(Mandatory)][scriptblock]$Call,
        [switch]$UseAdministratorBroker
    )
    function Read-ConfigurationResponse($Process) {
        if ($Process.ExitCode -ne 0 -or [Text.Encoding]::UTF8.GetByteCount([string]$Process.Stdout) -gt 262144) {
            throw 'The installed configuration entry point did not complete successfully'
        }
        return ($Process.Stdout | ConvertFrom-Json -ErrorAction Stop)
    }
    $beginRequest = @{op = 'guarded_begin'; request = $Request}
    if ($UseAdministratorBroker) {
        $process = & $Call '--managed-configure' $beginRequest 105000
        return Assert-BettBoxManagedLabReceipt -Response (Read-ConfigurationResponse $process) -Request $Request -Phase committed
    }
    $process = & $Call '--managed-request' $beginRequest 30000
    $blocked = Assert-BettBoxManagedLabReceipt -Response (Read-ConfigurationResponse $process) -Request $Request -Phase blocked
    $process = & $Call '--managed-request' @{op = 'guarded_apply'; receipt = $blocked} 30000
    $applied = Assert-BettBoxManagedLabReceipt -Response (Read-ConfigurationResponse $process) -Request $Request -Phase applied -BootId $blocked.service_boot_id -Generation $blocked.generation
    $process = & $Call '--managed-request' @{op = 'guarded_commit'; receipt = $applied} 30000
    return Assert-BettBoxManagedLabReceipt -Response (Read-ConfigurationResponse $process) -Request $Request -Phase committed -BootId $blocked.service_boot_id -Generation $blocked.generation
}

function Assert-BettBoxManagedUserLaunchReceipt {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$ProcessResult,
        [Parameter(Mandatory)][string]$ExpectedSid,
        [Parameter(Mandatory)][string]$ExpectedProfile,
        [Parameter(Mandatory)][string]$ExpectedProject,
        [Parameter(Mandatory)][ValidateSet(0, 10)][int]$ExpectedApplicationExit
    )
    if ([Text.Encoding]::UTF8.GetByteCount([string]$ProcessResult.Stdout) -gt 262144) { throw 'The launch receipt exceeds the finite evidence size' }
    $lines = @([string]$ProcessResult.Stdout -split '\r?\n')
    if ($lines.Count -gt 256) { throw 'The launch receipt exceeds the finite line count' }
    $rows = [Collections.Generic.List[object]]::new()
    $pending = ''
    foreach ($line in $lines) {
        if (-not $pending -and -not $line.Trim()) { continue }
        $pending += $line + "`n"
        try { $value = ConvertFrom-Json -InputObject $pending -ErrorAction Stop } catch { continue }
        $rows.Add($value)
        $pending = ''
    }
    if ($pending.Trim()) { throw 'The launch receipt has incomplete JSON' }
    $expectedCode = if ($ExpectedApplicationExit -eq 0) { 0 } else { 2 }
    if ($rows.Count -ne 2 -or $ProcessResult.ExitCode -ne $expectedCode) { throw 'Expected the installed launcher to start and finish the fixture' }
    $start, $end = $rows
    $prefix = $ExpectedProfile + '\AppData\Local\BettBoxAI\ManagedLaunches\launch-'
    if ($start.status -cne 'started' -or $start.ok -cne $true -or $start.process_id -lt 1 -or
        $start.appcontainer_sid -cne $ExpectedSid -or $start.generation -lt 1 -or -not $start.service_boot_id -or
        $start.production_ready -cne $false -or $start.shared_workspace_write -cne $ExpectedProject -or
        -not ([string]$start.logs_directory).StartsWith($prefix, [StringComparison]::Ordinal) -or
        ([string]$start.logs_directory).Substring($prefix.Length) -cnotmatch '^[A-Za-z0-9_-]+$' -or
        $end.status -cne 'exited' -or $end.exit_code -ne $ExpectedApplicationExit -or
        $end.ok -cne ($ExpectedApplicationExit -eq 0) -or $end.production_ready -cne $false -or
        $end.logs_directory -cne $start.logs_directory) { throw 'The installed product launch receipts do not match this ordinary-user fixture' }
    return [pscustomobject]@{started = $true; application_exit = $end.exit_code; process_id = $start.process_id; package_sid = $start.appcontainer_sid; generation = $start.generation; service_boot_id = $start.service_boot_id; logs_directory = $start.logs_directory}
}

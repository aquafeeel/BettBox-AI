# Validation and read-only connection/checkpoint lookup for the fixed managed-service lab.
function Read-BettBoxManagedLabJson {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$LiteralPath)
    $file = Get-Item -LiteralPath $LiteralPath -ErrorAction Stop
    if ($file.PSIsContainer -or $file.Length -gt 16MB) { throw 'Unexpected managed lab JSON evidence size' }
    $utf8 = [Text.UTF8Encoding]::new($false, $true)
    [IO.File]::ReadAllText($file.FullName, $utf8) | ConvertFrom-Json -ErrorAction Stop
}

function Test-BettBoxManagedRecoveryIdentity {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateSet('core-crash','service-crash')][string]$Fault,
        [Parameter(Mandatory)]$BeforeStatus,
        [Parameter(Mandatory)]$BeforeCore,
        [Parameter(Mandatory)]$Status,
        [AllowNull()]$Core
    )
    $state = $Status.state
    $before = $BeforeStatus.state
    if (-not $Status.daemon_online -or -not $before.service_boot_id -or -not $state.service_boot_id -or
        $state.phase -cne 'active' -or -not $state.core_verified -or $state.blocked_verified -or
        $state.proxy_port -ne 17890 -or $state.generation -lt 1 -or $state.generation -ne $before.generation -or
        -not $before.expected_ip -or $state.expected_ip -cne $before.expected_ip -or $state.observed_ip -cne $state.expected_ip -or
        $null -eq $Core -or $Core.pid -lt 1 -or $BeforeCore.pid -lt 1 -or $null -eq $state.checked_at -or
        [long]$state.checked_at -le [long]$before.checked_at) { return $false }
    $sameBoot = $state.service_boot_id -ceq $before.service_boot_id
    if (($Fault -ceq 'core-crash' -and -not $sameBoot) -or ($Fault -ceq 'service-crash' -and $sameBoot)) { return $false }
    $oldTime = [DateTimeOffset]::MinValue
    $newTime = [DateTimeOffset]::MinValue
    $culture = [Globalization.CultureInfo]::InvariantCulture
    $style = [Globalization.DateTimeStyles]::None
    if (-not [DateTimeOffset]::TryParse([string]$BeforeCore.created,$culture,$style,[ref]$oldTime) -or
        -not [DateTimeOffset]::TryParse([string]$Core.created,$culture,$style,[ref]$newTime) -or
        $newTime -le $oldTime -or [long]$state.checked_at -lt $newTime.ToUnixTimeSeconds()) { return $false }
    return $true
}

function Wait-BettBoxManagedLabSession {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][guid]$VMId,
        [Parameter(Mandatory)][pscredential]$Credential,
        [string]$PreviousBootTime,
        [ValidateRange(1, 900)][int]$TimeoutSeconds = 720
    )
    if ($VMId -ne [guid]'0a66a0bb-375e-4e37-91b3-9161edd29c14') { throw 'Unexpected managed lab VM identity' }
    $previous = [DateTimeOffset]::MinValue
    if ($PreviousBootTime -and -not [DateTimeOffset]::TryParse($PreviousBootTime, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$previous)) {
        throw 'Invalid previous managed lab boot time'
    }
    $started = [DateTime]::UtcNow
    $deadline = $started.AddSeconds($TimeoutSeconds)
    $attempts = 0
    $lastTransportError = ''
    do {
        $candidate = $null
        $proof = $null
        $attempts++
        try {
            $candidate = New-PSSession -VMId $VMId -Credential $Credential -ErrorAction Stop
            $proof = Invoke-Command -Session $candidate -ErrorAction Stop -ScriptBlock {
                $ErrorActionPreference = 'Stop'
                [pscustomobject]@{computer = $env:COMPUTERNAME; boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o')}
            }
        } catch {
            $lastTransportError = $_.Exception.Message
            if ($candidate) { Remove-PSSession -Session $candidate -ErrorAction SilentlyContinue; $candidate = $null }
        }
        if ($candidate) {
            if (@($proof).Count -ne 1 -or $proof.computer -cne 'AI-GUARD-PRO') {
                Remove-PSSession -Session $candidate -ErrorAction SilentlyContinue
                throw 'Unexpected managed lab guest identity'
            }
            $boot = [DateTimeOffset]::MinValue
            if (-not $proof.boot -or -not [DateTimeOffset]::TryParse([string]$proof.boot, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$boot)) {
                Remove-PSSession -Session $candidate -ErrorAction SilentlyContinue
                throw 'Invalid managed lab guest boot time'
            }
            if (-not $PreviousBootTime -or $boot -gt $previous) {
                $ready = [DateTime]::UtcNow
                return [pscustomobject]@{
                    Session = $candidate
                    BootTime = [string]$proof.boot
                    Diagnostics = [pscustomobject]@{started_utc = $started.ToString('o'); ready_utc = $ready.ToString('o'); elapsed_ms = [long]($ready - $started).TotalMilliseconds; attempts = $attempts; last_transport_error = $lastTransportError}
                }
            }
            $lastTransportError = 'Guest boot has not advanced after restart'
            Remove-PSSession -Session $candidate -ErrorAction SilentlyContinue
        }
        if ([DateTime]::UtcNow -ge $deadline) { break }
        Start-Sleep -Milliseconds 1000
    } while ([DateTime]::UtcNow -lt $deadline)
    throw "Managed lab guest session was not ready before the deadline. Last error $lastTransportError"
}

function Wait-BettBoxManagedLabCheckpoint {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][guid]$VMId,
        [Parameter(Mandatory)][string]$Name,
        [ValidateRange(1, 60)][int]$TimeoutSeconds = 30
    )
    if ($VMId -ne [guid]'0a66a0bb-375e-4e37-91b3-9161edd29c14' -or $Name -cnotmatch '^Managed-Before-\d{8}T\d{6}Z$') { throw 'Unexpected preservation checkpoint identity' }
    $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)
    do {
        $matches = @(Get-VMSnapshot -VMName 'BettBox-AI-Test-Pro' | Where-Object { $_.Name -ceq $Name })
        if ($matches.Count -gt 1) { throw 'The new preservation checkpoint is ambiguous' }
        if ($matches.Count -eq 1) {
            if ($matches[0].VMId -ne $VMId) { throw 'The preservation checkpoint belongs to a different VM' }
            return $matches[0]
        }
        Start-Sleep -Milliseconds 500
    } while ([DateTime]::UtcNow -lt $deadline)
    throw 'Could not verify the new preservation checkpoint before the deadline'
}

function New-BettBoxManagedLabRequest {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Candidate,
        [Parameter(Mandatory)][string[]]$Programs,
        [string]$RequestId = ([guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N'))
    )
    $allowed = @('C:\BettBox-AI-Acceptance\Tools\ManagedProtectedProbe.exe', 'C:\BettBox-AI-Acceptance\Tools\ManagedConnectionProbe.exe')
    if ($RequestId -cnotmatch '^[0-9a-f]{64}$' -or $Programs.Count -lt 1 -or $Programs.Count -gt 2 -or
        @($Programs | Where-Object { $_ -cnotin $allowed }).Count -or
        @($Programs | Select-Object -Unique).Count -ne $Programs.Count) {
        throw 'Unexpected managed lab request identity or executable'
    }
    # The fixed fixture is ASCII. Scalar JSON encoding matches serde_json without
    # serializing PowerShell's extended array properties on Windows PowerShell.
    if ($Candidate -match '[^\x09\x0a\x0d\x20-\x7e]' -or $Candidate -match "[<>&']") {
        throw 'Only the checked-in ASCII lab candidate is accepted'
    }
    $null = $Candidate | ConvertFrom-Json -ErrorAction Stop
    $candidateJson = ConvertTo-Json -InputObject ([string]$Candidate) -Compress
    $programJson = @($Programs | ForEach-Object { ConvertTo-Json -InputObject ([string]$_) -Compress }) -join ','
    $tuple = '[1,' + $candidateJson + ',"8.8.8.8",[' + $programJson + ']]'
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $digest = ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($tuple)))).Replace('-', '').ToLowerInvariant() }
    finally { $sha.Dispose() }
    return [pscustomobject]@{ id = $RequestId; candidate_json = $Candidate; expected_ip = '8.8.8.8'; program_paths = $Programs; digest = $digest }
}

function Assert-BettBoxManagedLabReceipt {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Response,
        [Parameter(Mandatory)]$Request,
        [Parameter(Mandatory)][ValidateSet('blocked', 'applied', 'committed')][string]$Phase,
        [string]$BootId,
        [long]$Generation = 0
    )
    $receipt = $Response.receipt
    if ($Response.status -cne 'guarded_receipt' -or $null -eq $receipt -or
        $receipt.request_id -cne $Request.id -or $receipt.digest -cne $Request.digest -or
        $receipt.phase -cne $Phase -or -not $receipt.service_boot_id -or $receipt.generation -lt 1 -or
        ($BootId -and $receipt.service_boot_id -cne $BootId) -or
        ($Generation -gt 0 -and $receipt.generation -ne $Generation)) {
        throw 'Managed service receipt did not match the current transaction'
    }
    return [pscustomobject]@{request_id = [string]$receipt.request_id; digest = [string]$receipt.digest; service_boot_id = [string]$receipt.service_boot_id; generation = [long]$receipt.generation; phase = [string]$receipt.phase}
}

function Assert-BettBoxManagedLabNetwork {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ComputerName,
        [Parameter(Mandatory)][string]$ExpectedName,
        [Parameter(Mandatory)][string]$ExpectedAddress,
        [AllowEmptyCollection()][object[]]$Routes,
        [Parameter(Mandatory)][object[]]$Addresses
    )
    if ($ExpectedName -cnotin @('AI-GUARD-PRO', 'AI-GUARD-RCV') -or
        ($ExpectedName -ceq 'AI-GUARD-PRO' -and $ExpectedAddress -cne '192.0.2.10') -or
        ($ExpectedName -ceq 'AI-GUARD-RCV' -and $ExpectedAddress -cne '192.0.2.20')) {
        throw 'Unexpected lab network identity'
    }
    $ips = @($Addresses | Where-Object { $_.IPAddress -ne '127.0.0.1' })
    if ($ComputerName -cne $ExpectedName -or
        @($Routes | Where-Object { $_.DestinationPrefix -in '0.0.0.0/0', '::/0' }).Count -ne 0 -or
        $ips.Count -ne 1 -or $ips[0].IPAddress -cne $ExpectedAddress -or $ips[0].PrefixLength -ne 24) {
        throw 'The disposable guest is not on its fixed offline network'
    }
}

function Assert-BettBoxManagedLabEvidence {
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()][object[]]$Entries,
        [Parameter(Mandatory)][object[]]$Checks
    )
    foreach ($check in $Checks) {
        if ($check.Label -cnotmatch '^[a-z][a-z0-9-]+$') { throw 'Invalid managed probe label' }
        $matches = @($Entries | Where-Object { $_.Request -ceq ('GET /' + $check.Label + ' HTTP/1.1') })
        if ($check.ShouldPass) {
            if ($matches.Count -ne 1) { throw "Expected exactly one receiver request for $($check.Label)" }
            $peer = if ($check.Proxy) { '^192\.0\.2\.20:\d+$' } else { '^192\.0\.2\.10:\d+$' }
            if ($matches[0].Peer -notmatch $peer) { throw "Unexpected receiver peer for $($check.Label)" }
        } elseif ($matches.Count -ne 0) { throw "A blocked request reached the receiver for $($check.Label)" }
    }
}

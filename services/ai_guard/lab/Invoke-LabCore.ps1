# Product-core IPC for the two disposable, isolated Windows guests only.
# It does not install services, change system proxy settings or remove rules.
function Assert-BettBoxLabCoreGuest {
    if ($env:COMPUTERNAME -notin 'AI-GUARD-PRO', 'AI-GUARD-RCV') {
        throw 'Core fixtures only run in the named disposable guests'
    }
    if (@(Get-NetRoute | Where-Object DestinationPrefix -In '0.0.0.0/0', '::/0').Count) {
        throw 'Core fixtures require no default route'
    }
}

function Read-BettBoxLabCoreBytes {
    param([Parameter(Mandatory)][IO.Stream]$Stream, [Parameter(Mandatory)][int]$Count)
    if ($Count -lt 0 -or $Count -gt 1048576) { throw 'Invalid core frame length' }
    $bytes = New-Object byte[] $Count
    $offset = 0
    while ($offset -lt $Count) {
        $read = $Stream.Read($bytes, $offset, $Count - $offset)
        if ($read -eq 0) { throw 'Core IPC closed before a complete frame' }
        $offset += $read
    }
    return ,$bytes
}

function Invoke-BettBoxLabCoreAction {
    param(
        [Parameter(Mandatory)]$Core,
        [Parameter(Mandatory)][ValidateSet('initClash', 'setupConfig', 'startListener', 'stopListener', 'getLogs', 'getCoreStatus', 'changeProxy')][string]$Method,
        [AllowNull()]$Data = $null
    )
    Assert-BettBoxLabCoreGuest
    $id = [Guid]::NewGuid().ToString('N')
    $request = @{id = $id; method = $Method; data = $Data} | ConvertTo-Json -Compress -Depth 30
    $body = [Text.Encoding]::UTF8.GetBytes($request)
    $length = [BitConverter]::GetBytes([uint32]$body.Length)
    $Core.Stream.Write($length, 0, 4)
    $Core.Stream.Write($body, 0, $body.Length)
    $Core.Stream.Flush()
    for ($frame = 0; $frame -lt 1024; $frame++) {
        $prefix = Read-BettBoxLabCoreBytes -Stream $Core.Stream -Count 4
        $count = [BitConverter]::ToUInt32($prefix, 0)
        $response = Read-BettBoxLabCoreBytes -Stream $Core.Stream -Count $count
        $text = [Text.Encoding]::UTF8.GetString($response)
        $separator = $text.IndexOf("`n")
        if ($separator -lt 1) { throw 'Invalid core response envelope' }
        $header = $text.Substring(0, $separator) | ConvertFrom-Json
        $payload = $text.Substring($separator + 1)
        if ($header.id -ne $id) { continue }
        if ($header.code -ne 0) { throw "Core IPC rejected $Method" }
        if ($header.raw) { return $payload }
        return ($payload | ConvertFrom-Json)
    }
    throw 'Core IPC response frame limit exceeded'
}

function Start-BettBoxLabCore {
    param(
        [Parameter(Mandatory)][ValidateSet('client', 'airport', 'residential')][string]$Role,
        [Parameter(Mandatory)][string]$RunId
    )
    Assert-BettBoxLabCoreGuest
    if ($RunId -notmatch '^\d{8}T\d{6}Z$') { throw 'Invalid lab run identifier' }
    if (($Role -eq 'client') -ne ($env:COMPUTERNAME -eq 'AI-GUARD-PRO')) {
        throw 'Unexpected guest for core role'
    }
    $root = if ($Role -eq 'client') { 'C:\BettBox-AI-Test-Pro' } else { 'C:\BettBox-AI-Lab' }
    $coreDirectory = Join-Path $root "Chain\$RunId\$Role"
    $program = Join-Path $root 'Tools\BettBoxAILabCore.exe'
    if (-not (Test-Path -LiteralPath "$coreDirectory\config.json" -PathType Leaf)) { throw 'Missing fixed lab configuration' }
    if (-not (Test-Path -LiteralPath $program -PathType Leaf)) { throw 'Missing source-built product core' }
    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
    $process = $null
    $client = $null
    try {
        $listener.Start()
        $port = $listener.LocalEndpoint.Port
        $stamp = [DateTime]::UtcNow.Ticks
        $process = Start-Process -FilePath $program -ArgumentList ([string]$port) -WindowStyle Hidden -PassThru -RedirectStandardOutput "$coreDirectory\core-$stamp.out" -RedirectStandardError "$coreDirectory\core-$stamp.err"
        $pending = $listener.BeginAcceptTcpClient($null, $null)
        if (-not $pending.AsyncWaitHandle.WaitOne(10000)) { throw 'Product core did not connect to lab IPC' }
        $client = $listener.EndAcceptTcpClient($pending)
        $stream = $client.GetStream()
        $stream.ReadTimeout = 15000
        $stream.WriteTimeout = 5000
        $core = [pscustomobject]@{Role = $Role; Home = $coreDirectory; Process = $process; Client = $client; Stream = $stream}
        $init = @{'home-dir' = $coreDirectory; version = 1} | ConvertTo-Json -Compress
        if ((Invoke-BettBoxLabCoreAction $core initClash $init) -ne $true) { throw 'Core initialization was not confirmed' }
        $setup = @{'profile-path' = "$coreDirectory\config.json"; 'test-url' = 'http://192.0.2.20:18765/health'; 'selected-map' = @{}} | ConvertTo-Json -Compress
        $receipt = Invoke-BettBoxLabCoreAction $core setupConfig $setup
        if ($receipt.message) { throw "Core configuration rejected for $Role" }
        if ((Invoke-BettBoxLabCoreAction $core startListener) -ne $true) { throw 'Core listener start was not confirmed' }
        return $core
    } catch {
        if ($client) { $client.Dispose() }
        if ($process -and -not $process.HasExited) { $process.Kill() }
        throw
    } finally { $listener.Stop() }
}

function Save-BettBoxLabCoreLogs {
    param([Parameter(Mandatory)]$Core, [Parameter(Mandatory)][string]$Suffix)
    if ($Suffix -notmatch '^[a-z-]+$') { throw 'Invalid core log suffix' }
    $logs = Invoke-BettBoxLabCoreAction $Core getLogs
    [IO.File]::WriteAllText((Join-Path $Core.Home "logs-$Suffix.json"), [string]$logs, [Text.UTF8Encoding]::new($true))
}

function Stop-BettBoxLabCore {
    param([Parameter(Mandatory)]$Core)
    # Cleanup must still terminate the owned core if a route unexpectedly changed.
    if ($env:COMPUTERNAME -notin 'AI-GUARD-PRO', 'AI-GUARD-RCV') { throw 'Unexpected cleanup guest' }
    try {
        if (-not $Core.Process.HasExited) { $Core.Process.Kill(); $Core.Process.WaitForExit() }
    } finally { $Core.Client.Dispose(); $Core.Process.Dispose() }
}

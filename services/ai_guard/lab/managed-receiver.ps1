[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$RunId
)
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -cne 'AI-GUARD-RCV' -or $RunId -cnotmatch '^\d{8}T\d{6}Z$') { throw 'Unexpected managed receiver guest or run' }
if (@(Get-NetRoute | Where-Object { $_.DestinationPrefix -in '0.0.0.0/0', '::/0' }).Count) { throw 'Managed receiver must remain offline' }
$root = "C:\BettBox-AI-Lab\Chain\$RunId"
$trace = Join-Path $root 'synthetic-ip.txt'
$log = Join-Path $root 'managed-receiver.jsonl'
if (-not (Test-Path -LiteralPath $trace -PathType Leaf)) { throw 'Synthetic trace fixture is missing' }
$listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Parse('192.0.2.20'), 18765)
$listener.Start()
try {
    while ($true) {
        if (-not $listener.Pending()) { Start-Sleep -Milliseconds 25; continue }
        $client = $listener.AcceptTcpClient()
        try {
            $client.ReceiveTimeout = 3000
            $client.SendTimeout = 3000
            $stream = $client.GetStream()
            $reader = [IO.StreamReader]::new($stream, [Text.Encoding]::ASCII, $false, 4096, $true)
            $request = $reader.ReadLine()
            if ($request.Length -gt 4096 -or $request -cnotmatch '^GET /[a-zA-Z0-9/.-]* HTTP/1\.[01]$') { throw 'Unexpected fixture request' }
            $headerBytes = 0
            do {
                $line = $reader.ReadLine()
                $headerBytes += $line.Length
                if ($headerBytes -gt 16384) { throw 'Oversized fixture headers' }
            } while ($line)
            $ip = [IO.File]::ReadAllText($trace).Trim()
            if ($ip -cnotin @('8.8.8.8', '1.1.1.1')) { throw 'Unexpected synthetic trace value' }
            [pscustomobject]@{Time = [DateTime]::UtcNow.ToString('o'); Peer = [string]$client.Client.RemoteEndPoint; Request = $request; SyntheticIp = $ip} |
                ConvertTo-Json -Compress | Add-Content -LiteralPath $log -Encoding UTF8
            $body = [Text.Encoding]::UTF8.GetBytes("ip=$ip`nloc=US`ncolo=LAB`n")
            $header = [Text.Encoding]::ASCII.GetBytes("HTTP/1.1 200 OK`r`nContent-Type: text/plain`r`nContent-Length: $($body.Length)`r`nConnection: close`r`n`r`n")
            $stream.Write($header, 0, $header.Length)
            $stream.Write($body, 0, $body.Length)
            $stream.Flush()
        } catch { $_.Exception.Message | Add-Content -LiteralPath ($log + '.errors') }
        finally { $client.Dispose() }
    }
} finally { $listener.Stop() }

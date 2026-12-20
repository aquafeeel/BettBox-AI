param([string]$Bind='192.0.2.20',[int]$Port=18765,[string]$Log='C:\BettBox-AI-Lab\receiver.jsonl')
$ErrorActionPreference='Stop'
if($env:COMPUTERNAME -ne 'AI-GUARD-RCV'){throw 'This fixture only runs in the named disposable VM'}
if($Bind -ne '192.0.2.20' -or $Port -ne 18765){throw 'Only isolated lab receiver address is supported'}
New-Item -ItemType Directory -Path (Split-Path $Log) -Force|Out-Null
$listener=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Parse($Bind),$Port)
$listener.Start()
try {
 while($true){
  if(-not $listener.Pending()){Start-Sleep -Milliseconds 50;continue}
  $client=$listener.AcceptTcpClient()
  try {
   $client.ReceiveTimeout=3000;$client.SendTimeout=3000
   $stream=$client.GetStream();$reader=[IO.StreamReader]::new($stream,[Text.Encoding]::ASCII,$false,4096,$true)
   $request=$reader.ReadLine();$headerBytes=0
   do{$line=$reader.ReadLine();$headerBytes+=$line.Length;if($headerBytes -gt 16384){throw 'Oversized headers'}}while($line)
   [pscustomobject]@{Time=[DateTime]::UtcNow.ToString('o');Peer=[string]$client.Client.RemoteEndPoint;Request=$request}|ConvertTo-Json -Compress|Add-Content -LiteralPath $Log -Encoding UTF8
   $body="ip=198.51.100.10`nloc=US`ncolo=LAB`n"
   $bodyBytes=[Text.Encoding]::UTF8.GetBytes($body)
   $head=[Text.Encoding]::ASCII.GetBytes("HTTP/1.1 200 OK`r`nContent-Type: text/plain`r`nContent-Length: $($bodyBytes.Length)`r`nConnection: close`r`n`r`n")
   $stream.Write($head,0,$head.Length);$stream.Write($bodyBytes,0,$bodyBytes.Length);$stream.Flush()
  } catch { $_.Exception.Message|Add-Content "$Log.errors" } finally {$client.Dispose()}
 }
} finally {$listener.Stop()}

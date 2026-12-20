param([string]$Log='C:\BettBox-AI-Test-Pro\Evidence\proxy.jsonl')
$ErrorActionPreference='Stop'
if($env:COMPUTERNAME -ne 'AI-GUARD-PRO'){throw 'This fixture only runs in the named disposable VM'}
$listener=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,7890);$listener.Start()
try {
 while($true){
  if(-not $listener.Pending()){Start-Sleep -Milliseconds 50;continue}
  $client=$listener.AcceptTcpClient();$upstream=$null
  try {
   $client.ReceiveTimeout=3000;$client.SendTimeout=3000
   $stream=$client.GetStream();$reader=[IO.StreamReader]::new($stream,[Text.Encoding]::ASCII,$false,4096,$true)
   $request=$reader.ReadLine();$parts=$request.Split(' ')
   if($parts.Length -ne 3 -or $parts[0] -ne 'GET'){throw 'Only GET is supported by the lab proxy'}
   $uri=[Uri]$parts[1]
   if($uri.Scheme -ne 'http' -or $uri.Host -ne '192.0.2.20' -or $uri.Port -ne 18765){throw 'Destination is outside the isolated test receiver'}
   $n=0;do{$line=$reader.ReadLine();$n+=$line.Length;if($n-gt 16384){throw 'Oversized headers'}}while($line)
   [pscustomobject]@{Time=[DateTime]::UtcNow.ToString('o');Request=$request}|ConvertTo-Json -Compress|Add-Content $Log -Encoding UTF8
   $upstream=[Net.Sockets.TcpClient]::new();$upstream.ReceiveTimeout=3000;$upstream.SendTimeout=3000
   $upstream.Connect('192.0.2.20',18765);$remote=$upstream.GetStream()
   $data=[Text.Encoding]::ASCII.GetBytes("GET $($uri.PathAndQuery) HTTP/1.1`r`nHost: 192.0.2.20:18765`r`nConnection: close`r`n`r`n")
   $remote.Write($data,0,$data.Length);$remote.CopyTo($stream);$stream.Flush()
  } catch { $_.Exception.Message|Add-Content "$Log.errors" } finally {if($upstream){$upstream.Dispose()};$client.Dispose()}
 }
} finally {$listener.Stop()}

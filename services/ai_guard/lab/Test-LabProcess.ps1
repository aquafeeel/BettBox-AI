#Requires -Version 5.1
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Invoke-LabProcess.ps1')
$shellPath = (Get-Process -Id $PID).Path
$prefix = Join-Path ([IO.Path]::GetTempPath()) ('bettbox-lab-process-' + [guid]::NewGuid().ToString('N'))
$stdoutPath = $prefix + '.out'
$stderrPath = $prefix + '.err'
$checks = 0

try {
    $command = '[Console]::OutputEncoding=[Text.Encoding]::UTF8;[Console]::Write(([char]20013).ToString()+[char]25991);[Console]::Error.Write(456);exit(9)'
    $result = Invoke-BettBoxLabProcess -FilePath $shellPath -ArgumentList '-NoProfile', '-NonInteractive', '-Command', $command -OutputFile $stdoutPath -ErrorFile $stderrPath
    if ($result.ExitCode -ne 9) { throw 'Nonzero exit code was lost' }
    $checks++
    if ($result.ProcessId -le 0 -or $result.ProcessId -eq $PID -or (Get-Process -Id $result.ProcessId -ErrorAction SilentlyContinue)) { throw 'The captured child identity must identify an already exited process' }
    $checks++
    $stdinText = ([char]20013).ToString() + '-fixture'
    $echoCommand = '[Console]::InputEncoding=[Text.Encoding]::UTF8;[Console]::OutputEncoding=[Text.Encoding]::UTF8;[Console]::Write([Console]::In.ReadToEnd())'
    $echo = Invoke-BettBoxLabProcess -FilePath $shellPath -ArgumentList '-NoProfile', '-NonInteractive', '-Command', $echoCommand -InputText $stdinText
    if ($echo.ExitCode -ne 0 -or $echo.Stdout -ne $stdinText) { throw 'Private stdin fixture was not preserved' }
    $checks++
    $expected = ([char]20013).ToString() + [char]25991
    if ($result.Stdout -ne $expected -or $result.Stderr -ne '456') { throw 'Captured output did not match' }
    $checks++
    if ((Get-Content -LiteralPath $stdoutPath -Raw -Encoding UTF8) -ne $expected -or
        (Get-Content -LiteralPath $stderrPath -Raw -Encoding UTF8) -ne '456') { throw 'Evidence files did not match' }
    $checks++

    foreach ($argument in @('bad argument', '"quoted"', '')) {
        $rejected = $false
        try { Invoke-BettBoxLabProcess -FilePath $shellPath -ArgumentList @($argument) | Out-Null }
        catch { $rejected = $_.Exception.Message -like 'Lab arguments must be*' }
        if (-not $rejected) { throw 'Unsafe argument was accepted' }
        $checks++
    }

    $timedOut = $false
    try { Invoke-BettBoxLabProcess -FilePath $shellPath -ArgumentList '-NoProfile', '-NonInteractive', '-Command', 'Start-Sleep(3)' -TimeoutMilliseconds 200 | Out-Null }
    catch { $timedOut = $_.Exception.Message -like 'Lab executable timed out*' }
    if (-not $timedOut) { throw 'Timeout was not enforced' }
    $checks++
    [pscustomobject]@{ Success = $true; Checks = $checks; PowerShell = $PSVersionTable.PSVersion.ToString() }
} finally {
    foreach ($path in @($stdoutPath, $stderrPath)) {
        if (Test-Path -LiteralPath $path -PathType Leaf) { Remove-Item -LiteralPath $path }
    }
}

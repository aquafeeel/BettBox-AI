#Requires -Version 5.1
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Invoke-LabCore.ps1')
$checks = 0
$stream = [IO.MemoryStream]::new([byte[]](1, 2, 3, 4))
try {
    $bytes = Read-BettBoxLabCoreBytes -Stream $stream -Count 4
    if ($bytes -isnot [byte[]] -or [BitConverter]::ToString($bytes) -ne '01-02-03-04') { throw 'Exact frame read failed' }
    $checks++
    $empty = Read-BettBoxLabCoreBytes -Stream $stream -Count 0
    if ($empty -isnot [byte[]] -or $empty.Length -ne 0) { throw 'Empty frame read failed' }
    $checks++
    $closed = $false
    try { Read-BettBoxLabCoreBytes -Stream $stream -Count 1 | Out-Null }
    catch { $closed = $_.Exception.Message -like 'Core IPC closed*' }
    if (-not $closed) { throw 'Truncated frame was accepted' }
    $checks++
    foreach ($count in -1, 1048577) {
        $rejected = $false
        try { Read-BettBoxLabCoreBytes -Stream $stream -Count $count | Out-Null }
        catch { $rejected = $_.Exception.Message -eq 'Invalid core frame length' }
        if (-not $rejected) { throw 'Invalid frame length was accepted' }
        $checks++
    }
    if ($env:COMPUTERNAME -notin 'AI-GUARD-PRO', 'AI-GUARD-RCV') {
        $rejected = $false
        try { Assert-BettBoxLabCoreGuest }
        catch { $rejected = $_.Exception.Message -like 'Core fixtures only run*' }
        if (-not $rejected) { throw 'Non-lab host was accepted' }
        $checks++
    }
    foreach ($file in 'Invoke-LabCore.ps1', 'Invoke-MihomoChainAcceptance.ps1') {
        $tokens = $null
        $errors = $null
        $ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot $file), [ref]$tokens, [ref]$errors)
        if ($errors.Count) { throw "PowerShell parse failed $file" }
        $reserved = @($ast.FindAll({
            param($node)
            $node -is [Management.Automation.Language.AssignmentStatementAst] -and
            $node.Left -is [Management.Automation.Language.VariableExpressionAst] -and
            $node.Left.VariablePath.UserPath -match '^(HOME|HOST|PID|PSHOME)$'
        }, $true))
        if ($reserved.Count) { throw "Assignment to a reserved variable in $file" }
        $checks++
    }
    [pscustomobject]@{Success = $true; Checks = $checks; PowerShell = $PSVersionTable.PSVersion.ToString()}
} finally { $stream.Dispose() }

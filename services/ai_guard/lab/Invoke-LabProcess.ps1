function Invoke-BettBoxLabProcess {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [string[]]$ArgumentList = @(),
        [AllowEmptyString()][string]$InputText,
        [ValidateRange(1, 300000)][int]$TimeoutMilliseconds = 30000,
        [string]$OutputFile,
        [string]$ErrorFile
    )
    # These fixtures pass switches and URLs only. FilePath is a separate field.
    if (@($ArgumentList | Where-Object { [string]::IsNullOrEmpty($_) -or $_ -match '[\s"]' }).Count) {
        throw 'Lab arguments must be nonempty tokens without whitespace or quotes'
    }
    $info = New-Object Diagnostics.ProcessStartInfo
    $info.FileName = $FilePath
    $info.Arguments = $ArgumentList -join ' '
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $hasInput = $PSBoundParameters.ContainsKey('InputText')
    $info.RedirectStandardInput = $hasInput
    $info.StandardOutputEncoding = [Text.UTF8Encoding]::new($false)
    $info.StandardErrorEncoding = [Text.UTF8Encoding]::new($false)
    $process = New-Object Diagnostics.Process
    $process.StartInfo = $info
    try {
        if (-not $process.Start()) { throw 'Could not start lab executable' }
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        if ($hasInput) {
            if ([Text.Encoding]::UTF8.GetByteCount($InputText) -gt 262144) { $process.Kill(); throw 'Lab input exceeds the allowed size' }
            $inputBytes = [Text.Encoding]::UTF8.GetBytes($InputText)
            $process.StandardInput.BaseStream.Write($inputBytes, 0, $inputBytes.Length)
            $process.StandardInput.BaseStream.Flush()
            $process.StandardInput.Close()
        }
        if (-not $process.WaitForExit($TimeoutMilliseconds)) {
            $process.Kill()
            $process.WaitForExit()
            throw "Lab executable timed out after $TimeoutMilliseconds ms"
        }
        $code = $process.ExitCode
        $text = $stdout.GetAwaiter().GetResult()
        $errors = $stderr.GetAwaiter().GetResult()
        if ($OutputFile) { [IO.File]::WriteAllText($OutputFile, $text, [Text.UTF8Encoding]::new($true)) }
        if ($ErrorFile) { [IO.File]::WriteAllText($ErrorFile, $errors, [Text.UTF8Encoding]::new($true)) }
        [pscustomobject]@{ ExitCode = $code; ProcessId = $process.Id; Stdout = $text; Stderr = $errors }
    } finally { $process.Dispose() }
}

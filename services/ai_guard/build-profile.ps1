function Get-BettBoxAIBackendBuildPlan {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$TargetDirectory,
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Manifest,
        [ValidateSet('dev', 'release')][string]$Profile = 'release',
        [switch]$LabAcceptance
    )

    $Profile = $Profile.ToLowerInvariant()
    $arguments = @('build', '--locked', '--manifest-path', $Manifest,
        '--target-dir', $TargetDirectory, '-p', 'cg-daemon', '--bins', '--profile', $Profile)
    if ($LabAcceptance) { $arguments += @('--features', 'lab-acceptance') }
    $directory = if ($Profile -ceq 'dev') { 'debug' } else { 'release' }
    return [pscustomobject]@{
        Profile = $Profile
        BinaryDirectory = Join-Path $TargetDirectory $directory
        CargoArguments = $arguments
    }
}

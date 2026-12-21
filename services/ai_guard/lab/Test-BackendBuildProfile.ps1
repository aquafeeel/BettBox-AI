$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\build-profile.ps1')

$count = 0
function Assert-BettBoxBuildProfile([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
    $script:count++
}
function Assert-BettBoxBuildProfileThrows([scriptblock]$Action, [string]$Message) {
    $thrown = $false
    try { & $Action | Out-Null } catch { $thrown = $true }
    Assert-BettBoxBuildProfile $thrown $Message
}

$target = 'D:\build with spaces\backend'
$manifest = 'D:\source with spaces\Cargo.toml'
$release = Get-BettBoxAIBackendBuildPlan -TargetDirectory $target -Manifest $manifest
Assert-BettBoxBuildProfile ($release.Profile -ceq 'release') 'The default backend build must use the release profile'
Assert-BettBoxBuildProfile ($release.BinaryDirectory -ceq (Join-Path $target 'release')) 'Release artifacts must be staged from the release directory'
Assert-BettBoxBuildProfile (($release.CargoArguments -join '|') -ceq "build|--locked|--manifest-path|$manifest|--target-dir|$target|-p|cg-daemon|--bins|--profile|release") 'Release Cargo arguments must preserve paths and explicitly select the profile'
Assert-BettBoxBuildProfile ($release.CargoArguments -cnotcontains 'lab-acceptance') 'Ordinary builds must not enable lab acceptance'

$development = Get-BettBoxAIBackendBuildPlan -TargetDirectory $target -Manifest $manifest -Profile dev
Assert-BettBoxBuildProfile ($development.Profile -ceq 'dev') 'An explicit dev build must retain its profile identity'
Assert-BettBoxBuildProfile ($development.BinaryDirectory -ceq (Join-Path $target 'debug')) 'Cargo dev artifacts must be read from debug'
Assert-BettBoxBuildProfile (($development.CargoArguments[-2..-1] -join '|') -ceq '--profile|dev') 'Explicit development builds must select Cargo dev'
$uppercase = Get-BettBoxAIBackendBuildPlan -TargetDirectory $target -Manifest $manifest -Profile DEV
Assert-BettBoxBuildProfile ($uppercase.Profile -ceq 'dev' -and $uppercase.BinaryDirectory -ceq (Join-Path $target 'debug')) 'Case-insensitive PowerShell input must be normalized for Cargo'

foreach ($profile in 'release', 'dev') {
    $lab = Get-BettBoxAIBackendBuildPlan -TargetDirectory $target -Manifest $manifest -Profile $profile -LabAcceptance
    Assert-BettBoxBuildProfile ($lab.Profile -ceq $profile) 'Lab mode must preserve the selected optimization profile'
    Assert-BettBoxBuildProfile (($lab.CargoArguments[-2..-1] -join '|') -ceq '--features|lab-acceptance') 'Lab builds must explicitly retain the lab-only feature'
    Assert-BettBoxBuildProfile (@($lab.CargoArguments | Where-Object { $_ -ceq '--profile' }).Count -eq 1) 'Exactly one Cargo profile must be selected'
}
Assert-BettBoxBuildProfileThrows { Get-BettBoxAIBackendBuildPlan -TargetDirectory $target -Manifest $manifest -Profile 'unknown' } 'Unknown profiles must fail closed'
Assert-BettBoxBuildProfileThrows { Get-BettBoxAIBackendBuildPlan -TargetDirectory '' -Manifest $manifest } 'An empty target path must be rejected'
Assert-BettBoxBuildProfileThrows { Get-BettBoxAIBackendBuildPlan -TargetDirectory $target -Manifest '' } 'An empty manifest path must be rejected'

Write-Output "$count backend build profile checks passed"

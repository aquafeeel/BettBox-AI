[CmdletBinding()]
param(
    [string]$Cargo = 'cargo',
    [string]$Go = 'go',
    [string]$TargetDirectory,
    [string]$OutputDirectory,
    [ValidateSet('dev', 'release')][string]$Profile = 'release',
    [switch]$LabAcceptance
)

$ErrorActionPreference = 'Stop'
$repo = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$target = if ($TargetDirectory) { [IO.Path]::GetFullPath($TargetDirectory) } else { Join-Path $repo '.dart_tool\ai_guard_target' }
if ($LabAcceptance -and -not $OutputDirectory) { throw 'A lab build requires a separate output directory' }
$bundle = if ($OutputDirectory) { [IO.Path]::GetFullPath($OutputDirectory) } else { Join-Path $repo 'libclash\windows\claudeguard' }
$manifest = Join-Path $PSScriptRoot 'Cargo.toml'
. (Join-Path $PSScriptRoot 'build-profile.ps1')
$buildPlan = Get-BettBoxAIBackendBuildPlan -TargetDirectory $target -Manifest $manifest -Profile $Profile -LabAcceptance:$LabAcceptance
New-Item -ItemType Directory -Path $target, $bundle -Force | Out-Null
$managedCore = Join-Path $target 'BettBoxAIGuardedCore.exe'

# Build only. Never run a daemon, install a service or invoke a recovery command.
$previousFlags = $env:RUSTFLAGS
$previousEncodedFlags = $env:CARGO_ENCODED_RUSTFLAGS
$previousCoreHash = $env:BETTBOX_AI_MANAGED_CORE_SHA256
$previousResources = $env:BETTBOX_AI_MANAGED_RESOURCES_JSON
$previousCgo = $env:CGO_ENABLED
$previousGoOs = $env:GOOS
$previousGoArch = $env:GOARCH
try {
    $env:CGO_ENABLED = '0'
    $env:GOOS = 'windows'
    $env:GOARCH = 'amd64'
    $goArguments = @('build', '-trimpath', '-ldflags', '-s -w', '-o', $managedCore)
    if ($LabAcceptance) { $goArguments += @('-tags', 'ai_lab') }
    Push-Location (Join-Path $repo 'core')
    try {
        & $Go @goArguments '.'
        if ($LASTEXITCODE -ne 0) { throw 'Managed proxy core build failed' }
    } finally { Pop-Location }
    $env:BETTBOX_AI_MANAGED_CORE_SHA256 = (Get-FileHash -LiteralPath $managedCore -Algorithm SHA256).Hash.ToLowerInvariant()
    $resources = [ordered]@{}
    foreach ($name in @('ASN.mmdb', 'BundleMRS.7z', 'geoip.metadb', 'GeoSite.dat')) {
        $resources[$name] = (Get-FileHash -LiteralPath (Join-Path $repo "assets/data/$name") -Algorithm SHA256).Hash.ToLowerInvariant()
    }
    $env:BETTBOX_AI_MANAGED_RESOURCES_JSON = $resources | ConvertTo-Json -Compress
    # The service and CLI live in their own directory. A clean Windows machine
    # must not need VC runtime DLLs from the Flutter executable's parent folder.
    if ($previousEncodedFlags) {
        $env:CARGO_ENCODED_RUSTFLAGS = $previousEncodedFlags + [char]31 + '-C' + [char]31 + 'target-feature=+crt-static'
    } else {
        $env:RUSTFLAGS = "$previousFlags -C target-feature=+crt-static".Trim()
    }
    $cargoArguments = $buildPlan.CargoArguments
    & $Cargo @cargoArguments
    if ($LASTEXITCODE -ne 0) { throw 'AI guard backend build failed' }
} finally {
    $env:RUSTFLAGS = $previousFlags
    $env:CARGO_ENCODED_RUSTFLAGS = $previousEncodedFlags
    $env:BETTBOX_AI_MANAGED_CORE_SHA256 = $previousCoreHash
    $env:BETTBOX_AI_MANAGED_RESOURCES_JSON = $previousResources
    $env:CGO_ENABLED = $previousCgo
    $env:GOOS = $previousGoOs
    $env:GOARCH = $previousGoArch
}

$revision = & git -C $repo rev-parse HEAD
if ($LASTEXITCODE -ne 0) { throw 'Cannot identify source revision' }
$sourceDirty = [bool](& git -C $repo status --porcelain -- services/ai_guard core)
New-Item -ItemType Directory -Path $bundle -Force | Out-Null
$files = [ordered]@{}
foreach ($name in @('claudeguard-cli.exe', 'claudeguard-daemon.exe')) {
    $source = Join-Path $buildPlan.BinaryDirectory $name
    if (-not (Test-Path -LiteralPath $source -PathType Leaf)) { throw "Missing backend binary $name" }
    Copy-Item -LiteralPath $source -Destination (Join-Path $bundle $name) -Force
    $files[$name] = (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash.ToLowerInvariant()
}
Copy-Item -LiteralPath $managedCore -Destination (Join-Path $bundle 'BettBoxAIGuardedCore.exe') -Force
$files['BettBoxAIGuardedCore.exe'] = (Get-FileHash -LiteralPath $managedCore -Algorithm SHA256).Hash.ToLowerInvariant()
New-Item -ItemType Directory -Path (Join-Path $bundle 'resources') -Force | Out-Null
foreach ($name in $resources.Keys) {
    Copy-Item -LiteralPath (Join-Path $repo "assets/data/$name") -Destination (Join-Path $bundle "resources/$name") -Force
    $files["resources/$name"] = $resources[$name]
}
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'LICENSE') -Destination $bundle -Force
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'UPSTREAM.txt') -Destination $bundle -Force
$info = [ordered]@{
    schema = 1
    development_only = $true
    lab_acceptance = [bool]$LabAcceptance
    managed_proxy_port = 17890
    crt_linkage = 'static'
    backend_profile = $buildPlan.Profile
    upstream_commit = 'dedeef3a5f78c8cd46e3be2c19697e191e741d71'
    source_commit = "$revision".Trim()
    source_dirty = $sourceDirty
    service = 'BettBoxAIGuardService'
    pipe = '\\.\pipe\BettBoxAIGuardV1'
    built_utc = [DateTime]::UtcNow.ToString('o')
    sha256 = $files
}
$json = $info | ConvertTo-Json -Depth 5
[System.IO.File]::WriteAllText((Join-Path $bundle 'build-info.json'), $json, [System.Text.UTF8Encoding]::new($false))
Write-Output "Development backend staged at $bundle"

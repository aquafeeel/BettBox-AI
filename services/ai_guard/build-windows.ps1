[CmdletBinding()]
param(
    [string]$Cargo = 'cargo'
)

$ErrorActionPreference = 'Stop'
$repo = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$target = Join-Path $repo '.dart_tool\ai_guard_target'
$bundle = Join-Path $repo 'libclash\windows\claudeguard'
$manifest = Join-Path $PSScriptRoot 'Cargo.toml'

# Build only. Never run a daemon, install a service or invoke a recovery command.
$previousFlags = $env:RUSTFLAGS
$previousEncodedFlags = $env:CARGO_ENCODED_RUSTFLAGS
try {
    # The service and CLI live in their own directory. A clean Windows machine
    # must not need VC runtime DLLs from the Flutter executable's parent folder.
    if ($previousEncodedFlags) {
        $env:CARGO_ENCODED_RUSTFLAGS = $previousEncodedFlags + [char]31 + '-C' + [char]31 + 'target-feature=+crt-static'
    } else {
        $env:RUSTFLAGS = "$previousFlags -C target-feature=+crt-static".Trim()
    }
    & $Cargo build --locked --manifest-path $manifest --target-dir $target -p cg-daemon --bins
    if ($LASTEXITCODE -ne 0) { throw 'AI guard backend build failed' }
} finally {
    $env:RUSTFLAGS = $previousFlags
    $env:CARGO_ENCODED_RUSTFLAGS = $previousEncodedFlags
}

$revision = & git -C $repo rev-parse HEAD
if ($LASTEXITCODE -ne 0) { throw 'Cannot identify source revision' }
$sourceDirty = [bool](& git -C $repo status --porcelain -- services/ai_guard)
New-Item -ItemType Directory -Path $bundle -Force | Out-Null
$files = [ordered]@{}
foreach ($name in @('claudeguard-cli.exe', 'claudeguard-daemon.exe')) {
    $source = Join-Path $target "debug\$name"
    if (-not (Test-Path -LiteralPath $source -PathType Leaf)) { throw "Missing backend binary $name" }
    Copy-Item -LiteralPath $source -Destination (Join-Path $bundle $name) -Force
    $files[$name] = (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash.ToLowerInvariant()
}
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'LICENSE') -Destination $bundle -Force
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'UPSTREAM.txt') -Destination $bundle -Force
$info = [ordered]@{
    schema = 1
    development_only = $true
    crt_linkage = 'static'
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

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\package-lab-windows.ps1')

$count = 0
function Assert-BettBoxLabInstaller([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
    $script:count++
}
function Assert-BettBoxLabInstallerThrows([scriptblock]$Action, [string]$Message) {
    $thrown = $false
    try { & $Action | Out-Null } catch { $thrown = $true }
    Assert-BettBoxLabInstaller $thrown $Message
}

$commit = '1' * 40
$rendered = Get-BettBoxAILabInstallerScript -Source 'D:\lab\app' -Output 'D:\lab\output' -Version '1.20.5' -Commit $commit
Assert-BettBoxLabInstaller ($rendered.BaseName -eq 'BettBox-AI-LabAcceptance-1.20.5-windows-amd64-1111111-setup') 'Lab output must have a distinct name'
Assert-BettBoxLabInstaller ($rendered.Script.Contains('AppId={{18D75ADD-2092-4BC6-8A8C-12B28FBB0D1B}')) 'Lab AppId must stay distinct from Bettbox'
Assert-BettBoxLabInstaller ($rendered.Script.Contains('DefaultDirName={autopf64}\BettBox-AI Lab Acceptance')) 'Lab directory must be distinct and under Program Files'
Assert-BettBoxLabInstaller ($rendered.Script.Contains('DisableDirPage=yes') -and $rendered.Script.Contains('UsePreviousAppDir=no')) 'Installation directory must remain fixed'
Assert-BettBoxLabInstaller ($rendered.Script.Contains('Run as an ordinary user.') -and -not $rendered.Script.Contains('Run as administrator.')) 'The lab shortcut must direct ordinary-user UI testing'
Assert-BettBoxLabInstaller ($rendered.Script.Contains("CompareText(ExpandConstant('{app}'), ExpandConstant('{autopf64}\BettBox-AI Lab Acceptance'))")) 'Command-line directory overrides must be rejected'
Assert-BettBoxLabInstaller ($rendered.Script -notmatch '@@[A-Z]+@@') 'Template placeholders remain'
Assert-BettBoxLabInstaller ($rendered.Script.Contains('if HasExistingGuard then begin') -and $rendered.Script.Contains('IsOfflineLab and not HasExistingGuard')) 'Install and uninstall must preserve existing protection'
Assert-BettBoxLabInstaller ($rendered.Script.Contains("if DirExists(ExpandConstant('{autopf64}\BettBox-AI Lab Acceptance')) then begin")) 'Existing directories must not be overwritten'
Assert-BettBoxLabInstaller ($rendered.Script -notmatch '(?i)taskkill|netsh|Remove-NetFirewall|Disable-NetAdapter|RegDelete|\[Run\]|\[UninstallRun\]|sc\.exe') 'Lab setup must not manage processes, network settings, or services'
$encoded = [regex]::Match($rendered.Script, '-EncodedCommand ([A-Za-z0-9+/=]+)').Groups[1].Value
$decoded = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($encoded))
Assert-BettBoxLabInstaller ($decoded -ceq $rendered.Preflight) 'Preflight must survive exact command encoding'
Assert-BettBoxLabInstaller ($decoded.Contains("'AI-GUARD-PRO'") -and $decoded.Contains("'192.0.2.10'") -and $decoded.Contains("'0.0.0.0/0'") -and $decoded.Contains("'::/0'")) 'Fixed guest and network checks are required'
$tokens = $null; $errors = $null
$null = [Management.Automation.Language.Parser]::ParseInput($decoded, [ref]$tokens, [ref]$errors)
Assert-BettBoxLabInstaller ($errors.Count -eq 0) 'Preflight PowerShell syntax is invalid'
Assert-BettBoxLabInstallerThrows { Get-BettBoxAILabInstallerScript -Source "D:\lab`nmalformed" -Output 'D:\out' -Version '1.20.5' -Commit $commit } 'Newlines in installer paths must be rejected'
Assert-BettBoxLabInstallerThrows { Get-BettBoxAILabInstallerScript -Source 'D:\{app}\lab' -Output 'D:\out' -Version '1.20.5' -Commit $commit } 'Inno constants in source paths must be rejected'
Assert-BettBoxLabInstallerThrows { Get-BettBoxAILabInstallerScript -Source 'D:\lab' -Output 'D:\out' -Version "1.20.5`nAppId=bad" -Commit $commit } 'Version injection must be rejected'
Assert-BettBoxLabInstallerThrows { Get-BettBoxAILabInstallerScript -Source 'D:\lab' -Output 'D:\out' -Version '1.20.5' -Commit 'bad' } 'Invalid source identities must be rejected'

$temporaryRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$fixture = Join-Path $temporaryRoot ('BettBox-AI-LabInstallerTest-' + [guid]::NewGuid().ToString('N'))
try {
    New-Item -ItemType Directory -Path "$fixture\data", "$fixture\claudeguard\resources" -Force | Out-Null
    foreach ($name in 'Bettbox.exe', 'flutter_windows.dll', 'data\icudtl.dat', 'claudeguard\claudeguard-cli.exe', 'claudeguard\claudeguard-daemon.exe', 'claudeguard\BettBoxAIGuardedCore.exe',
        'claudeguard\resources\ASN.mmdb', 'claudeguard\resources\BundleMRS.7z', 'claudeguard\resources\geoip.metadb', 'claudeguard\resources\GeoSite.dat') {
        [IO.File]::WriteAllText((Join-Path $fixture $name), 'synthetic test fixture', [Text.UTF8Encoding]::new($false))
    }
    $hashes = [ordered]@{}
    foreach ($name in 'claudeguard-cli.exe', 'claudeguard-daemon.exe', 'BettBoxAIGuardedCore.exe', 'resources/ASN.mmdb', 'resources/BundleMRS.7z', 'resources/geoip.metadb', 'resources/GeoSite.dat') {
        $hashes[$name] = (Get-FileHash -LiteralPath (Join-Path "$fixture\claudeguard" $name) -Algorithm SHA256).Hash.ToLowerInvariant()
    }
    $metadata = [ordered]@{ schema = 1; development_only = $true; lab_acceptance = $true; source_dirty = $false; source_commit = $commit; service = 'BettBoxAIGuardService'; managed_proxy_port = 17890; sha256 = $hashes }
    $metadataPath = Join-Path $fixture 'claudeguard\build-info.json'
    function Write-BettBoxLabInstallerFixture { [IO.File]::WriteAllText($metadataPath, ($metadata | ConvertTo-Json -Depth 5), [Text.UTF8Encoding]::new($false)) }
    Write-BettBoxLabInstallerFixture
    $valid = Test-BettBoxAILabBundle -Directory $fixture
    Assert-BettBoxLabInstaller ($valid.Manifest.source_commit -ceq $commit) 'A matching clean lab manifest must pass'
    foreach ($field in 'development_only', 'lab_acceptance') {
        $metadata[$field] = $false; Write-BettBoxLabInstallerFixture
        Assert-BettBoxLabInstallerThrows { Test-BettBoxAILabBundle -Directory $fixture } "Non-lab flag $field must be rejected"
        $metadata[$field] = $true
    }
    $metadata.source_dirty = $true; Write-BettBoxLabInstallerFixture
    Assert-BettBoxLabInstallerThrows { Test-BettBoxAILabBundle -Directory $fixture } 'Dirty backend source must be rejected'
    $metadata.source_dirty = $false
    $metadata.lab_acceptance = 'true'; Write-BettBoxLabInstallerFixture
    Assert-BettBoxLabInstallerThrows { Test-BettBoxAILabBundle -Directory $fixture } 'String-valued build flags must be rejected'
    $metadata.lab_acceptance = $true
    $metadata.service = 'BettboxHelperService'; Write-BettBoxLabInstallerFixture
    Assert-BettBoxLabInstallerThrows { Test-BettBoxAILabBundle -Directory $fixture } 'An unexpected service identity must be rejected'
    $metadata.service = 'BettBoxAIGuardService'; Write-BettBoxLabInstallerFixture
    [IO.File]::AppendAllText((Join-Path $fixture 'claudeguard\claudeguard-cli.exe'), 'modified')
    Assert-BettBoxLabInstallerThrows { Test-BettBoxAILabBundle -Directory $fixture } 'A changed backend file must be rejected'
    [IO.File]::WriteAllText((Join-Path $fixture 'claudeguard\claudeguard-cli.exe'), 'synthetic test fixture', [Text.UTF8Encoding]::new($false))
    [IO.File]::WriteAllText((Join-Path $fixture 'claudeguard\unexpected.txt'), 'synthetic')
    Assert-BettBoxLabInstallerThrows { Test-BettBoxAILabBundle -Directory $fixture } 'Unexpected backend files must be rejected'
    Remove-Item -LiteralPath (Join-Path $fixture 'claudeguard\unexpected.txt')
    New-Item -ItemType Directory -Path (Join-Path $fixture 'portable') | Out-Null
    Assert-BettBoxLabInstallerThrows { Test-BettBoxAILabBundle -Directory $fixture } 'Existing portable state must not be packaged'
} finally {
    $resolved = [IO.Path]::GetFullPath($fixture)
    if (-not $resolved.StartsWith($temporaryRoot, [StringComparison]::OrdinalIgnoreCase) -or
        [IO.Path]::GetFileName($resolved) -notmatch '^BettBox-AI-LabInstallerTest-[0-9a-f]{32}$') { throw 'Temporary test cleanup path failed validation' }
    Remove-Item -LiteralPath $resolved -Recurse -Force
}
Write-Output "$count lab installer checks passed"

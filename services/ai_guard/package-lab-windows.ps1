[CmdletBinding()]
param(
    [string]$SourceDirectory,
    [string]$Compiler,
    [string]$OutputDirectory
)

$ErrorActionPreference = 'Stop'

function Test-BettBoxAILabBundle {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Directory)

    $root = [IO.Path]::GetFullPath($Directory)
    if (-not (Test-Path -LiteralPath $root -PathType Container)) { throw 'Application bundle does not exist' }
    $item = Get-Item -LiteralPath $root
    while ($null -ne $item) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse points are not allowed in a lab bundle path' }
        $item = $item.Parent
    }
    if (@(Get-ChildItem -LiteralPath $root -Force -Recurse | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint }).Count) {
        throw 'Reparse points are not allowed inside a lab bundle'
    }
    if (Test-Path -LiteralPath (Join-Path $root 'portable')) { throw 'Do not package an existing portable configuration directory' }
    foreach ($name in 'Bettbox.exe', 'flutter_windows.dll', 'data\icudtl.dat', 'claudeguard\claudeguard-cli.exe') {
        if (-not (Test-Path -LiteralPath (Join-Path $root $name) -PathType Leaf)) { throw "Application bundle is incomplete $name" }
    }
    $manifest = Get-Content -LiteralPath (Join-Path $root 'claudeguard\build-info.json') -Raw | ConvertFrom-Json
    if ($manifest.development_only -isnot [bool] -or $manifest.lab_acceptance -isnot [bool] -or $manifest.source_dirty -isnot [bool] -or
        $manifest.schema -ne 1 -or $manifest.development_only -cne $true -or $manifest.lab_acceptance -cne $true -or
        $manifest.source_dirty -cne $false -or $manifest.source_commit -cnotmatch '^[0-9a-f]{40}$' -or
        $manifest.service -cne 'BettBoxAIGuardService' -or $manifest.managed_proxy_port -ne 17890) {
        throw 'Only a clean, explicitly marked lab-acceptance backend can be packaged'
    }
    $expected = @('claudeguard-cli.exe', 'claudeguard-daemon.exe', 'BettBoxAIGuardedCore.exe',
        'resources/ASN.mmdb', 'resources/BundleMRS.7z', 'resources/geoip.metadb', 'resources/GeoSite.dat')
    $properties = @($manifest.sha256.PSObject.Properties)
    if ($properties.Count -ne $expected.Count -or @($properties.Name | Where-Object { $_ -cnotin $expected }).Count) {
        throw 'Unexpected lab backend manifest file list'
    }
    $backend = Join-Path $root 'claudeguard'
    $allowedFiles = $expected + @('build-info.json', 'LICENSE', 'UPSTREAM.txt')
    foreach ($file in Get-ChildItem -LiteralPath $backend -File -Force -Recurse) {
        $relative = $file.FullName.Substring($backend.Length + 1).Replace('\', '/')
        if ($relative -cnotin $allowedFiles) { throw 'Unexpected file in the lab backend directory' }
    }
    foreach ($name in $expected) {
        $property = @($properties | Where-Object Name -CEQ $name)
        if ($property.Count -ne 1 -or $property[0].Value -cnotmatch '^[0-9a-f]{64}$') { throw 'Invalid backend SHA256 manifest' }
        $file = Join-Path $root ('claudeguard\' + $name.Replace('/', '\'))
        $actual = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actual -cne $property[0].Value) { throw "Backend hash mismatch $name" }
    }
    return [pscustomobject]@{ Root = $root; Manifest = $manifest }
}

function Get-BettBoxAILabInstallerScript {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Source,
        [Parameter(Mandatory)][string]$Output,
        [Parameter(Mandatory)][string]$Version,
        [Parameter(Mandatory)][string]$Commit
    )

    foreach ($value in $Source, $Output) {
        if ($value.IndexOfAny([char[]]@('"', "`r", "`n", '{', '}')) -ge 0) { throw 'Unsupported installer path characters' }
    }
    if ($Version -cnotmatch '^\d+\.\d+\.\d+(?:\.\d+)?$' -or $Commit -cnotmatch '^[0-9a-f]{40}$') { throw 'Invalid lab installer version identity' }
    $baseName = "BettBox-AI-LabAcceptance-$Version-windows-amd64-$($Commit.Substring(0, 7))-setup"
    # These are read-only guest checks. Installation never registers or stops a
    # service, changes proxy settings, removes filters, or terminates a process.
    $preflight = '$ErrorActionPreference = ''Stop''; try { if ($env:COMPUTERNAME -cne ''AI-GUARD-PRO'') { exit 10 }; if (@(Get-NetRoute -ErrorAction Stop | Where-Object { $_.DestinationPrefix -in ''0.0.0.0/0'', ''::/0'' }).Count) { exit 11 }; $ips = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop | Where-Object { $_.IPAddress -ne ''127.0.0.1'' }); if ($ips.Count -ne 1 -or $ips[0].IPAddress -ne ''192.0.2.10'' -or $ips[0].PrefixLength -ne 24) { exit 12 }; exit 0 } catch { exit 13 }'
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($preflight))
    $text = @'
[Setup]
AppId={{18D75ADD-2092-4BC6-8A8C-12B28FBB0D1B}
AppName=BettBox-AI Lab Acceptance
AppVersion=@@VERSION@@
AppPublisher=BettBox-AI contributors
AppPublisherURL=https://github.com/aquafeeel/BettBox-AI
DefaultDirName={autopf64}\BettBox-AI Lab Acceptance
UsePreviousAppDir=no
DisableDirPage=yes
DisableProgramGroupPage=yes
OutputDir=@@OUTPUT@@
OutputBaseFilename=@@BASENAME@@
Compression=lzma2
SolidCompression=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
WizardStyle=modern
CloseApplications=no
RestartApplications=no
SetupLogging=yes
UninstallDisplayIcon={app}\Bettbox.exe

[Files]
Source: "@@SOURCE@@\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "@@OUTPUT@@\COPYING-BettBox-AI.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "@@OUTPUT@@\README-LabAcceptance.txt"; DestDir: "{app}"; Flags: ignoreversion

[Dirs]
Name: "{app}\portable"

[Icons]
Name: "{autoprograms}\BettBox-AI Lab Acceptance"; Filename: "{app}\Bettbox.exe"; Comment: "Disposable offline VM only. Run as an ordinary user."

[Code]
function HasExistingGuard: Boolean;
begin
  Result := RegKeyExists(HKLM64, 'SYSTEM\CurrentControlSet\Services\BettBoxAIGuardService') or
    RegKeyExists(HKLM64, 'SOFTWARE\BettBoxAI\Guard');
end;

function IsOfflineLab: Boolean;
var
  ExitCode: Integer;
begin
  Result := False;
  if CompareText(GetComputerNameString, 'AI-GUARD-PRO') <> 0 then Exit;
  if not Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
    '-NoLogo -NoProfile -NonInteractive -EncodedCommand @@PREFLIGHT@@',
    '', SW_HIDE, ewWaitUntilTerminated, ExitCode) then Exit;
  Result := ExitCode = 0;
end;

function InitializeSetup: Boolean;
begin
  Result := False;
  if not IsOfflineLab then begin
    MsgBox('This development build only installs in the offline AI-GUARD-PRO lab VM at 192.0.2.10/24 with no default route.', mbError, MB_OK);
    Exit;
  end;
  if HasExistingGuard then begin
    MsgBox('An existing guard service or enrollment was found. Protection is preserved. Inspect it or restore a clean disposable VM checkpoint before installing.', mbError, MB_OK);
    Exit;
  end;
  if DirExists(ExpandConstant('{autopf64}\BettBox-AI Lab Acceptance')) then begin
    MsgBox('The lab installation directory already exists. This installer does not overwrite an earlier installation.', mbError, MB_OK);
    Exit;
  end;
  Result := True;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := '';
  if CompareText(ExpandConstant('{app}'), ExpandConstant('{autopf64}\BettBox-AI Lab Acceptance')) <> 0 then
    Result := 'This lab build requires its fixed Program Files directory.'
  else if not IsOfflineLab or HasExistingGuard then
    Result := 'Lab isolation or protection state changed. Existing protection is preserved.'
  else if DirExists(ExpandConstant('{app}')) then
    Result := 'The lab installation directory already exists. No files will be overwritten.';
end;

function InitializeUninstall: Boolean;
begin
  Result := IsOfflineLab and not HasExistingGuard;
  if not Result then
    MsgBox('Uninstall refused. Keep existing protection and service files. Inspect the lab guard or restore the disposable VM checkpoint.', mbError, MB_OK);
end;
'@
    return [pscustomobject]@{
        BaseName = $baseName
        Script = $text.Replace('@@VERSION@@', $Version).Replace('@@OUTPUT@@', $Output).Replace('@@BASENAME@@', $baseName).Replace('@@SOURCE@@', $Source).Replace('@@PREFLIGHT@@', $encoded)
        Preflight = $preflight
    }
}

function New-BettBoxAILabInstaller {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Source,
        [Parameter(Mandatory)][string]$CompilerPath,
        [Parameter(Mandatory)][string]$Output
    )

    $bundle = Test-BettBoxAILabBundle -Directory $Source
    $compilerFile = Get-Item -LiteralPath $CompilerPath -ErrorAction Stop
    if ($compilerFile.Name -ine 'ISCC.exe' -or $compilerFile.PSIsContainer) { throw 'An explicit ISCC.exe compiler is required' }
    $destination = [IO.Path]::GetFullPath($Output)
    if (Test-Path -LiteralPath $destination) { throw 'Use a new output directory to preserve previous artifacts' }
    if ($destination.StartsWith($bundle.Root.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'Installer output must be outside the application bundle' }
    $repo = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
    $versionLine = Get-Content -LiteralPath (Join-Path $repo 'pubspec.yaml') | Where-Object { $_ -match '^version:\s*' } | Select-Object -First 1
    if ($versionLine -notmatch '^version:\s*(\d+\.\d+\.\d+(?:\.\d+)?)(?:\+\S+)?\s*$') { throw 'Cannot read application version' }
    $version = $Matches[1]
    $rendered = Get-BettBoxAILabInstallerScript -Source $bundle.Root -Output $destination -Version $version -Commit $bundle.Manifest.source_commit
    New-Item -ItemType Directory -Path $destination | Out-Null
    Copy-Item -LiteralPath (Join-Path $repo 'LICENSE') -Destination (Join-Path $destination 'COPYING-BettBox-AI.txt')
    $notice = @"
BettBox-AI Lab Acceptance $version

仅供无真实账号的隔离 Windows 实验室。请勿在日常工作电脑运行安装程序。
安装程序检查计算机名 AI-GUARD-PRO、地址 192.0.2.10/24 和不存在默认路由。
本构建未签名，界面程序仍显示上游 Bettbox 名称。
已有保护服务、保护登记或安装目录时，安装程序会退出并保留原状态。

安装位置固定为 Program Files 下的 BettBox-AI Lab Acceptance。
请在虚拟机里使用普通用户运行界面，需要授权的具体操作会请求管理员确认。
界面配置保存在用户应用支持目录旁的 BettBox-AI Lab Acceptance 子目录。
安装目录中的 portable 仅选择实验运行方式，不需要授予普通用户写入安装目录的权限。
安装不会自动启动界面、安装服务、修改系统代理或清理防火墙规则。
保护服务由界面的明确操作安装。现有保护登记或服务存在时，卸载会被拒绝。
故障测试后应按实验记录恢复一次性虚拟机检查点，不要手工解除生产保护。

后端源码提交为 $($bundle.Manifest.source_commit)。完整源码及许可证可在以下地址查看。
https://github.com/aquafeeel/BettBox-AI/tree/$($bundle.Manifest.source_commit)
此包包含的界面、核心与依赖仍适用各自的上游许可。
COPYING-BettBox-AI.txt 和 claudeguard 中的 LICENSE、UPSTREAM.txt 保留许可说明。
此包尚未完成最新版本的虚拟机安装和故障闭环验收。
"@
    [IO.File]::WriteAllText((Join-Path $destination 'README-LabAcceptance.txt'), $notice, [Text.UTF8Encoding]::new($false))
    $scriptPath = Join-Path $destination 'lab-installer.iss'
    [IO.File]::WriteAllText($scriptPath, $rendered.Script, [Text.UTF8Encoding]::new($true))
    & $compilerFile.FullName $scriptPath
    if ($LASTEXITCODE -ne 0) { throw 'Lab installer compilation failed' }
    $null = Test-BettBoxAILabBundle -Directory $bundle.Root
    $installer = Get-Item -LiteralPath (Join-Path $destination ($rendered.BaseName + '.exe'))
    $sha256 = (Get-FileHash -LiteralPath $installer.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    [IO.File]::WriteAllText((Join-Path $destination 'SHA256.txt'), "$sha256  $($installer.Name)`r`n", [Text.UTF8Encoding]::new($false))
    [pscustomobject]@{ Installer = $installer.FullName; Bytes = $installer.Length; SHA256 = $sha256; BackendCommit = $bundle.Manifest.source_commit; LabAcceptance = $true }
}

if ($MyInvocation.InvocationName -ne '.') {
    if (-not $SourceDirectory -or -not $Compiler -or -not $OutputDirectory) { throw 'SourceDirectory, Compiler, and OutputDirectory are required' }
    New-BettBoxAILabInstaller -Source $SourceDirectory -CompilerPath $Compiler -Output $OutputDirectory
}

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Managed-LabHelpers.ps1')
$count = 0
function Assert-BettBoxManagedHelper([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
    $script:count++
}
function Assert-BettBoxManagedHelperThrows([scriptblock]$Action, [string]$Message) {
    $thrown = $false
    try { & $Action | Out-Null } catch { $thrown = $true }
    Assert-BettBoxManagedHelper $thrown $Message
}
$script:checkpointQueries = 0
$script:checkpointSleeps = 0
$script:duplicateCheckpoint = $false
$script:checkpointWrongVm = $false
function Get-VMSnapshot {
    param([string]$VMName)
    if ($VMName -cne 'BettBox-AI-Test-Pro') { throw 'Unexpected checkpoint query target' }
    $script:checkpointQueries++
    if ($script:checkpointQueries -lt 3) { return }
    $vm = if ($script:checkpointWrongVm) { [guid]::Empty } else { [guid]'0a66a0bb-375e-4e37-91b3-9161edd29c14' }
    $item = [pscustomobject]@{Name = 'Managed-Before-20261221T000000Z'; VMId = $vm; Id = 'preserved-1'}
    if ($script:duplicateCheckpoint) { return @($item, $item) }
    return $item
}
function Start-Sleep { param([int]$Milliseconds) $script:checkpointSleeps++ }
try {
    $preserved = Wait-BettBoxManagedLabCheckpoint -VMId '0a66a0bb-375e-4e37-91b3-9161edd29c14' -Name 'Managed-Before-20261221T000000Z'
    Assert-BettBoxManagedHelper ($preserved.Id -ceq 'preserved-1' -and $script:checkpointQueries -eq 3 -and $script:checkpointSleeps -eq 2) 'Checkpoint lookup must tolerate delayed Hyper-V visibility'
    Assert-BettBoxManagedHelperThrows { Wait-BettBoxManagedLabCheckpoint -VMId ([guid]::Empty) -Name 'Managed-Before-20261221T000000Z' } 'A different VM ID must be rejected'
    Assert-BettBoxManagedHelperThrows { Wait-BettBoxManagedLabCheckpoint -VMId '0a66a0bb-375e-4e37-91b3-9161edd29c14' -Name 'Clean-Windows-Offline-Test-Binaries' } 'Preservation lookup must reject unrelated snapshots'
    $script:duplicateCheckpoint = $true
    Assert-BettBoxManagedHelperThrows { Wait-BettBoxManagedLabCheckpoint -VMId '0a66a0bb-375e-4e37-91b3-9161edd29c14' -Name 'Managed-Before-20261221T000000Z' } 'Ambiguous preservation checkpoints must be rejected'
    $script:duplicateCheckpoint = $false
    $script:checkpointWrongVm = $true
    Assert-BettBoxManagedHelperThrows { Wait-BettBoxManagedLabCheckpoint -VMId '0a66a0bb-375e-4e37-91b3-9161edd29c14' -Name 'Managed-Before-20261221T000000Z' } 'A returned checkpoint must belong to the fixed VM'
} finally {
    Remove-Item Function:\Get-VMSnapshot
    Remove-Item Function:\Start-Sleep
}
$candidate = '{"proxies":[]}'
$programs = @('C:\BettBox-AI-Acceptance\Tools\ManagedProtectedProbe.exe')
$request = New-BettBoxManagedLabRequest -Candidate $candidate -Programs $programs -RequestId ('1' * 64)
Assert-BettBoxManagedHelper ($request.expected_ip -ceq '8.8.8.8' -and $request.program_paths.Count -eq 1) 'Synthetic exit and exact executable are required'
$goldenTuple = '[1,"{\"proxies\":[]}","8.8.8.8",["C:\\BettBox-AI-Acceptance\\Tools\\ManagedProtectedProbe.exe"]]'
$hash = [Security.Cryptography.SHA256]::Create()
try { $goldenDigest = ([BitConverter]::ToString($hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($goldenTuple)))).Replace('-', '').ToLowerInvariant() }
finally { $hash.Dispose() }
Assert-BettBoxManagedHelper ($request.digest -ceq $goldenDigest) 'Request digest must match the Rust tuple encoding'
$pair = @($programs[0], 'C:\BettBox-AI-Acceptance\Tools\ManagedConnectionProbe.exe')
$pairRequest = New-BettBoxManagedLabRequest -Candidate $candidate -Programs $pair -RequestId ('3' * 64)
$pairTuple = '[1,"{\"proxies\":[]}","8.8.8.8",["C:\\BettBox-AI-Acceptance\\Tools\\ManagedProtectedProbe.exe","C:\\BettBox-AI-Acceptance\\Tools\\ManagedConnectionProbe.exe"]]'
$hash = [Security.Cryptography.SHA256]::Create()
try { $pairDigest = ([BitConverter]::ToString($hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($pairTuple)))).Replace('-', '').ToLowerInvariant() }
finally { $hash.Dispose() }
Assert-BettBoxManagedHelper ($pairRequest.digest -ceq $pairDigest -and $pairRequest.program_paths.Count -eq 2) 'A connection-transition probe must be bound into the request digest'
Assert-BettBoxManagedHelperThrows { New-BettBoxManagedLabRequest -Candidate $candidate -Programs @($programs[0], $programs[0]) } 'Duplicate executable scope must be rejected'
$roundTrip = [Management.Automation.PSSerializer]::Deserialize([Management.Automation.PSSerializer]::Serialize($request))
$wireRequest = (@{op = 'guarded_begin'; request = $roundTrip} | ConvertTo-Json -Compress -Depth 10) | ConvertFrom-Json
Assert-BettBoxManagedHelper ($wireRequest.request.digest -ceq $goldenDigest -and $wireRequest.request.program_paths.Count -eq 1 -and @($wireRequest.request.PSObject.Properties).Count -eq 5) 'PowerShell Direct serialization must preserve the exact request fields'
Assert-BettBoxManagedHelperThrows { New-BettBoxManagedLabRequest -Candidate $candidate -Programs @('C:\Windows\System32\curl.exe') } 'Only the synthetic protected executable is allowed'
Assert-BettBoxManagedHelperThrows { New-BettBoxManagedLabRequest -Candidate '<invalid>' -Programs $programs } 'Unexpected candidate encoding must be rejected'
Assert-BettBoxManagedHelperThrows { New-BettBoxManagedLabRequest -Candidate $candidate -Programs $programs -RequestId 'bad' } 'Invalid request identity must be rejected'
$response = [pscustomobject]@{status = 'guarded_receipt'; receipt = [pscustomobject]@{request_id = $request.id; digest = $request.digest; phase = 'blocked'; generation = 1; service_boot_id = 'boot-1'}}
$receipt = Assert-BettBoxManagedLabReceipt -Response $response -Request $request -Phase blocked
Assert-BettBoxManagedHelper ($receipt.generation -eq 1) 'A current receipt must pass'
Add-Member -InputObject $response.receipt -NotePropertyName PSComputerName -NotePropertyValue AI-GUARD-PRO
$cleanReceipt = Assert-BettBoxManagedLabReceipt -Response $response -Request $request -Phase blocked
Assert-BettBoxManagedHelper (@($cleanReceipt.PSObject.Properties).Count -eq 5 -and $null -eq $cleanReceipt.PSObject.Properties['PSComputerName']) 'Forwarded receipts must exclude remoting metadata'
Assert-BettBoxManagedHelperThrows { Assert-BettBoxManagedLabReceipt -Response $response -Request $request -Phase applied } 'Wrong receipt phase must be rejected'
Assert-BettBoxManagedHelperThrows { Assert-BettBoxManagedLabReceipt -Response $response -Request $request -Phase blocked -BootId 'old' } 'A different boot must be rejected'
Assert-BettBoxManagedHelperThrows { Assert-BettBoxManagedLabReceipt -Response $response -Request $request -Phase blocked -Generation 2 } 'A stale generation must be rejected'
$response.receipt.digest = '2' * 64
Assert-BettBoxManagedHelperThrows { Assert-BettBoxManagedLabReceipt -Response $response -Request $request -Phase blocked } 'A different digest must be rejected'
$address = [pscustomobject]@{IPAddress = '192.0.2.10'; PrefixLength = 24}
Assert-BettBoxManagedLabNetwork -ComputerName AI-GUARD-PRO -ExpectedName AI-GUARD-PRO -ExpectedAddress 192.0.2.10 -Routes @() -Addresses @($address)
Assert-BettBoxManagedHelper $true 'The fixed offline guest must pass'
Assert-BettBoxManagedHelperThrows { Assert-BettBoxManagedLabNetwork -ComputerName HOST -ExpectedName AI-GUARD-PRO -ExpectedAddress 192.0.2.10 -Routes @() -Addresses @($address) } 'Host execution must be rejected'
Assert-BettBoxManagedHelperThrows { Assert-BettBoxManagedLabNetwork -ComputerName AI-GUARD-PRO -ExpectedName AI-GUARD-PRO -ExpectedAddress 192.0.2.10 -Routes @([pscustomobject]@{DestinationPrefix = '::/0'}) -Addresses @($address) } 'IPv6 default route must be rejected'
Assert-BettBoxManagedHelperThrows { Assert-BettBoxManagedLabNetwork -ComputerName AI-GUARD-PRO -ExpectedName AI-GUARD-PRO -ExpectedAddress 192.0.2.10 -Routes @() -Addresses @($address, $address) } 'Extra IPv4 addresses must be rejected'
Assert-BettBoxManagedHelperThrows { Assert-BettBoxManagedLabNetwork -ComputerName AI-GUARD-PRO -ExpectedName AI-GUARD-PRO -ExpectedAddress 192.0.2.20 -Routes @() -Addresses @($address) } 'Conflicting guest identity must be rejected'
$checks = @([pscustomobject]@{Label = 'healthy-protected'; ShouldPass = $true; Protected = $true; Proxy = $true}, [pscustomobject]@{Label = 'direct-blocked'; ShouldPass = $false; Protected = $true; Proxy = $false}, [pscustomobject]@{Label = 'ordinary-direct'; ShouldPass = $true; Protected = $false; Proxy = $false})
$entries = @([pscustomobject]@{Request = 'GET /healthy-protected HTTP/1.1'; Peer = '192.0.2.20:40001'}, [pscustomobject]@{Request = 'GET /ordinary-direct HTTP/1.1'; Peer = '192.0.2.10:40002'})
Assert-BettBoxManagedLabEvidence -Entries $entries -Checks $checks
Assert-BettBoxManagedHelper $true 'Positive and negative receiver evidence must pass'
Assert-BettBoxManagedHelperThrows { Assert-BettBoxManagedLabEvidence -Entries @($entries[1]) -Checks $checks } 'Missing positive control must fail'
Assert-BettBoxManagedHelperThrows { Assert-BettBoxManagedLabEvidence -Entries @($entries + [pscustomobject]@{Request = 'GET /direct-blocked HTTP/1.1'; Peer = '192.0.2.10:40003'}) -Checks $checks } 'A leaked request must fail'
Assert-BettBoxManagedHelperThrows { Assert-BettBoxManagedLabEvidence -Entries @($entries + $entries[0]) -Checks $checks } 'Duplicate positive requests must fail'
$entries[0].Peer = '192.0.2.10:40001'
Assert-BettBoxManagedHelperThrows { Assert-BettBoxManagedLabEvidence -Entries $entries -Checks $checks } 'Protected requests must arrive from the residential simulator'
$proxyCheck = @([pscustomobject]@{Label = 'unlisted-proxy'; ShouldPass = $true; Protected = $false; Proxy = $true})
$proxyEntry = @([pscustomobject]@{Request = 'GET /unlisted-proxy HTTP/1.1'; Peer = '192.0.2.20:40004'})
Assert-BettBoxManagedLabEvidence -Entries $proxyEntry -Checks $proxyCheck
Assert-BettBoxManagedHelper $true 'Unlisted software using the dedicated proxy must arrive from the residential simulator'
$proxyEntry[0].Peer = '192.0.2.10:40004'
Assert-BettBoxManagedHelperThrows { Assert-BettBoxManagedLabEvidence -Entries $proxyEntry -Checks $proxyCheck } 'Unlisted software using the dedicated proxy must never bypass the residential simulator'
Write-Output "$count managed lab helper checks passed"

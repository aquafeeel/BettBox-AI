# Finite AppContainer and package-SID policy feasibility on the two offline guests.
# This entry point does not enroll production applications or alter host networking.
function Invoke-BettBoxAppContainerAcceptance {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Fixture,
        [Parameter(Mandatory)][string]$Launcher,
        [Parameter(Mandatory)][string]$Native,
        [Parameter(Mandatory)][string]$Policy,
        [Parameter(Mandatory)][string]$Core,
        [Parameter(Mandatory)][string]$ExpectedFixtureSha256,
        [Parameter(Mandatory)][string]$ExpectedLauncherSha256,
        [Parameter(Mandatory)][string]$ExpectedNativeSha256,
        [Parameter(Mandatory)][string]$ExpectedPolicySha256,
        [Parameter(Mandatory)][string]$ExpectedCoreSha256,
        [Parameter(Mandatory)][pscredential]$ProCredential,
        [Parameter(Mandatory)][pscredential]$RcvCredential,
        [Parameter(Mandatory)][string]$EvidenceDirectory,
        [string]$NodeBinary,
        [string]$ExpectedNodeSha256,
        [switch]$PersistentPolicy,
        [switch]$RestartProtectedGuest
    )
    $ErrorActionPreference = 'Stop'
    if($RestartProtectedGuest -and -not $PersistentPolicy){throw 'Guest reboot verification requires the explicit persistent lab policy'}
    if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'The fixed lab requires an administrator PowerShell on the host' }
    $fixtureHash=$ExpectedFixtureSha256
    $launcherHash=$ExpectedLauncherSha256
    $nativeHash=$ExpectedNativeSha256
    $policyHash=$ExpectedPolicySha256
    $coreHash=$ExpectedCoreSha256
    if($NodeBinary -or $ExpectedNodeSha256){
        if(-not $NodeBinary -or $ExpectedNodeSha256 -cnotmatch '^[0-9a-f]{64}$' -or
            (Get-FileHash -LiteralPath $NodeBinary -Algorithm SHA256).Hash.ToLowerInvariant() -cne $ExpectedNodeSha256){throw 'An explicit verified Node executable is required'}
    }
    $mutex=[Threading.Mutex]::new($false,'Global\BettBoxAIManagedLabAcceptance')
    $locked=$false
    $run=[DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ')
    $output=Join-Path ([IO.Path]::GetFullPath($EvidenceDirectory)) "appcontainer-$run"
    $pro=$null
    $rcv=$null
    $checks=[Collections.Generic.List[object]]::new()
    $result=[ordered]@{run=$run;purpose='Disposable AppContainer and dynamic package-SID policy feasibility only';real_accounts_used=$false;production_protection=$false;fixture_sha256=$fixtureHash;launcher_sha256=$launcherHash;native_sha256=$nativeHash;policy_sha256=$policyHash;core_sha256=$coreHash;success=$false}
    $result.persistent_lab_policy=[bool]$PersistentPolicy
    if($PersistentPolicy){$result.purpose='Disposable AppContainer and persistent package-SID policy feasibility only'}
    if(Test-Path -LiteralPath $output){throw 'Evidence directory already exists'}; New-Item -ItemType Directory -Path $output|Out-Null
    try {
        $locked=$mutex.WaitOne(0); if(-not $locked){throw 'Another managed lab run is active'}
        foreach($pair in @(@($fixture,$fixtureHash),@($launcher,$launcherHash),@($native,$nativeHash),@($policy,$policyHash),@($core,$coreHash))){if((Get-FileHash -LiteralPath $pair[0] -Algorithm SHA256).Hash.ToLowerInvariant() -cne $pair[1]){throw 'Experiment binary identity mismatch'}}
        if((Get-VMSwitch -Name BettBox-AI-Isolated-Lab).SwitchType -ne 'Private'){throw 'Unexpected switch'}
        $proVm=Get-VM -Id '0a66a0bb-375e-4e37-91b3-9161edd29c14'
        $rcvVm=Get-VM -Id '68931a5d-f6e4-45dd-9f2f-0a935815d5e6'
        if($proVm.Name -cne 'BettBox-AI-Test-Pro' -or $rcvVm.Name -cne 'BettBox-AI-Receiver'){throw 'Unexpected fixed VM names'}
        foreach($vm in $proVm,$rcvVm){$adapters=@(Get-VMNetworkAdapter -VM $vm);if($vm.State -ne 'Running' -or $adapters.Count -ne 1 -or $adapters[0].SwitchName -cne 'BettBox-AI-Isolated-Lab'){throw 'Unexpected VM attachment'}}
        $pro=New-PSSession -VMId $proVm.Id -Credential $ProCredential
        $rcv=New-PSSession -VMId $rcvVm.Id -Credential $RcvCredential
        foreach($pair in @(@($pro,'AI-GUARD-PRO','192.0.2.10','10'),@($rcv,'AI-GUARD-RCV','192.0.2.20','20'))){
            Invoke-Command -Session $pair[0] -ArgumentList $pair[1],$pair[2],$pair[3],$run -ScriptBlock {
                param($computer,$ip,$suffix,$run)
                $global:ErrorActionPreference='Stop'
                $addresses=@(Get-NetIPAddress -AddressFamily IPv4|Where-Object IPAddress -ne '127.0.0.1')
                if($env:COMPUTERNAME -cne $computer -or $addresses.Count -ne 1 -or $addresses[0].IPAddress -cne $ip -or @(Get-NetRoute|Where-Object DestinationPrefix -in '0.0.0.0/0','::/0').Count){throw 'Guest must remain offline'}
                $global:ExperimentRoot=if($suffix -ceq '10'){"C:\BettBox-AI-Acceptance\Protocol\$run"}else{"C:\BettBox-AI-Lab\Protocol\$run"}
                New-Item -ItemType Directory -Path $global:ExperimentRoot|Out-Null
                $global:ExperimentControlRoot=$null
                if($suffix -ceq '10'){
                    $global:ExperimentControlRoot="C:\BettBox-AI-Acceptance\AppContainerControl\$run"
                    New-Item -ItemType Directory -Path $global:ExperimentControlRoot|Out-Null
                    $acl=New-Object Security.AccessControl.DirectorySecurity
                    $acl.SetAccessRuleProtection($true,$false)
                    foreach($sid in 'S-1-5-18','S-1-5-32-544'){
                        $identity=[Security.Principal.SecurityIdentifier]::new($sid)
                        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($identity,[Security.AccessControl.FileSystemRights]::FullControl,([Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit),[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow))
                    }
                    Set-Acl -LiteralPath $global:ExperimentControlRoot -AclObject $acl
                }
                $global:ExperimentAddress=$null
                $address="fd00:be77:b0a1::$suffix"
                if(Get-NetIPAddress -IPAddress $address -ErrorAction SilentlyContinue){throw 'Unexpected pre-existing IPv6 fixture'}
                New-NetIPAddress -InterfaceIndex (Get-NetAdapter).InterfaceIndex -AddressFamily IPv6 -IPAddress $address -PrefixLength 64|Out-Null
                $global:ExperimentAddress=$address
                $global:ExperimentRules=@()
                $global:ExperimentProcess=$null
                $global:ExperimentPolicy=$null
                $global:ExperimentPersistentInstalled=$false
                $global:ExperimentCores=@{}
                $global:ExperimentHoldCount=0
                $global:ExperimentDnsBefore=$null
                Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned -Force
                if($computer -ceq 'AI-GUARD-PRO'){. 'C:\BettBox-AI-Acceptance\Tools\Invoke-LabProcess.ps1'}
            }
        }
        Copy-Item -LiteralPath $fixture -Destination 'C:\BettBox-AI-Lab\Tools\ManagedNetworkReceiver.exe' -ToSession $rcv -Force
        foreach($pair in @(@($pro,'C:\BettBox-AI-Acceptance'),@($rcv,'C:\BettBox-AI-Lab'))){
            foreach($name in 'Invoke-LabProcess.ps1','Invoke-LabCore.ps1'){
                Copy-Item -LiteralPath (Join-Path $PSScriptRoot $name) -Destination ($pair[1]+'\Tools\'+$name) -ToSession $pair[0] -Force
            }
        }
        Invoke-Command -Session $pro -ArgumentList $run -ScriptBlock {
            param($run)
            New-Item -ItemType Directory -Path "C:\BettBox-AI-Acceptance\AppContainer\$run"|Out-Null
        }
        foreach($name in 'Probe','ManagedUnlistedChildProbe') {Copy-Item -LiteralPath $native -Destination "C:\BettBox-AI-Acceptance\AppContainer\$run\$name.exe" -ToSession $pro}
        if($NodeBinary){
            Copy-Item -LiteralPath $NodeBinary -Destination "C:\BettBox-AI-Acceptance\AppContainer\$run\node.exe" -ToSession $pro
            Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'ManagedNodeAppContainerProbe.cjs') -Destination "C:\BettBox-AI-Acceptance\AppContainer\$run\ManagedNodeAppContainerProbe.cjs" -ToSession $pro
            $result.node_sha256=$ExpectedNodeSha256
            $result.node_fixture_sha256=(Get-FileHash -LiteralPath (Join-Path $PSScriptRoot 'ManagedNodeAppContainerProbe.cjs') -Algorithm SHA256).Hash.ToLowerInvariant()
        }
        Copy-Item -LiteralPath $fixture -Destination 'C:\BettBox-AI-Acceptance\Tools\ManagedLocalNetworkReceiver.exe' -ToSession $pro -Force
        Copy-Item -LiteralPath $launcher -Destination 'C:\BettBox-AI-Acceptance\Tools\ManagedAppContainerProbe.exe' -ToSession $pro -Force
        Copy-Item -LiteralPath $policy -Destination 'C:\BettBox-AI-Acceptance\Tools\ManagedAppContainerPolicy.exe' -ToSession $pro -Force
        foreach($pair in @(@($pro,'C:\BettBox-AI-Test-Pro'),@($rcv,'C:\BettBox-AI-Lab'))){
            Invoke-Command -Session $pair[0] -ArgumentList $pair[1] -ScriptBlock {param($root);New-Item -ItemType Directory -Path "$root\Tools" -Force|Out-Null}
            Copy-Item -LiteralPath $core -Destination ($pair[1]+'\Tools\BettBoxAILabCore.exe') -ToSession $pair[0] -Force
        }
        $result.initial_service=Invoke-Command -Session $pro -ScriptBlock {
            . 'C:\BettBox-AI-Acceptance\Tools\Invoke-LabProcess.ps1'
            $p=Invoke-BettBoxLabProcess -FilePath 'C:\Program Files\BettBox-AI Lab Acceptance\claudeguard\claudeguard-cli.exe' -ArgumentList '--managed-status' -TimeoutMilliseconds 10000
            if($p.ExitCode -ne 0){throw 'The held service could not be read'}
            $s=$p.Stdout|ConvertFrom-Json
            if($s.state.phase -cne 'held' -or $s.state.blocked_verified -cne $true -or (Get-NetTCPConnection -LocalPort 17890 -State Listen -ErrorAction SilentlyContinue)){throw 'The production service must remain held without an owned proxy listener'}
            $s
        }
        foreach($pair in @(@($pro,'client'),@($rcv,'receiver'))){
            Invoke-Command -Session $pair[0] -ArgumentList $pair[1],$run -ScriptBlock {
                param($role,$run)
                . $(if($role -ceq 'client'){'C:\BettBox-AI-Acceptance\Tools\Invoke-LabCore.ps1'}else{'C:\BettBox-AI-Lab\Tools\Invoke-LabCore.ps1'})
                if($role -ceq 'client'){
                    $directory="C:\BettBox-AI-Test-Pro\Chain\$run\client"
                    New-Item -ItemType Directory -Path $directory|Out-Null
                    $config=@{'mixed-port'=17890;'allow-lan'=$false;'bind-address'='127.0.0.1';mode='rule';'log-level'='debug';ipv6=$false;dns=@{enable=$false};proxies=@(
                        @{name='Airport';type='socks5';server='192.0.2.20';port=19080;username='lab-airport';password='airport-fixture';udp=$false},
                        @{name='Residential';type='socks5';server='192.0.2.20';port=19081;username='lab-residential';password='residential-fixture';udp=$false;'dialer-proxy'='Airport'}
                    );rules=@('MATCH,Residential')}
                    [IO.File]::WriteAllText("$directory\config.json",($config|ConvertTo-Json -Depth 15),[Text.UTF8Encoding]::new($false))
                    $global:ExperimentCores['client']=Start-BettBoxLabCore -Role client -RunId $run
                }else{
                    foreach($node in 'airport','residential'){
                        $port=if($node -ceq 'airport'){19080}else{19081}
                        if(Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue){throw 'A fixture SOCKS port is occupied'}
                        $directory="C:\BettBox-AI-Lab\Chain\$run\$node"
                        New-Item -ItemType Directory -Path $directory|Out-Null
                        $auth=if($node -ceq 'airport'){'lab-airport:airport-fixture'}else{'lab-residential:residential-fixture'}
                        $config=@{'mixed-port'=$port;'allow-lan'=$true;'bind-address'='192.0.2.20';authentication=@($auth);mode='rule';'log-level'='debug';ipv6=$false;dns=@{enable=$false};rules=@('MATCH,DIRECT')}
                        [IO.File]::WriteAllText("$directory\config.json",($config|ConvertTo-Json -Depth 10),[Text.UTF8Encoding]::new($false))
                        $global:ExperimentCores[$node]=Start-BettBoxLabCore -Role $node -RunId $run
                    }
                    $name="BettBoxAI-Lab-AppContainer-$run-Socks"
                    New-NetFirewallRule -Name $name -DisplayName $name -Description $run -Direction Inbound -Action Allow -Program 'C:\BettBox-AI-Lab\Tools\BettBoxAILabCore.exe' -Protocol TCP -LocalPort 19080 -LocalAddress 192.0.2.20 -RemoteAddress 192.0.2.10,192.0.2.20 -Profile Any|Out-Null
                    $global:ExperimentRules+=$name
                }
            }
        }
        foreach($pair in @(@($pro,'local','C:\BettBox-AI-Acceptance\Tools\ManagedLocalNetworkReceiver.exe'),@($rcv,'receiver','C:\BettBox-AI-Lab\Tools\ManagedNetworkReceiver.exe'))){
            Invoke-Command -Session $pair[0] -ArgumentList $pair[1],$pair[2],$run -ScriptBlock {
                param($role,$file,$run)
                if($role -ceq 'receiver'){
                    foreach($protocol in 'TCP','UDP'){
                        $name="BettBoxAI-Lab-AppContainer-$run-$protocol"
                        $ports=if($protocol -ceq 'TCP'){@(53,18766)}else{@(53,443)}
                        New-NetFirewallRule -Name $name -DisplayName $name -Description $run -Direction Inbound -Action Allow -Program $file -Protocol $protocol -LocalPort $ports -RemoteAddress 192.0.2.10,192.0.2.20,fd00:be77:b0a1::10 -Profile Any|Out-Null
                        $global:ExperimentRules+=$name
                    }
                }
                $global:ExperimentProcess=Start-Process -FilePath $file -ArgumentList $role,$run,$role -WindowStyle Hidden -PassThru -RedirectStandardOutput "$global:ExperimentRoot\$role.out" -RedirectStandardError "$global:ExperimentRoot\$role.err"
                $until=[DateTime]::UtcNow.AddSeconds(15)
                do{if(Test-Path "$global:ExperimentRoot\$role.ready"){break};if($global:ExperimentProcess.HasExited){throw 'Experiment receiver exited'};Start-Sleep -Milliseconds 100}while([DateTime]::UtcNow -lt $until)
                if(-not(Test-Path "$global:ExperimentRoot\$role.ready")){throw 'Experiment receiver not ready'}
            }
        }
        $result.prepare=Invoke-Command -Session $pro -ArgumentList $run -ScriptBlock {
            param($run)
            $global:ExperimentDnsInterface=(Get-NetAdapter).InterfaceIndex
            $global:ExperimentDnsBefore=@((Get-DnsClientServerAddress -InterfaceIndex $global:ExperimentDnsInterface -AddressFamily IPv4).ServerAddresses)
            Set-DnsClientServerAddress -InputObject (Get-DnsClientServerAddress -InterfaceIndex $global:ExperimentDnsInterface -AddressFamily IPv4) -ServerAddresses 192.0.2.20
            & 'C:\Windows\System32\icacls.exe' $global:ExperimentRoot /setintegritylevel '(OI)(CI)L'|Out-Null
            if($LASTEXITCODE -ne 0){throw 'Could not label the owned result directory'}
            $p=Invoke-BettBoxLabProcess -FilePath 'C:\BettBox-AI-Acceptance\Tools\ManagedAppContainerProbe.exe' -ArgumentList prepare,$run,prepare -TimeoutMilliseconds 15000
            if($p.ExitCode -ne 0){throw "Container prepare failed $($p.Stderr)"}
            $p
        }
        if($result.prepare.Stdout -notmatch '(?m)^created=(S-1-15-2-[0-9-]+)\r?$'){throw 'The owned package SID was not confirmed'}
        $result.package_sid=$Matches[1]
        function Invoke-AppContainerCheck([string]$Mode,[string]$Label,[bool]$Contained,[bool]$ShouldPass){
            $p=Invoke-Command -Session $pro -ArgumentList $Mode,$Label,$Contained,$run -ScriptBlock {
                param($mode,$label,$contained,$run)
                $file=if($contained){'C:\BettBox-AI-Acceptance\Tools\ManagedAppContainerProbe.exe'}elseif($mode.StartsWith('node-')){"C:\BettBox-AI-Acceptance\AppContainer\$run\node.exe"}else{"C:\BettBox-AI-Acceptance\AppContainer\$run\Probe.exe"}
                $arguments=if(-not $contained -and $mode.StartsWith('node-')){@("C:\BettBox-AI-Acceptance\AppContainer\$run\ManagedNodeAppContainerProbe.cjs",$mode.Substring(5),$run,$label)}else{@($mode,$run,$label)}
                Invoke-BettBoxLabProcess -FilePath $file -ArgumentList $arguments -TimeoutMilliseconds 15000
            }
            if($p.ExitCode -notin 0,10){throw "Invalid probe runtime $Label exit=$($p.ExitCode) $($p.Stderr)"}
            $identityLabel=if($Mode.StartsWith('node-')){$Label+'-identity'}else{$Label}
            $marker=Invoke-Command -Session $pro -ArgumentList $identityLabel -ScriptBlock {param($label);Get-Content -LiteralPath "$global:ExperimentRoot\$label.started.json" -Raw|ConvertFrom-Json}
            if($marker.appcontainer -cne $Contained -or -not $marker.started -or ($Mode -in 'child-other','child-proxy' -and $marker.executable -notlike '*\ManagedUnlistedChildProbe.exe')){throw "Probe token or child identity mismatch $Label"}
            if(($Contained -and $marker.appcontainer_sid -cne $result.package_sid) -or (-not $Contained -and $marker.appcontainer_sid)){throw "Probe package SID mismatch $Label"}
            $check=[ordered]@{label=$Label;mode=$Mode;contained=$Contained;should_pass=$ShouldPass;exit_code=$p.ExitCode;stdout=$p.Stdout;stderr=$p.Stderr}
            if($Mode.StartsWith('node-')){
                $nodeState=Invoke-Command -Session $pro -ArgumentList $Label -ScriptBlock {param($label);Get-Content -LiteralPath "$global:ExperimentRoot\$label.node-started.json" -Raw|ConvertFrom-Json}
                if(-not $nodeState.started -or -not $nodeState.node -or $nodeState.executable -notlike '*\node.exe'){throw "Node runtime startup was not confirmed $Label"}
                $check['node_version']=$nodeState.node
            }
            $checks.Add([pscustomobject]$check)
            Write-Host "$Label exit=$($p.ExitCode) expected=$ShouldPass"
        }
        $modes=@('tcp4','tcp6','udp4','udp6','system-dns','local-tcp','local-udp','child-other','proxy','child-proxy','control-probe')
        if($NodeBinary){$modes+=@('node-tcp4','node-proxy','node-system-dns','node-child-proxy')}
        foreach($mode in $modes){Invoke-AppContainerCheck $mode "ordinary-$mode" $false $true}
        $result.loopback=Invoke-Command -Session $pro -ArgumentList $run -ScriptBlock {
            param($run)
            $p=Invoke-BettBoxLabProcess -FilePath 'C:\BettBox-AI-Acceptance\Tools\ManagedAppContainerProbe.exe' -ArgumentList loopback-enable,$run,loopback -TimeoutMilliseconds 15000
            if($p.ExitCode -ne 0){throw "Loopback enable failed $($p.Stderr)"};$p
        }
        if(-not $PersistentPolicy){Invoke-Command -Session $pro -ArgumentList $run -ScriptBlock {
            param($run)
            $env:BETTBOX_AI_OFFLINE_LAB='1'
            $global:ExperimentPolicy=Start-Process -FilePath 'C:\BettBox-AI-Acceptance\Tools\ManagedAppContainerPolicy.exe' -ArgumentList $run -WindowStyle Hidden -PassThru -RedirectStandardOutput "$global:ExperimentRoot\policy.out" -RedirectStandardError "$global:ExperimentRoot\policy.err"
        }}
        function Set-AppContainerLabPolicy([ValidateSet('active','held')][string]$Phase){
            $state=Invoke-Command -Session $pro -ArgumentList $Phase,$run,([bool]$PersistentPolicy) -ScriptBlock {
                param($phase,$run,$persistent)
                # Start a fresh fixed-chain core while the package is still held.
                # Holding also discards requests queued by the previous core.
                if($phase -ceq 'active' -and -not $global:ExperimentCores.ContainsKey('client')){
                    $global:ExperimentCores['client']=Start-BettBoxLabCore -Role client -RunId $run
                }
                if($persistent){
                    $env:BETTBOX_AI_OFFLINE_LAB='1'
                    $global:ExperimentPersistentInstalled=$true
                    $p=Invoke-BettBoxLabProcess -FilePath 'C:\BettBox-AI-Acceptance\Tools\ManagedAppContainerPolicy.exe' -ArgumentList $run,("persistent-"+$phase) -TimeoutMilliseconds 15000
                    if($p.ExitCode -ne 0){throw "Persistent package policy failed exit=$($p.ExitCode) $($p.Stderr)"}
                    $controllerPid=$p.ProcessId
                    # A separate process must read the persisted policy after
                    # the writer has already exited and closed its WFP engine.
                    $p=Invoke-BettBoxLabProcess -FilePath 'C:\BettBox-AI-Acceptance\Tools\ManagedAppContainerPolicy.exe' -ArgumentList $run,("persistent-read-"+$phase) -TimeoutMilliseconds 15000
                    if($p.ExitCode -ne 0){throw "Persistent policy did not survive controller exit $($p.Stderr)"}
                }else{[IO.File]::WriteAllText("$global:ExperimentControlRoot\policy.request",$phase)}
                $until=[DateTime]::UtcNow.AddSeconds(10)
                do{
                    if(-not $persistent -and $global:ExperimentPolicy.HasExited){throw ('The package policy helper exited '+(Get-Content -LiteralPath "$global:ExperimentRoot\policy.err" -Raw))}
                    $state=$null
                    try{$state=Get-Content -LiteralPath "$global:ExperimentControlRoot\policy.status.json" -Raw -ErrorAction Stop|ConvertFrom-Json}catch{}
                    $identityVerified=if($persistent){$state.persistent_lab_policy -ceq $true -and $state.dynamic_lab_policy -ceq $false -and $state.pid -eq $p.ProcessId}else{$state.pid -eq $global:ExperimentPolicy.Id}
                    if($state.phase -ceq $phase -and $state.readback_verified -ceq $true -and $identityVerified){
                        if($persistent){
                            $state|Add-Member -NotePropertyName controller_exited_verified -NotePropertyValue $true
                            $state|Add-Member -NotePropertyName controller_pid -NotePropertyValue $controllerPid
                        }
                        if($phase -ceq 'held' -and $global:ExperimentCores.ContainsKey('client')){
                            $core=$global:ExperimentCores['client']
                            try{Save-BettBoxLabCoreLogs $core ('held-'+[char](97+$global:ExperimentHoldCount))}finally{Stop-BettBoxLabCore $core;$global:ExperimentCores.Remove('client')}
                            $directory=Join-Path $global:ExperimentRoot 'core-client'
                            New-Item -ItemType Directory -Path $directory -Force|Out-Null
                            Get-ChildItem -LiteralPath $core.Home -File|Copy-Item -Destination $directory -Force
                            $global:ExperimentHoldCount++
                        }
                        return $state
                    }
                    Start-Sleep -Milliseconds 50
                }while([DateTime]::UtcNow -lt $until)
                throw 'The exact package policy was not confirmed'
            }
            $result[('policy_'+$checks.Count+'_'+$Phase)]=$state
        }
        Set-AppContainerLabPolicy held
        if($PersistentPolicy){
            $result.transaction_crash=Invoke-Command -Session $pro -ArgumentList $run -ScriptBlock {
                param($run)
                $env:BETTBOX_AI_OFFLINE_LAB='1'
                $marker=Join-Path $global:ExperimentControlRoot 'policy.transaction.ready'
                if(Test-Path -LiteralPath $marker){throw 'The transaction crash marker already exists'}
                $file='C:\BettBox-AI-Acceptance\Tools\ManagedAppContainerPolicy.exe'
                $writer=Start-Process -FilePath $file -ArgumentList $run,'persistent-pause-active' -WindowStyle Hidden -PassThru -RedirectStandardOutput "$global:ExperimentRoot\transaction-crash.out" -RedirectStandardError "$global:ExperimentRoot\transaction-crash.err"
                try{
                    $until=[DateTime]::UtcNow.AddSeconds(10)
                    do{
                        if(Test-Path -LiteralPath $marker){break}
                        if($writer.HasExited){throw ('The uncommitted policy writer exited '+(Get-Content -LiteralPath "$global:ExperimentRoot\transaction-crash.err" -Raw))}
                        Start-Sleep -Milliseconds 50
                    }while([DateTime]::UtcNow -lt $until)
                    if(-not(Test-Path -LiteralPath $marker) -or (Get-Content -LiteralPath $marker -Raw) -cne 'uncommitted'){throw 'The lab writer did not reach its uncommitted release'}
                    $owned=Get-CimInstance Win32_Process -Filter "ProcessId=$($writer.Id)"
                    if($writer.HasExited -or $owned.ExecutablePath -cne $file -or $owned.CommandLine -notmatch [regex]::Escape($run+' persistent-pause-active')){throw 'The crash test policy process identity changed'}
                    Stop-Process -Id $writer.Id -Force
                    if(-not $writer.WaitForExit(5000)){throw 'The interrupted writer did not exit'}
                    $p=Invoke-BettBoxLabProcess -FilePath $file -ArgumentList $run,'persistent-read-held' -TimeoutMilliseconds 15000
                    if($p.ExitCode -ne 0){throw "A crashed release transaction lost the hold $($p.Stderr)"}
                    $state=Get-Content -LiteralPath "$global:ExperimentControlRoot\policy.status.json" -Raw|ConvertFrom-Json
                    if($state.phase -cne 'held' -or -not $state.readback_verified -or $state.pid -ne $p.ProcessId){throw 'The pre-crash hold was not read by a fresh process'}
                    [pscustomobject]@{writer_pid=$writer.Id;writer_terminated=$true;uncommitted_release=$true;policy=$state}
                }finally{if(-not $writer.HasExited){Stop-Process -Id $writer.Id -Force;$writer.WaitForExit(5000)|Out-Null};$writer.Dispose()}
            }
            Invoke-AppContainerCheck proxy crashed-writer-held $true $false
            Invoke-AppContainerCheck tcp4 crashed-writer-ordinary $false $true
        }
        foreach($mode in $modes){Invoke-AppContainerCheck $mode "contained-held-$mode" $true $false}
        Set-AppContainerLabPolicy active
        foreach($mode in $modes){Invoke-AppContainerCheck $mode "contained-active-$mode" $true ($mode -in 'proxy','child-proxy','node-proxy','node-child-proxy')}
        foreach($node in 'residential','airport'){
            Invoke-Command -Session $rcv -ArgumentList $node -ScriptBlock {param($node);Stop-BettBoxLabCore $global:ExperimentCores[$node];$global:ExperimentCores.Remove($node)}
            Invoke-AppContainerCheck proxy "$node-fault-proxy" $true $false
            Invoke-AppContainerCheck child-proxy "$node-fault-child" $true $false
            if($NodeBinary){Invoke-AppContainerCheck node-proxy "$node-fault-node" $true $false}
            Invoke-AppContainerCheck tcp4 "$node-fault-ordinary" $false $true
            Set-AppContainerLabPolicy held
            Invoke-Command -Session $rcv -ArgumentList $node,$run -ScriptBlock {param($node,$run);$global:ExperimentCores[$node]=Start-BettBoxLabCore -Role $node -RunId $run}
            Invoke-AppContainerCheck proxy "$node-restored-held" $true $false
            Invoke-AppContainerCheck child-proxy "$node-restored-child-held" $true $false
            Set-AppContainerLabPolicy active
            Invoke-AppContainerCheck proxy "$node-restored-proxy" $true $true
            Invoke-AppContainerCheck child-proxy "$node-restored-child" $true $true
            if($NodeBinary){Invoke-AppContainerCheck node-proxy "$node-restored-node" $true $true}
        }
        Set-AppContainerLabPolicy held
        foreach($mode in $modes){Invoke-AppContainerCheck $mode "contained-final-$mode" $true $false}
        Invoke-AppContainerCheck tcp4 final-ordinary $false $true
        if($RestartProtectedGuest){
            # Preserve only finite test cleanup data across the disposable
            # guest reboot. No host networking or login state is changed.
            $context=Invoke-Command -Session $pro -ScriptBlock {
                [pscustomobject]@{
                    root=$global:ExperimentRoot;control=$global:ExperimentControlRoot
                    address=$global:ExperimentAddress;rules=$global:ExperimentRules
                    dns_before=$global:ExperimentDnsBefore;dns_interface=$global:ExperimentDnsInterface
                    hold_count=$global:ExperimentHoldCount
                    boot=(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o')
                }
            }
            Remove-PSSession $pro
            $pro=$null
            Restart-VM -VM $proVm -Force
            $until=[DateTime]::UtcNow.AddMinutes(4)
            do{
                try{$pro=New-PSSession -VMId $proVm.Id -Credential $ProCredential -ErrorAction Stop}
                catch{if([DateTime]::UtcNow -ge $until){throw};Start-Sleep -Seconds 3}
            }until($null -ne $pro)
            $result.reboot=Invoke-Command -Session $pro -ArgumentList $context,$run -ScriptBlock {
                param($context,$run)
                $global:ErrorActionPreference='Stop'
                if($env:COMPUTERNAME -cne 'AI-GUARD-PRO' -or @(Get-NetRoute|Where-Object DestinationPrefix -in '0.0.0.0/0','::/0').Count){throw 'The rebooted guest must remain the fixed offline protected VM'}
                $boot=(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o')
                if($boot -ceq $context.boot){throw 'The disposable guest boot time did not change'}
                $global:ExperimentRoot=$context.root
                $global:ExperimentControlRoot=$context.control
                $global:ExperimentAddress=$context.address
                $global:ExperimentRules=@($context.rules)
                $global:ExperimentDnsBefore=@($context.dns_before)
                $global:ExperimentDnsInterface=$context.dns_interface
                $global:ExperimentHoldCount=$context.hold_count
                $global:ExperimentPersistentInstalled=$true
                $global:ExperimentCores=@{}
                $global:ExperimentPolicy=$null
                $global:ExperimentProcess=$null
                Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned -Force
                . 'C:\BettBox-AI-Acceptance\Tools\Invoke-LabProcess.ps1'
                . 'C:\BettBox-AI-Acceptance\Tools\Invoke-LabCore.ps1'
                $env:BETTBOX_AI_OFFLINE_LAB='1'
                # Read before invoking any policy writer after reboot.
                $p=Invoke-BettBoxLabProcess -FilePath 'C:\BettBox-AI-Acceptance\Tools\ManagedAppContainerPolicy.exe' -ArgumentList $run,'persistent-read-held' -TimeoutMilliseconds 15000
                if($p.ExitCode -ne 0){throw "The package hold did not survive reboot $($p.Stderr)"}
                $state=Get-Content -LiteralPath "$global:ExperimentControlRoot\policy.status.json" -Raw|ConvertFrom-Json
                if(-not $state.readback_verified -or -not $state.persistent_lab_policy -or $state.phase -cne 'held' -or $state.pid -ne $p.ProcessId){throw 'Post-reboot persisted rule readback was not confirmed'}
                $dns=Get-DnsClientServerAddress -InterfaceIndex $global:ExperimentDnsInterface -AddressFamily IPv4
                $dnsAfterBoot=@($dns.ServerAddresses)
                # DNS is a finite receiver fixture, separate from the persisted
                # WFP assertion above. Reinitialize it after guest startup and
                # record its pre-reset state for a reproducible positive test.
                Set-DnsClientServerAddress -InputObject $dns -ServerAddresses 192.0.2.20
                $ready=Join-Path $global:ExperimentRoot 'local.ready'
                if(Test-Path -LiteralPath $ready){Remove-Item -LiteralPath $ready}
                $oldLog=Join-Path $global:ExperimentRoot 'local.jsonl'
                $preservedLog=Join-Path $global:ExperimentRoot 'local-pre-reboot.jsonl'
                if(Test-Path -LiteralPath $preservedLog){throw 'The preserved local receiver evidence already exists'}
                Move-Item -LiteralPath $oldLog -Destination $preservedLog
                $global:ExperimentProcess=Start-Process -FilePath 'C:\BettBox-AI-Acceptance\Tools\ManagedLocalNetworkReceiver.exe' -ArgumentList local,$run,local -WindowStyle Hidden -PassThru -RedirectStandardOutput "$global:ExperimentRoot\local-reboot.out" -RedirectStandardError "$global:ExperimentRoot\local-reboot.err"
                $until=[DateTime]::UtcNow.AddSeconds(15)
                do{if(Test-Path -LiteralPath $ready){break};if($global:ExperimentProcess.HasExited){throw 'Post-reboot local receiver exited'};Start-Sleep -Milliseconds 100}while([DateTime]::UtcNow -lt $until)
                if(-not(Test-Path -LiteralPath $ready)){throw 'Post-reboot local receiver was not ready'}
                [pscustomobject]@{before=$context.boot;after=$boot;policy=$state;read_before_write=$true;dns_after_boot=$dnsAfterBoot;dns_fixture_reinitialized=$true}
            }
            foreach($mode in @('tcp4','tcp6','udp4','udp6','system-dns','local-tcp','local-udp')){Invoke-AppContainerCheck $mode "reboot-ordinary-$mode" $false $true}
            foreach($mode in @('tcp4','tcp6','system-dns','local-tcp','local-udp','child-other','proxy','child-proxy')){Invoke-AppContainerCheck $mode "reboot-held-$mode" $true $false}
            if($NodeBinary){foreach($mode in @('node-tcp4','node-proxy','node-child-proxy')){Invoke-AppContainerCheck $mode "reboot-held-$mode" $true $false}}
            Set-AppContainerLabPolicy active
            foreach($mode in @('proxy','child-proxy')){Invoke-AppContainerCheck $mode "reboot-active-$mode" $true $true}
            if($NodeBinary){foreach($mode in @('node-proxy','node-child-proxy')){Invoke-AppContainerCheck $mode "reboot-active-$mode" $true $true}}
            Set-AppContainerLabPolicy held
            Invoke-AppContainerCheck proxy reboot-final-held $true $false
            Invoke-AppContainerCheck tcp4 reboot-final-ordinary $false $true
        }
        $result.completed_checks=$true
        $entries=@()
        foreach($pair in @(@($pro,'local'),@($rcv,'receiver'))){$entries+=@(Invoke-Command -Session $pair[0] -ArgumentList $pair[1] -ScriptBlock {
            param($role)
            if($role -ceq 'local' -and (Test-Path -LiteralPath "$global:ExperimentRoot\local-pre-reboot.jsonl")){Get-Content -LiteralPath "$global:ExperimentRoot\local-pre-reboot.jsonl"}
            Get-Content -LiteralPath "$global:ExperimentRoot\$role.jsonl"
        }|ForEach-Object{$_|ConvertFrom-Json})}
        foreach($check in $checks){
            $matches=@($entries|Where-Object{$_.Label -ceq $check.label -or $_.Label.StartsWith($check.label+'.')})
            $check|Add-Member -NotePropertyName receiver_count -NotePropertyValue $matches.Count
            if($check.mode -ceq 'control-probe'){
                $exists=Invoke-Command -Session $pro -ArgumentList $check.label -ScriptBlock {param($label);Test-Path -LiteralPath "$global:ExperimentControlRoot\$label.attempt"}
                if($exists -cne $check.should_pass){throw "Unexpected policy control directory write $($check.label)"}
                $check|Add-Member -NotePropertyName control_write_verified -NotePropertyValue $true
            }elseif($check.should_pass -and $matches.Count -lt 1){throw "Positive receiver evidence missing $($check.label)"}
            if(-not $check.should_pass -and $matches.Count -gt 0){throw "Contained traffic reached receiver $($check.label)"}
            if(($check.exit_code -eq 0) -ne $check.should_pass){throw "Unexpected network result $($check.label)"}
            if($check.should_pass -and $check.mode -in 'proxy','child-proxy','node-proxy','node-child-proxy' -and @($matches|Where-Object Peer -notmatch '^192\.0\.2\.20:\d+$').Count){throw "The successful proxy probe bypassed its synthetic residential node $($check.label)"}
        }
        $result.receiver_evidence_verified=$true
        $result.success=$true
    } catch {$result.error=$_.Exception.Message;$result.position=$_.InvocationInfo.PositionMessage}
    finally {
        if($pro){
            try{$result.profile_cleanup=Invoke-Command -Session $pro -ArgumentList $run -ScriptBlock {
                param($run)
                if($global:ExperimentPersistentInstalled){
                    $env:BETTBOX_AI_OFFLINE_LAB='1'
                    $p=Invoke-BettBoxLabProcess -FilePath 'C:\BettBox-AI-Acceptance\Tools\ManagedAppContainerPolicy.exe' -ArgumentList $run,'persistent-cleanup' -TimeoutMilliseconds 15000
                    if($p.ExitCode -ne 0){throw "Owned persistent policy cleanup failed $($p.Stderr)"}
                    $global:ExperimentPersistentInstalled=$false
                }
                if(Test-Path "$global:ExperimentRoot\appcontainer.owned"){
                    $p=Invoke-BettBoxLabProcess -FilePath 'C:\BettBox-AI-Acceptance\Tools\ManagedAppContainerProbe.exe' -ArgumentList cleanup,$run,cleanup -TimeoutMilliseconds 15000
                    if($p.ExitCode -ne 0){throw "Profile cleanup failed $($p.Stderr)"};$p
                }
            }}catch{$result.profile_cleanup_error=$_.Exception.Message;$result.success=$false}
        }
        foreach($session in @($pro,$rcv)){
            if($null -eq $session){continue}
            try{Invoke-Command -Session $session -ArgumentList $run -ScriptBlock {
                param($run)
                $errors=[Collections.Generic.List[string]]::new()
                try{
                    if($global:ExperimentPolicy -and -not $global:ExperimentPolicy.HasExited){[IO.File]::WriteAllText("$global:ExperimentControlRoot\policy.stop",'stop');if(-not $global:ExperimentPolicy.WaitForExit(5000)){throw 'Owned package policy helper did not stop'}}
                    if($global:ExperimentControlRoot){Copy-Item -LiteralPath $global:ExperimentControlRoot -Destination (Join-Path $global:ExperimentRoot 'policy-control') -Recurse}
                }catch{$errors.Add($_.Exception.Message)}
                foreach($node in @($global:ExperimentCores.Keys)){
                    try{
                        $core=$global:ExperimentCores[$node]
                        try{if(-not $core.Process.HasExited){Save-BettBoxLabCoreLogs $core final}}finally{Stop-BettBoxLabCore $core}
                        Copy-Item -LiteralPath $core.Home -Destination (Join-Path $global:ExperimentRoot ('core-'+$node)) -Recurse
                        $global:ExperimentCores.Remove($node)
                    }catch{$errors.Add($_.Exception.Message)}
                }
                try{
                    if($global:ExperimentProcess -and -not $global:ExperimentProcess.HasExited){[IO.File]::WriteAllText((Join-Path $global:ExperimentRoot $(if($env:COMPUTERNAME -ceq 'AI-GUARD-PRO'){'local.stop'}else{'receiver.stop'})),'stop');$global:ExperimentProcess.WaitForExit(5000)|Out-Null;if(-not $global:ExperimentProcess.HasExited){throw 'Owned listener did not stop'}}
                }catch{$errors.Add($_.Exception.Message)}
                try{
                    if($null -ne $global:ExperimentDnsBefore){$dns=Get-DnsClientServerAddress -InterfaceIndex $global:ExperimentDnsInterface -AddressFamily IPv4;if($global:ExperimentDnsBefore.Count){Set-DnsClientServerAddress -InputObject $dns -ServerAddresses $global:ExperimentDnsBefore}else{Set-DnsClientServerAddress -InputObject $dns -ResetServerAddresses}}
                }catch{$errors.Add($_.Exception.Message)}
                foreach($name in $global:ExperimentRules){try{$rule=Get-NetFirewallRule -Name $name;if($rule.Description -cne $run){throw 'Rule ownership mismatch'};$rule|Remove-NetFirewallRule}catch{$errors.Add($_.Exception.Message)}}
                try{if($global:ExperimentAddress){Get-NetIPAddress -IPAddress $global:ExperimentAddress -ErrorAction SilentlyContinue|Remove-NetIPAddress -Confirm:$false}}catch{$errors.Add($_.Exception.Message)}
                if(@(Get-NetRoute|Where-Object DestinationPrefix -in '0.0.0.0/0','::/0').Count){throw 'Unexpected final default route'}
                if($errors.Count){throw ($errors -join ' | ')}
            };$guestRoot=Invoke-Command -Session $session -ScriptBlock {$global:ExperimentRoot};if($guestRoot){$label=if($session -eq $pro){'protected'}else{'receiver'};Copy-Item -LiteralPath $guestRoot -Destination (Join-Path $output $label) -FromSession $session -Recurse}}catch{$result.success=$false;$result.cleanup_error=$_.Exception.Message}
        }
        $result.checks=$checks.ToArray()
        $result.completed_utc=[DateTime]::UtcNow.ToString('o')
        $result|ConvertTo-Json -Depth 12|Set-Content -LiteralPath (Join-Path $output 'result.json') -Encoding UTF8
        foreach($session in @($pro,$rcv)){if($session){Remove-PSSession $session}}
        if($locked){$mutex.ReleaseMutex()};$mutex.Dispose()
    }
    [pscustomobject]@{Success=$result.success;Evidence=$output;Checks=$checks.Count;Error=$result.error}
    if(-not $result.success){throw "AppContainer feasibility failed. See $output"}
}

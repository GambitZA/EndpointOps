#requires -version 5.1
[CmdletBinding()]
param(
    [string]$ManifestPath,
    [string]$ConfigPath,
    [switch]$ProductionGate,
    [switch]$FailOnWarning
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$Script:Warnings = 0
$Script:Errors = 0
$Script:PathProbeCache = @{}

function Resolve-ToolkitRoot {
    if (-not [string]::IsNullOrWhiteSpace($PSScriptRoot)) { return $PSScriptRoot }
    if (-not [string]::IsNullOrWhiteSpace($PSCommandPath)) { return (Split-Path -Parent $PSCommandPath) }
    $invocationPath = $MyInvocation.MyCommand.Path
    if (-not [string]::IsNullOrWhiteSpace($invocationPath)) { return (Split-Path -Parent $invocationPath) }
    return (Get-Location).ProviderPath
}
function Write-Ok([string]$Message) { Write-Host "[OK] $Message" -ForegroundColor Green }
function Write-Info([string]$Message) { Write-Host "[INFO] $Message" -ForegroundColor Gray }
function Write-Warn([string]$Message) { $Script:Warnings++; Write-Host "[WARN] $Message" -ForegroundColor Yellow }
function Write-Err([string]$Message) { $Script:Errors++; Write-Host "[ERROR] $Message" -ForegroundColor Red }
function Read-JsonFile { param([Parameter(Mandatory)][string]$Path) return (Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json) }
function Load-ManifestOrDefault { param([string]$Path) if (Test-Path -LiteralPath $Path) { return (Read-JsonFile -Path $Path) }; return [pscustomobject]@{ FileNames = [pscustomobject]@{ ConfigFile = 'EndpointOps.config.json' } } }
function Get-ManifestFileName { param($Manifest, [string]$Name, [string]$Default) if ($Manifest -and $Manifest.PSObject.Properties.Name -contains 'FileNames' -and $Manifest.FileNames.PSObject.Properties.Name -contains $Name) { $v=[string]$Manifest.FileNames.$Name; if(-not [string]::IsNullOrWhiteSpace($v)){return $v} }; return $Default }
function Get-Prop { param($Object, [string]$Name, $Default='') if($Object -and $Object.PSObject.Properties.Name -contains $Name -and $null -ne $Object.$Name){ return $Object.$Name }; return $Default }
function Test-Placeholder([string]$Value) { if([string]::IsNullOrWhiteSpace($Value)){return $false}; return ($Value -match 'SERVER|Share|YourOrg|example\.com|DOMAIN\\|REPLACE_WITH|YourHelper|SomeVendor|Contoso') }
# One validation run asks about the same share paths from several checks; each network probe
# spawns a background job and can wait out the full timeout, so the answer is remembered.
function Test-PathReachableBounded {
    param([string]$Path, [int]$TimeoutSeconds = 3)
    if ([string]::IsNullOrWhiteSpace($Path) -or $Path -notmatch '^(\\\\|//)') { return (Test-PathReachableBoundedUncached -Path $Path -TimeoutSeconds $TimeoutSeconds) }
    $cacheKey = $Path.ToLowerInvariant()
    if (-not $Script:PathProbeCache.ContainsKey($cacheKey)) {
        $Script:PathProbeCache[$cacheKey] = Test-PathReachableBoundedUncached -Path $Path -TimeoutSeconds $TimeoutSeconds
    }
    return $Script:PathProbeCache[$cacheKey]
}
function Test-PathReachableBoundedUncached {
    param([string]$Path, [int]$TimeoutSeconds = 3)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    if (Test-Placeholder $Path) { return $null }
    $isNetworkPath = ($Path -match '^(\\\\|//)')
    if (-not $isNetworkPath) { return [bool](Test-Path -LiteralPath $Path) }
    $job = $null
    try {
        $job = Start-Job -ScriptBlock { param($p) Test-Path -LiteralPath $p } -ArgumentList $Path
        $completed = Wait-Job -Job $job -Timeout $TimeoutSeconds
        if ($completed) { return [bool](Receive-Job -Job $job -ErrorAction SilentlyContinue | Select-Object -First 1) }
        return $null
    } catch {
        Write-Warn "Bounded path probe failed for $Path`: $($_.Exception.Message)"
        return $null
    } finally {
        if ($job) {
            if ($job.State -eq 'Running') { Stop-Job -Job $job -ErrorAction SilentlyContinue }
            Remove-Job -Job $job -Force -ErrorAction SilentlyContinue
        }
    }
}
function Write-PathReachability {
    param([string]$Name, [string]$Path, [switch]$MustExist)
    if (Test-Placeholder $Path) { Write-Warn "$Name appears to contain a placeholder value; reachability probe skipped: $Path"; return }
    $reachable = Test-PathReachableBounded -Path $Path
    if ($null -eq $reachable) {
        if($MustExist){Write-Err "$Name reachability probe timed out or could not complete quickly: $Path"}else{Write-Warn "$Name reachability probe skipped or timed out: $Path"}
    } elseif ($reachable) {
        Write-Ok "$Name reachable: $Path"
    } else {
        if($MustExist){Write-Err "$Name not reachable from current context: $Path"}else{Write-Warn "$Name not reachable from current context: $Path"}
    }
}
function Test-PathSetting { param([string]$Name, [string]$Value, [switch]$MustExist)
    if ([string]::IsNullOrWhiteSpace($Value)) { if($MustExist){Write-Err "$Name is blank"}else{Write-Warn "$Name is blank"}; return }
    Write-PathReachability -Name $Name -Path $Value -MustExist:$MustExist
}
function Test-ExplicitWildcardPath { param([Parameter(Mandatory)] [string]$Path) return ($Path.IndexOfAny([char[]]@('*','?')) -ge 0) }
function ConvertTo-SafeWildcardPath { param([Parameter(Mandatory)] [string]$Path) return ($Path -replace '\[','`[' -replace '\]','`]') }
function Resolve-ConfiguredWingetPathForValidation { param([object]$Config)
    $manual = [string](Get-Prop $Config.Winget 'ExecutablePath' '')
    $mode = [string](Get-Prop $Config.Winget 'ExecutableDiscoveryMode' 'ConfiguredPathFirst')
    if (-not [string]::IsNullOrWhiteSpace($manual)) {
        $expanded = [Environment]::ExpandEnvironmentVariables($manual.Trim())
        if (Test-ExplicitWildcardPath -Path $expanded) {
            $candidate = Get-ChildItem -Path (ConvertTo-SafeWildcardPath -Path $expanded) -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
            if ($candidate) { Write-Ok "Configured winget path resolved: $($candidate.FullName)"; return }
        } elseif (Test-Path -LiteralPath $expanded -PathType Leaf) { Write-Ok "Configured winget path reachable: $expanded"; return }
        if ($mode -eq 'ConfiguredPathOnly') { Write-Err "Winget.ExecutableDiscoveryMode is ConfiguredPathOnly but the configured path was not reachable: $expanded"; return }
        Write-Warn "Configured winget path was not reachable from current context, but automatic discovery is allowed: $expanded"
    }
    $winget = Get-Command winget.exe -ErrorAction SilentlyContinue
    if ($winget) { Write-Ok "winget found in PATH: $($winget.Source)" } else { Write-Warn 'winget.exe not found in current PATH. The service account context may differ, or set Winget.ExecutablePath.' }
}

function Resolve-ConfigFilePath { param([string]$ConfigShare, [string]$FileName)
    if ([string]::IsNullOrWhiteSpace($FileName)) { return $null }
    if ([System.IO.Path]::IsPathRooted($FileName) -or $FileName -match '(^|[\\/])\.\.([\\/]|$)' -or $FileName -match '["'';|&<>`]') { Write-Err "Unsafe config filename: $FileName"; return $null }
    return (Join-Path $ConfigShare $FileName)
}
function Test-RequiredFilesManifestForProduction { param([string]$Path)
    $reachable = Test-PathReachableBounded -Path $Path
    if($null -eq $reachable){ Write-Err "RequiredFiles manifest reachability probe timed out or was skipped: $Path"; return }
    if(-not $reachable){ Write-Err "RequiredFiles manifest not found: $Path"; return }
    try { $manifest = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json } catch { Write-Err "RequiredFiles manifest is not valid JSON: $Path. $($_.Exception.Message)"; return }
    $rows = @()
    if($manifest.PSObject.Properties.Name -contains 'Files'){ $rows += @($manifest.Files) } elseif($manifest -is [array]) { $rows += @($manifest) }
    $idx=0
    foreach($r in $rows){ $idx++
        $enabled=[string](Get-Prop $r 'Enabled' 'true')
        if($enabled.Trim().ToLowerInvariant() -notin @('true','1','yes','enabled')){ continue }
        $src=[string](Get-Prop $r 'SourceRelativePath' '')
        $dst=[string](Get-Prop $r 'DestinationRelativePath' '')
        $sha=[string](Get-Prop $r 'Sha256' '')
        foreach($pair in @(@('SourceRelativePath',$src),@('DestinationRelativePath',$dst))){
            if([string]::IsNullOrWhiteSpace($pair[1])){ Write-Err "RequiredFiles row $idx has blank $($pair[0])."; continue }
            if([System.IO.Path]::IsPathRooted($pair[1]) -or $pair[1] -match '(^|[\\/])\.\.([\\/]|$)' -or $pair[1] -match '["'';|&<>`]'){ Write-Err "RequiredFiles row $idx has unsafe $($pair[0]): $($pair[1])" }
            if(Test-Placeholder $pair[1]){ Write-Err "RequiredFiles row $idx still contains placeholder $($pair[0]): $($pair[1])" }
        }
        if($ProductionGate -and ($sha -notmatch '^[A-Fa-f0-9]{64}$')){ Write-Err "RequiredFiles row $idx is enabled but does not contain a valid SHA256." }
    }
}


function Test-UpdateProxyUrl { param([string]$Name,[string]$Url,[bool]$AllowInsecure)
    if([string]::IsNullOrWhiteSpace($Url)){ Write-Warn "$Name is blank."; return $false }
    $uri=$null
    if(-not [System.Uri]::TryCreate($Url, [System.UriKind]::Absolute, [ref]$uri)){ Write-Err "$Name is not a valid absolute URL: $Url"; return $false }
    if($uri.Scheme -ne 'https'){
        if($AllowInsecure -and $uri.Scheme -eq 'http'){ Write-Warn "$Name uses HTTP and is allowed only because UpdateProxyCache.Security.AllowInsecureProxyTls=true. Use lab only: $Url" }
        else { Write-Err "$Name must be HTTPS unless lab insecure proxy TLS is explicitly allowed: $Url"; return $false }
    }
    if([string]::IsNullOrWhiteSpace($uri.Host)){ Write-Err "$Name does not contain a host: $Url"; return $false }
    return $true
}
function Test-UpdateProxyCachePolicy { param($Config)
    if(-not($Config.PSObject.Properties.Name -contains 'UpdateProxyCache') -or -not $Config.UpdateProxyCache){ Write-Info 'UpdateProxyCache section missing; endpoint behavior defaults to disabled/direct for backward compatibility.'; return }
    $u=$Config.UpdateProxyCache
    $enabled=[bool](Get-Prop $u 'Enabled' $false)
    $mode=[string](Get-Prop $u 'Mode' 'Direct')
    $allowInsecure=$false
    if($u.PSObject.Properties.Name -contains 'Security' -and $u.Security){ $allowInsecure=[bool](Get-Prop $u.Security 'AllowInsecureProxyTls' $false) }
    if(-not $enabled){ Write-Ok 'UpdateProxyCache.Enabled=false. Existing direct endpoint update behavior is preserved.'; return }
    Write-Info "UpdateProxyCache enabled. Mode=$mode DirectFallback=$(Get-Prop $u 'DirectInternetFallback' $true) RequireProxy=$(Get-Prop $u 'RequireProxyWhenEnabled' $false)."
    if($u.PSObject.Properties.Name -contains 'Security' -and $u.Security){
        if((Get-Prop $u.Security 'ValidateTlsCertificates' $true) -ne $true){ Write-Err 'UpdateProxyCache.Security.ValidateTlsCertificates=false is not allowed for production. The toolkit must not weaken TLS validation.' }
        if($allowInsecure){ Write-Warn 'UpdateProxyCache.Security.AllowInsecureProxyTls=true. This is lab-only; production proxy/cache URLs should use HTTPS.' }
        if((Get-Prop $u.Security 'RequireSignedProxyMetadata' $true) -ne $true){ Write-Warn 'RequireSignedProxyMetadata=false. Keep signed/validated metadata enabled when a traffic-controller is used.' }
    }
    $directFallback=[bool](Get-Prop $u 'DirectInternetFallback' $true)
    $requireProxy=[bool](Get-Prop $u 'RequireProxyWhenEnabled' $false)
    if($requireProxy -and $directFallback){ Write-Warn 'RequireProxyWhenEnabled=true means endpoints will block direct fallback at runtime even if DirectInternetFallback is true.' }
    $proxies=@(Get-Prop $u 'ProxyServers' @())
    $enabledProxies=@()
    $names=@{}
    $idx=0
    foreach($p in $proxies){ $idx++; if(-not $p){ continue }
        $name=[string](Get-Prop $p 'Name' '')
        $url=[string](Get-Prop $p 'Url' '')
        $penabled=[bool](Get-Prop $p 'Enabled' $true)
        if([string]::IsNullOrWhiteSpace($name)){ Write-Err "UpdateProxyCache.ProxyServers[$idx].Name is blank." }
        elseif($names.ContainsKey($name)){ Write-Err "UpdateProxyCache.ProxyServers contains duplicate Name '$name'." }
        else { $names[$name]=$true }
        if($penabled){ $enabledProxies += $p; [void](Test-UpdateProxyUrl -Name "UpdateProxyCache.ProxyServers[$idx].Url" -Url $url -AllowInsecure:$allowInsecure) }
        $hc=[string](Get-Prop $p 'HealthCheckUrl' '')
        if($penabled -and -not [string]::IsNullOrWhiteSpace($hc)){ [void](Test-UpdateProxyUrl -Name "UpdateProxyCache.ProxyServers[$idx].HealthCheckUrl" -Url $hc -AllowInsecure:$allowInsecure) }
        $max=[int](Get-Prop $p 'MaxLoadPercent' 85); if($max -lt 1 -or $max -gt 100){ Write-Err "UpdateProxyCache.ProxyServers[$idx].MaxLoadPercent must be 1-100." }
    }
    $lb=$null
    if($u.PSObject.Properties.Name -contains 'LoadBalancer' -and $u.LoadBalancer){ $lb=$u.LoadBalancer }
    $lbEnabled=$lb -and [bool](Get-Prop $lb 'Enabled' $false)
    if($lbEnabled){
        [void](Test-UpdateProxyUrl -Name 'UpdateProxyCache.LoadBalancer.Url' -Url ([string](Get-Prop $lb 'Url' '')) -AllowInsecure:$allowInsecure)
        $max=[int](Get-Prop $lb 'MaxProxyLoadPercent' 85); if($max -lt 1 -or $max -gt 100){ Write-Err 'UpdateProxyCache.LoadBalancer.MaxProxyLoadPercent must be 1-100.' }
        $fail=[int](Get-Prop $lb 'FailoverAfterSeconds' 15); if($fail -lt 1 -or $fail -gt 300){ Write-Warn 'UpdateProxyCache.LoadBalancer.FailoverAfterSeconds should normally be 1-300 seconds.' }
    }
    if($mode -match 'LoadBalancer' -and -not $lbEnabled){ Write-Warn 'Mode requests load-balancer behavior but LoadBalancer.Enabled=false.' }
    if(($mode -match 'Static|ProxyPreferred|ProxyRequired') -and $enabledProxies.Count -eq 0 -and -not $lbEnabled){ Write-Warn 'Proxy/cache mode is enabled but no enabled static proxy server is configured.' }
    if(-not $lbEnabled -and $enabledProxies.Count -eq 0){
        # The agents refuse direct access when RequireProxyWhenEnabled is set or the mode is a
        # Required one, whatever DirectInternetFallback says, so that is the value that decides
        # whether this configuration can reach anything.
        $effectiveDirectFallback = $directFallback -and -not $requireProxy -and ($mode -notmatch 'required')
        if($effectiveDirectFallback -or $mode -eq 'Direct'){ Write-Warn 'No load-balancer or static proxies are enabled; endpoints will use direct mode.' }
        else { Write-Err 'No proxy path is configured and endpoints cannot fall back to direct internet (DirectInternetFallback=false, RequireProxyWhenEnabled=true, or a Required mode).' }
    }
    if($lb -and (Get-Prop $lb 'AllowCrossSiteFallback' $true) -ne $true){ Write-Info 'Cross-site proxy fallback is disabled by policy.' }
    if($directFallback){ Write-Info 'Direct internet fallback is enabled. Vendor HTTPS flows that cannot be cached may still use direct access.' }
    else { Write-Warn 'Direct internet fallback is disabled. Endpoints will fail safely if no proxy route is available.' }
}

function Test-CsvNoActiveSamples { param([string]$Path, [string]$Name)
    $reachable = Test-PathReachableBounded -Path $Path
    if($null -eq $reachable){ Write-Warn "$Name reachability probe timed out or was skipped: $Path"; return }
    if(-not $reachable){ Write-Warn "$Name not found: $Path"; return }
    $rows=@(Import-Csv -LiteralPath $Path)
    $idx=1
    foreach($r in $rows){ $idx++; $enabled=[string](Get-Prop $r 'Enabled' 'true'); $reason=[string](Get-Prop $r 'Reason' ''); $nameText=($r.PSObject.Properties.Value -join ' ')
        if($enabled.Trim().ToLowerInvariant() -in @('true','1','yes','enabled') -and ($reason -match 'example|sample|disabled' -or $nameText -match 'Example|SomeVendor|Contoso|YourOrg')){ Write-Err "$Name row $idx appears to be an active sample row. Disable or replace it." }
    }
}

function Convert-TimeStringToMinutes { param([string]$Time)
    if([string]::IsNullOrWhiteSpace($Time)){ return $null }
    if($Time -notmatch '^([01]?\d|2[0-3]):([0-5]\d)$'){ return $null }
    return ([int]$Matches[1])*60 + ([int]$Matches[2])
}
function Test-LocalPathForProduction { param([string]$Name,[string]$Value)
    if([string]::IsNullOrWhiteSpace($Value)){ return }
    $expanded=[Environment]::ExpandEnvironmentVariables($Value)
    if($expanded -match '^\\\\'){ Write-Err "$Name must be a local path, not UNC: $Value" }
    if($expanded -match '(^|[\\/])\.\.([\\/]|$)' -or $expanded -match '["'';|&<>`]'){ Write-Err "$Name contains unsafe path characters: $Value" }
}
function Test-AclIdentityIsBroadGroup { param($IdentityReference)
    # Matches on the SID so a localized account name ('Jeder', 'Utilisateurs') is still recognised;
    # the display-name match stays as a fallback for a principal that cannot be translated.
    $sidValue = $null
    try {
        if ($IdentityReference -is [System.Security.Principal.SecurityIdentifier]) { $sidValue = $IdentityReference.Value }
        else { $sidValue = $IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value }
    } catch { }
    if ($sidValue) {
        if (@('S-1-1-0', 'S-1-5-11', 'S-1-5-32-545') -contains $sidValue) { return $true }
        if ($sidValue -match '^S-1-5-21-[\d-]+-513$') { return $true }
    }
    return ([string]$IdentityReference -match 'Authenticated Users|Everyone|Users')
}
function Test-UserPromptQueueAcl { param([string]$Path)
    if(-not(Test-Path -LiteralPath $Path)){ Write-Warn "User prompt RequestQueuePath does not exist yet; install the prompt task/queue before production validation: $Path"; return }
    try{
        $acl=Get-Acl -LiteralPath $Path
        if(-not $acl.AreAccessRulesProtected){ Write-Err "User prompt queue ACL inheritance is enabled. Use the installer to apply dropbox-style ACLs: $Path" }
        # Validate raw access-mask bits instead of FileSystemRights.ToString(): on folders the CreateFiles
        # bit can be displayed as WriteData.
        $allowedDropMask = [int]([System.Security.AccessControl.FileSystemRights]'CreateFiles,AppendData,ReadAttributes,ReadPermissions,Synchronize')
        $dangerMask = [int]([System.Security.AccessControl.FileSystemRights]'ListDirectory,ReadData,ReadExtendedAttributes,WriteExtendedAttributes,ExecuteFile,Traverse,DeleteSubdirectoriesAndFiles,WriteAttributes,Delete,ChangePermissions,TakeOwnership,FullControl')
        foreach($ace in $acl.Access){
            $id=[string]$ace.IdentityReference
            if($ace.AccessControlType -eq 'Allow' -and $id -match '^S-1-' -and @('S-1-5-18','S-1-5-32-544','S-1-3-0') -notcontains $id -and -not (Test-AclIdentityIsBroadGroup $ace.IdentityReference)){
                Write-Warn "User prompt queue ACL has an Allow entry for a principal that cannot be resolved to an account name ($id), so it cannot be checked against the dropbox rules. Remove it or restore the account."
            }
            if($ace.AccessControlType -eq 'Allow' -and (Test-AclIdentityIsBroadGroup $ace.IdentityReference)){
                $mask=[int]$ace.FileSystemRights
                $unexpected = ($mask -band (-bnot $allowedDropMask))
                $dangerous = ($mask -band $dangerMask)
                if($dangerous -ne 0 -or $unexpected -ne 0){
                    Write-Err "User prompt queue ACL grants overly broad rights to ${id}: Rights=$($ace.FileSystemRights); AccessMask=$mask; allowed dropbox mask=$allowedDropMask"
                }
                if($ace.InheritanceFlags -ne [System.Security.AccessControl.InheritanceFlags]::None){
                    Write-Err "User prompt queue ACL for $id must not inherit to created files. InheritanceFlags=$($ace.InheritanceFlags)"
                }
            }
        }
    } catch { Write-Err "Could not inspect user prompt queue ACL: $($_.Exception.Message)" }
}
function Test-UserPromptProductionPolicy { param($Config)
    if(-not($Config.PSObject.Properties.Name -contains 'UserPrompt') -or -not $Config.UserPrompt -or -not (Get-Prop $Config.UserPrompt 'Enabled' $false)){ return }
    $p=$Config.UserPrompt
    $maxSkips=[int](Get-Prop $p 'MaxSkips' 2); if($maxSkips -lt 0){ Write-Err 'UserPrompt.MaxSkips must be >= 0.' }
    $post=[int](Get-Prop $p 'PostponeMinutes' 240); if($post -lt 5 -or $post -gt 1440){ Write-Err 'UserPrompt.PostponeMinutes must be between 5 and 1440 for production.' }
    $maxDef=[int](Get-Prop $p 'MaxDeferralMinutes' 10080); if($maxDef -lt $post){ Write-Err 'UserPrompt.MaxDeferralMinutes must be >= PostponeMinutes.' }; if($maxDef -gt 43200){ Write-Warn 'UserPrompt.MaxDeferralMinutes is greater than 30 days.' }
    $maxAge=[int](Get-Prop $p 'MaxRequestAgeMinutes' 1440); if($maxAge -lt 5 -or $maxAge -gt 10080){ Write-Err 'UserPrompt.MaxRequestAgeMinutes must be between 5 minutes and 7 days for production.' }
    if(Get-Prop $p 'RestartAfterMaxSkips' $false){
        $rcs=[int](Get-Prop $p 'RestartCountdownSeconds' 900); if($rcs -lt 300 -or $rcs -gt 3600){ Write-Err 'UserPrompt.RestartCountdownSeconds must be between 300 and 3600 when RestartAfterMaxSkips is on.' }
        $rbs=[string](Get-Prop $p 'RestartBusinessHoursStart' '08:00'); $rbe=[string](Get-Prop $p 'RestartBusinessHoursEnd' '18:00')
        foreach($rb in @(@('RestartBusinessHoursStart',$rbs),@('RestartBusinessHoursEnd',$rbe))){ if($rb[1] -notmatch '^([01]?\d|2[0-3]):[0-5]\d$'){ Write-Err "UserPrompt.$($rb[0]) must be an HH:mm time." } }
        if($rbs -eq $rbe){ Write-Warn 'UserPrompt.RestartBusinessHoursStart equals RestartBusinessHoursEnd, which means always business hours: no restart will ever happen.' }
    }
    $maxReq=[int](Get-Prop $p 'MaxRequestsPerRun' 20); if($maxReq -lt 1 -or $maxReq -gt 100){ Write-Err 'UserPrompt.MaxRequestsPerRun must be between 1 and 100.' }
    $procInterval=[int](Get-Prop $p 'RequestProcessorIntervalMinutes' 15); if($procInterval -lt 1 -or $procInterval -gt 60){ Write-Err 'UserPrompt.RequestProcessorIntervalMinutes must be between 1 and 60 for production prompt reliability.' }
    foreach($pair in @(@('PromptTaskName',[string](Get-Prop $p 'PromptTaskName' '')),@('PromptTaskPath',[string](Get-Prop $p 'PromptTaskPath' '')),@('UpdaterTaskName',[string](Get-Prop $p 'UpdaterTaskName' '')),@('UpdaterTaskPath',[string](Get-Prop $p 'UpdaterTaskPath' '')),@('RequestProcessorTaskName',[string](Get-Prop $p 'RequestProcessorTaskName' '')),@('RequestProcessorTaskPath',[string](Get-Prop $p 'RequestProcessorTaskPath' '')))) { if([string]::IsNullOrWhiteSpace($pair[1])){ Write-Err "UserPrompt.$($pair[0]) must not be blank." } }
    $promptMin=Convert-TimeStringToMinutes ([string](Get-Prop $p 'PromptDailyTime' ''))
    $procMin=Convert-TimeStringToMinutes ([string](Get-Prop $p 'RequestProcessorDailyTime' ''))
    $updMin=Convert-TimeStringToMinutes ([string](Get-Prop $Config.ScheduledTask 'DailyTime' ''))
    if($null -eq $promptMin){ Write-Err 'UserPrompt.PromptDailyTime is invalid or blank.' }
    if($null -eq $procMin){ Write-Err 'UserPrompt.RequestProcessorDailyTime is invalid or blank.' }
    if($null -eq $updMin){ Write-Err 'ScheduledTask.DailyTime is invalid or blank.' }
    if($null -ne $promptMin -and $null -ne $procMin -and $null -ne $updMin){ if(-not ($promptMin -lt $procMin -and $procMin -lt $updMin)){ Write-Err 'Production user-prompt timing must be PromptDailyTime < RequestProcessorDailyTime < ScheduledTask.DailyTime.' } }
    $promptAtLogon = [bool](Get-Prop $p 'PromptAtLogon' $false) -or (([string](Get-Prop $p 'PromptTrigger' '')).Trim().ToLowerInvariant() -eq 'atlogon')
    $processorAtLogon = [bool](Get-Prop $p 'RequestProcessorAtLogon' $false)
    if($promptAtLogon -and -not $processorAtLogon -and $procInterval -gt 15){ Write-Err 'At-logon prompting requires UserPrompt.RequestProcessorAtLogon=true or RequestProcessorIntervalMinutes <= 15.' }
    $localRoot=[string](Get-Prop $Config 'LocalRoot' '')
    $queue=[string](Get-Prop $p 'RequestQueuePath' '')
    if([string]::IsNullOrWhiteSpace($queue)){ $queue=Join-Path $localRoot 'UserPromptRequests' }
    Test-LocalPathForProduction -Name 'UserPrompt.RequestQueuePath' -Value $queue
    Test-UserPromptQueueAcl -Path ([Environment]::ExpandEnvironmentVariables($queue))
    $runAs=[string](Get-Prop $Config.ScheduledTask 'RunAsAccount' '')
    if($runAs -and $runAs -notmatch '^(SYSTEM|NT AUTHORITY\\SYSTEM|LOCAL SYSTEM)$' -and $runAs -notmatch 'Administrators'){
        Write-Warn "Ensure the updater/request-processor account '$runAs' can read and delete files from the prompt request queue. The default queue ACL grants SYSTEM and Administrators full control."
    }
    if($p.PSObject.Properties.Name -contains 'StatePath'){ Write-Warn 'UserPrompt.StatePath is deprecated/ignored. Remove it from production config.' }
}



function Test-PackageLayoutsPolicy { param($Config)
    if (-not ($Config.PSObject.Properties.Name -contains 'WindowsAppUpdates') -or -not $Config.WindowsAppUpdates) { return }
    $wau = $Config.WindowsAppUpdates
    $layouts = @(Get-Prop $wau 'PackageLayouts' @())
    $seen = @{}
    $idx = 0
    foreach ($row in $layouts) {
        $idx++
        $id = [string](Get-Prop $row 'PackageId' '')
        $name = [string](Get-Prop $row 'Layout' '')
        $major = 0
        if ([string]::IsNullOrWhiteSpace($id)) { Write-Err "WindowsAppUpdates.PackageLayouts[$idx] has no PackageId; the server drops the row."; continue }
        if ($name -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$') { Write-Err "WindowsAppUpdates.PackageLayouts[$idx] ('$id') Layout '$name' is not a valid layout name (letters, digits, '.', '_', '-'; at most 64 characters); the server drops the row." }
        if (-not [int]::TryParse([string](Get-Prop $row 'VsMajorVersion' ''), [ref]$major) -or $major -lt 15 -or $major -gt 99) { Write-Err "WindowsAppUpdates.PackageLayouts[$idx] ('$id') VsMajorVersion must be a whole number from 15 to 99; the server drops the row." }
        if ($seen.ContainsKey($id.ToLowerInvariant())) { Write-Warn "WindowsAppUpdates.PackageLayouts lists '$id' more than once; only the first row is delivered." }
        $seen[$id.ToLowerInvariant()] = $true
    }
    if ($layouts.Count -gt 20) { Write-Warn 'WindowsAppUpdates.PackageLayouts has more than 20 rows; only the first 20 are delivered.' }
    $timeout = [int](Get-Prop $wau 'LayoutInstallTimeoutSeconds' 7200)
    if ($timeout -lt 600 -or $timeout -gt 14400) { Write-Warn 'WindowsAppUpdates.LayoutInstallTimeoutSeconds is clamped to 600-14400 seconds.' }
    if ($layouts.Count -gt 0 -and -not [bool](Get-Prop (Get-Prop $Config 'UpdateProxyCache' $null) 'Enabled' $false)) { Write-Warn 'WindowsAppUpdates.PackageLayouts is set but UpdateProxyCache.Enabled=false. A layout is only ever served by a proxy/cache node with ServeLayouts=true; endpoints never fetch a layout from Microsoft, so these packages will be skipped.' }
}

function Test-ServiceChecksPolicy { param($Config)
    if (-not ($Config.PSObject.Properties.Name -contains 'ServiceChecks') -or -not $Config.ServiceChecks) { return }
    $svc = $Config.ServiceChecks
    $enabled = [bool](Get-Prop $svc 'Enabled' $false)
    $checks = @(Get-Prop $svc 'Checks' @())
    $allowed = @('running','present','any','reportonly')
    if ($enabled -and $checks.Count -eq 0) { Write-Warn 'ServiceChecks.Enabled=true but ServiceChecks.Checks is empty. Add at least one enabled service check or disable ServiceChecks.' }
    $idx = 0
    foreach ($check in $checks) {
        $idx++
        if (-not $check) { continue }
        $checkEnabled = [bool](Get-Prop $check 'Enabled' $true)
        if (-not $checkEnabled) { continue }
        $name = [string](Get-Prop $check 'Name' '')
        $win = [string](Get-Prop $check 'WindowsServiceName' '')
        $linux = [string](Get-Prop $check 'LinuxServiceName' '')
        $mac = [string](Get-Prop $check 'MacOsServiceName' '')
        if ([string]::IsNullOrWhiteSpace($mac)) { $mac = [string](Get-Prop $check 'MacOSServiceName' '') }
        if ([string]::IsNullOrWhiteSpace($win) -and [string]::IsNullOrWhiteSpace($linux) -and [string]::IsNullOrWhiteSpace($mac)) {
            if ([string]::IsNullOrWhiteSpace($name)) {
                Write-Warn "ServiceChecks.Checks[$idx] is enabled but has no Name or platform-specific service identifier."
            } else {
                Write-Warn "ServiceChecks.Checks[$idx] ('$name') is enabled but only the friendly Name is populated. Add WindowsServiceName, LinuxServiceName, or MacOsServiceName to avoid false failures."
            }
        }
        $expected = ([string](Get-Prop $check 'ExpectedStatus' 'Running')).Trim()
        if ([string]::IsNullOrWhiteSpace($expected)) { $expected = 'Running' }
        if ($expected.ToLowerInvariant() -notin $allowed) {
            Write-Warn "ServiceChecks.Checks[$idx] has unsupported ExpectedStatus '$expected'. Use Running, Present, Any, or ReportOnly."
        }
    }
}

function Test-WebAppProductionPolicy { param($Config)
    if(-not($Config.PSObject.Properties.Name -contains 'WebServer') -or -not $Config.WebServer -or -not (Get-Prop $Config.WebServer 'Enabled' $false)){ return }
    $web=$Config.WebServer
    $dash=if($Config.PSObject.Properties.Name -contains 'Dashboard'){ $Config.Dashboard } else { [pscustomobject]@{} }
    $bind=[string](Get-Prop $web 'BindAddress' '127.0.0.1')
    $configPort=[int](Get-Prop $web 'ConfiguratorPort' 4431)
    if($configPort -lt 1 -or $configPort -gt 65535){ Write-Err 'WebServer.ConfiguratorPort must be between 1 and 65535.' }
    if($ProductionGate -and $bind -notin @('127.0.0.1','localhost','::1')){ Write-Warn "WebServer.BindAddress is '$bind'. For production pilots, bind to localhost and publish through an authenticated TLS reverse proxy." }
    foreach($pair in @(@('WebServer.ConfigPath',[string](Get-Prop $web 'ConfigPath' '')),@('WebServer.DataDir',[string](Get-Prop $web 'DataDir' '')),@('WebServer.LogDir',[string](Get-Prop $web 'LogDir' '')),@('WebServer.AssetDir',[string](Get-Prop $web 'AssetDir' '')),@('Dashboard.ReportOutputDir',[string](Get-Prop $dash 'ReportOutputDir' '')))){
        if([string]::IsNullOrWhiteSpace($pair[1])){ Write-Err "$($pair[0]) must not be blank when WebServer.Enabled=true." }
        Test-LocalPathForProduction -Name $pair[0] -Value $pair[1]
    }
    if($web.PSObject.Properties.Name -contains 'TlsEnabled' -and [bool]$web.TlsEnabled){
        if([string]::IsNullOrWhiteSpace([string](Get-Prop $web 'TlsCertFile' '')) -or [string]::IsNullOrWhiteSpace([string](Get-Prop $web 'TlsKeyFile' ''))){ Write-Err 'WebServer.TlsEnabled=true requires TlsCertFile and TlsKeyFile, unless TLS is terminated by a reverse proxy.' }
    }
    if([bool](Get-Prop $web 'TrustProxyHeaders' $false) -and -not (Get-Prop $web 'TrustedProxySubnets' @())){ Write-Err 'WebServer.TrustProxyHeaders=true requires TrustedProxySubnets to prevent spoofed X-Forwarded-* headers.' }
    if($dash -and (Get-Prop $dash 'Enabled' $false)){
        $dirs=@(Get-Prop $dash 'EndpointStatusDirs' @())
        if($dirs.Count -eq 0){ Write-Err 'Dashboard.EndpointStatusDirs must contain at least one local status directory.' }
        foreach($d in $dirs){ Test-LocalPathForProduction -Name 'Dashboard.EndpointStatusDirs' -Value ([string]$d) }
        if([int](Get-Prop $dash 'MaxRecords' 5000) -lt 1){ Write-Err 'Dashboard.MaxRecords must be greater than zero.' }
    }
    if($Config.PSObject.Properties.Name -contains 'Branding' -and $Config.Branding){
        $maxLogo=[int](Get-Prop $Config.Branding 'MaxLogoBytes' 262144)
        if($maxLogo -lt 1024 -or $maxLogo -gt 1048576){ Write-Warn 'Branding.MaxLogoBytes should normally be between 1 KB and 1 MB.' }
        $logoPath=[string](Get-Prop $Config.Branding 'LogoPath' '')
        if($logoPath){ Test-LocalPathForProduction -Name 'Branding.LogoPath' -Value $logoPath }
    }

    if($Config.PSObject.Properties.Name -contains 'Authentication' -and $Config.Authentication){
        $auth=$Config.Authentication
        $authEnabled=[bool](Get-Prop $auth 'Enabled' $false)
        if($authEnabled){
            $localEnabled=($Config.PSObject.Properties.Name -contains 'LocalAccounts' -and [bool](Get-Prop $Config.LocalAccounts 'Enabled' $false))
            $ldapEnabled=($Config.PSObject.Properties.Name -contains 'Ldap' -and [bool](Get-Prop $Config.Ldap 'Enabled' $false))
            $ssoEnabled=($Config.PSObject.Properties.Name -contains 'Sso' -and [bool](Get-Prop $Config.Sso 'Enabled' $false))
            if(-not ($localEnabled -or $ldapEnabled -or $ssoEnabled)){ Write-Err 'Authentication.Enabled=true but no login provider is enabled.' }
            if([string]::IsNullOrWhiteSpace([string](Get-Prop $auth 'SessionSecretFile' ''))){ Write-Err 'Authentication.SessionSecretFile must not be blank.' }
            if([int](Get-Prop $auth 'SessionHours' 8) -lt 1){ Write-Err 'Authentication.SessionHours must be at least 1.' }
        } elseif($ProductionGate -and $bind -notin @('127.0.0.1','localhost','::1')){
            Write-Err 'Authentication is disabled while WebServer.BindAddress is not localhost. Enable authentication or keep the web app local behind an authenticated reverse proxy.'
        }
    }
    if($Config.PSObject.Properties.Name -contains 'Ldap' -and [bool](Get-Prop $Config.Ldap 'Enabled' $false)){
        if([string]::IsNullOrWhiteSpace([string](Get-Prop $Config.Ldap 'ServerUri' ''))){ Write-Err 'Ldap.ServerUri must not be blank when LDAP is enabled.' }
        if([string]::IsNullOrWhiteSpace([string](Get-Prop $Config.Ldap 'BaseDN' ''))){ Write-Err 'Ldap.BaseDN must not be blank when LDAP is enabled.' }
        $uri=[string](Get-Prop $Config.Ldap 'ServerUri' '')
        if($uri -notmatch '^ldaps://' -and -not [bool](Get-Prop $Config.Ldap 'UseStartTLS' $false)){ Write-Warn 'LDAP is enabled without LDAPS or StartTLS. Do not send credentials over cleartext LDAP.' }
    }
    if($Config.PSObject.Properties.Name -contains 'Sso' -and [bool](Get-Prop $Config.Sso 'Enabled' $false)){
        foreach($name in @('ClientId','AuthorizationEndpoint','TokenEndpoint','UserInfoEndpoint')){ if([string]::IsNullOrWhiteSpace([string](Get-Prop $Config.Sso $name ''))){ Write-Err "Sso.$name must not be blank when SSO is enabled." } }
    }
    if($Config.PSObject.Properties.Name -contains 'Dependencies' -and [bool](Get-Prop $Config.Dependencies 'AllowWebUpdate' $false)){
        Write-Warn 'Dependencies.AllowWebUpdate=true allows web admins to queue OS package-manager dependency updates through the root-owned Linux broker. Confirm the broker enablement file and systemd path unit are intentionally deployed.'
    }
}

$Script:ToolkitRoot = Resolve-ToolkitRoot
if ([string]::IsNullOrWhiteSpace($ManifestPath)) { $ManifestPath = Join-Path $Script:ToolkitRoot 'EndpointOps.manifest.json' }
# A manifest or config that fails to load is reported and exits 2.
$manifest = $null
$config = $null
try {
    $manifest = Load-ManifestOrDefault -Path $ManifestPath
    if ([string]::IsNullOrWhiteSpace($ConfigPath)) { $ConfigPath = Join-Path $Script:ToolkitRoot (Get-ManifestFileName -Manifest $manifest -Name 'ConfigFile' -Default 'EndpointOps.config.json') }
    if (-not (Test-Path -LiteralPath $ConfigPath)) { throw "Config not found: $ConfigPath" }
    $config = Read-JsonFile -Path $ConfigPath
} catch {
    Write-Err "Cannot validate: $($_.Exception.Message)"
    exit 2
}

Write-Host "Validating: $ConfigPath" -ForegroundColor Cyan
Write-Host "Manifest: $ManifestPath" -ForegroundColor Cyan
if($ProductionGate){ Write-Host 'ProductionGate mode enabled: warnings/errors can fail this validation.' -ForegroundColor Cyan }

Test-PathSetting -Name 'LocalRoot' -Value ([string]$config.LocalRoot) -MustExist:$false
Test-PathSetting -Name 'NetworkRoot' -Value ([string]$config.NetworkRoot) -MustExist:$ProductionGate
Test-PathSetting -Name 'SupportShare' -Value ([string]$config.SupportShare) -MustExist:$ProductionGate
Test-PathSetting -Name 'ConfigShare' -Value ([string]$config.ConfigShare) -MustExist:$ProductionGate
Test-PathSetting -Name 'LogShare' -Value ([string]$config.LogShare) -MustExist:$ProductionGate

$exclusionList = [string](Get-Prop $config 'ExclusionList' 'Exclusions.csv')
$uninstallList = [string](Get-Prop $config 'UninstallList' 'UninstallList.csv')
$requiredFilesManifest = [string](Get-Prop $config 'RequiredFilesManifest' 'RequiredFiles.json')
$complianceList = [string](Get-Prop $config.Compliance 'SoftwareList' 'ComplianceSoftware.csv')
if ($config.PSObject.Properties.Name -contains 'FileNames' -and $config.FileNames) {
    $exclusionList = [string](Get-Prop $config.FileNames 'ExclusionList' $exclusionList)
    $uninstallList = [string](Get-Prop $config.FileNames 'UninstallList' $uninstallList)
    $requiredFilesManifest = [string](Get-Prop $config.FileNames 'RequiredFilesManifest' $requiredFilesManifest)
    $complianceList = [string](Get-Prop $config.FileNames 'ComplianceList' $complianceList)
}
$configuredFilePaths = @{}
foreach ($file in @($exclusionList, $uninstallList, $requiredFilesManifest, $complianceList)) {
    if ([string]::IsNullOrWhiteSpace([string]$file)) { continue }
    $candidate = Resolve-ConfigFilePath -ConfigShare ([string]$config.ConfigShare) -FileName ([string]$file)
    if (-not $candidate) { continue }
    $configuredFilePaths[[string]$file] = $candidate
    Write-PathReachability -Name 'Config file' -Path $candidate -MustExist:$ProductionGate
}


foreach ($toolFile in @('ConfiguratorHtml','ConfiguratorScript','UpdaterScript','ConfigFile','ConfigTemplateFile','ScheduledTaskInstallerScript','ValidatorScript','UserPromptScript','RequestProcessorTaskInstallerScript','TrayCompanionScript','TrayCompanionTaskInstallerScript')) {
    $name = Get-ManifestFileName -Manifest $manifest -Name $toolFile -Default ''
    if ([string]::IsNullOrWhiteSpace($name)) { continue }
    $candidate = Join-Path $Script:ToolkitRoot $name
    if (Test-Path -LiteralPath $candidate) { Write-Ok "Toolkit file reachable: $candidate" } else { Write-Warn "Toolkit file not reachable: $candidate" }
}

Resolve-ConfiguredWingetPathForValidation -Config $config

# Operational safety checks
if((Get-Prop $config.Uninstall 'Enabled' $false) -eq $true){ Write-Warn 'Uninstall processing is enabled. Confirm all uninstall rows are approved.' }
if((Get-Prop $config.Compliance 'InstallMissingSoftware' $false) -eq $true){ Write-Warn 'Compliance.InstallMissingSoftware is enabled. Confirm all remediation installers/scripts are signed and silent.' }
if((Get-Prop $config.PowerShell 'ExecutionPolicyBypass' $false) -eq $true){ Write-Warn 'PowerShell.ExecutionPolicyBypass is enabled. Prefer signed scripts and a normal execution policy for production.' }
if((Get-Prop $config.Logging 'CentralLogMode' 'Timestamped').ToString().ToLowerInvariant() -eq 'overwrite'){ Write-Warn 'Logging.CentralLogMode=Overwrite. Timestamped is safer for auditability.' }
if((Get-Prop $config.RequiredFilesSync 'RequireSha256' $false) -ne $true){ Write-Warn 'RequiredFilesSync.RequireSha256 is false. Hashes are strongly recommended for production support files.' }

# Shared by the flat UpdateOptions block and each UpdateOptionsRules[].options block.
function Test-UpdateOptionsBlock { param($Options, [string]$Label)
    if ((Get-Prop $Options 'Enabled' $true) -eq $false) { Write-Warn "$Label.Enabled is false. WinGet, Windows Update, and Microsoft Update patch phases controlled by this block will be skipped." }
    $wuMode = [string](Get-Prop $Options 'WindowsUpdateMode' 'ScanOnly')
    $muMode = [string](Get-Prop $Options 'OtherMicrosoftSoftwareMode' 'ScanOnly')
    if ((Get-Prop $Options 'PatchWindowsUpdate' $false) -eq $true -and $wuMode -eq 'Disabled') { Write-Warn "$Label.PatchWindowsUpdate is enabled but WindowsUpdateMode is Disabled." }
    if ((Get-Prop $Options 'PatchOtherMicrosoftSoftware' $false) -eq $true -and $muMode -eq 'Disabled') { Write-Warn "$Label.PatchOtherMicrosoftSoftware is enabled but OtherMicrosoftSoftwareMode is Disabled." }
    if ((Get-Prop $Options 'OnlyApplyNMinusOne' $false) -eq $true) {
        if ((Get-Prop $Options 'PatchWinGetApplications' $true) -ne $true) { Write-Warn "$Label.OnlyApplyNMinusOne has no effect while PatchWinGetApplications is disabled." }
        Write-Warn "N-1 applies only to third-party WinGet application updates ($Label). Microsoft package IDs, Windows Update, and Microsoft Update patch to latest available."
    }
    if ([int](Get-Prop $Options 'MinimumPatchAgeDays' 0) -gt 0) { Write-Warn "$Label.MinimumPatchAgeDays is retained for legacy compatibility and is ignored by Windows/Microsoft Update phases." }
    if ((Get-Prop $Options 'IncludeDrivers' $false) -eq $true) { Write-Warn "$Label.IncludeDrivers is enabled. Driver patching should be pilot-tested before production." }
    if ((Get-Prop $Options 'IncludeFirmware' $false) -eq $true) {
        Write-Warn "$Label.IncludeFirmware is enabled. OEM UEFI/BIOS firmware ships through Windows Update as a driver package, so this allows unattended firmware flashing. A failed flash can leave hardware unbootable, and this patch phase does not suspend BitLocker, confirm AC power or stage the rollout. Pilot on a single machine you can physically recover."
        if ((Get-Prop $Options 'IncludeDrivers' $false) -ne $true) { Write-Warn "$Label.IncludeFirmware is enabled but IncludeDrivers is disabled, so no firmware can be offered anyway: firmware arrives as a driver-type update and is excluded with the drivers. IncludeFirmware has no effect on its own." }
    }
}

if ($config.PSObject.Properties.Name -contains 'UpdateOptions' -and $config.UpdateOptions) {
    Test-UpdateOptionsBlock -Options $config.UpdateOptions -Label 'UpdateOptions'
}

# UpdateOptionsRules is optional; a config without it skips these checks.
if ($config.PSObject.Properties.Name -contains 'UpdateOptionsRules' -and $config.UpdateOptionsRules) {
    $rules = @($config.UpdateOptionsRules)
    $seenScopes = @{}
    for ($i = 0; $i -lt $rules.Count; $i++) {
        $rule = $rules[$i]
        $label = "UpdateOptionsRules[$i]"
        $scopeType = [string](Get-Prop $rule 'scope_type' '')
        $scopeValue = [string](Get-Prop $rule 'scope_value' '')
        if ($scopeType -notin @('agent', 'group', 'tag', '*')) { Write-Warn "$label.scope_type '$scopeType' is not one of agent/group/tag/*. This rule will never match any endpoint." }
        elseif ($scopeType -ne '*' -and [string]::IsNullOrWhiteSpace($scopeValue)) { Write-Warn "$label has scope_type '$scopeType' but no scope_value set. This rule will never match any endpoint." }
        if ($scopeType -and $scopeType -ne '*' -and $scopeValue) {
            $scopeKey = "$scopeType|$scopeValue"
            if ($seenScopes.ContainsKey($scopeKey)) { Write-Warn "$label and $($seenScopes[$scopeKey]) both target $scopeType '$scopeValue'. The server resolves one rule per endpoint (most specific scope, then earliest in the list) -- the later rule is silently unused for any endpoint matching both. Narrow one rule's scope or remove the duplicate." }
            else { $seenScopes[$scopeKey] = $label }
        }
        if ($rule.PSObject.Properties.Name -contains 'options' -and $rule.options) { Test-UpdateOptionsBlock -Options $rule.options -Label "$label.options" }
    }
}

function Test-BitLockerEscrowPolicy { param($Config)
    if ($null -eq $Config.BitLockerEscrow) { return }
    $enabled = (Get-Prop $Config.BitLockerEscrow 'Enabled' $false) -eq $true
    $keyFile = [string](Get-Prop $Config.BitLockerEscrow 'PublicKeyFile' '')
    if (-not $enabled) {
        if ($keyFile) { Write-Warn 'BitLockerEscrow.PublicKeyFile is set but BitLockerEscrow.Enabled is false, so no recovery keys are being escrowed.' }
        return
    }
    if (-not $keyFile) {
        Write-Err 'BitLockerEscrow.Enabled is true but PublicKeyFile is blank. Escrow will stay disabled on every endpoint: an endpoint must never collect a recovery key it cannot seal, and there is deliberately no weaker fallback.'
        return
    }
    if (-not (Test-Path -LiteralPath $keyFile)) {
        Write-Err "BitLockerEscrow.PublicKeyFile '$keyFile' does not exist. Escrow will stay disabled on every endpoint."
    }
    Write-Warn 'BitLockerEscrow is enabled. Confirm the escrow private key is held offline as well, and that you can decrypt an escrowed key without this server -- the disaster that makes you need a recovery key is the one most likely to take the Core with it.'
}

function Test-EppInventoryPolicy { param($Config)
    if (-not ($Config.PSObject.Properties.Name -contains 'EppInventory') -or $null -eq $Config.EppInventory) { return }
    $enabled = Get-Prop $Config.EppInventory 'Enabled' $true
    if ($enabled -isnot [bool]) { Write-Err 'EppInventory.Enabled must be true or false; any other value is read as the default (true) by the Enterprise agents.'; return }
    if (-not $enabled) { Write-Warn 'EppInventory.Enabled is false. The Enterprise agents collect and report no security-product data, so Core shows protection as not reported for these endpoints. Standard agents ignore this setting and always report it.' }
}

function Test-EnterpriseAgentUpdatePolicy { param($Config)
    if (-not ($Config.PSObject.Properties.Name -contains 'EnterpriseAgentUpdate') -or $null -eq $Config.EnterpriseAgentUpdate) { return }
    $block = $Config.EnterpriseAgentUpdate
    $enabled = Get-Prop $block 'Enabled' $false
    if ($enabled -isnot [bool]) { Write-Err 'EnterpriseAgentUpdate.Enabled must be true or false; any other value is read as the default (false) by EndpointOps.ps1.'; return }
    $age = Get-Prop $block 'MaxManifestAgeDays' 0
    if (($age -isnot [int] -and $age -isnot [long]) -or $age -lt 0 -or $age -gt 3650) { Write-Err 'EnterpriseAgentUpdate.MaxManifestAgeDays must be a whole number from 0 to 3650.' }
    if (-not $enabled) { return }
    $source = [string](Get-Prop $block 'SourceDir' '')
    if ([string]::IsNullOrWhiteSpace($source)) { Write-Err 'EnterpriseAgentUpdate.Enabled is true but SourceDir is empty. The agent has nowhere to look, so no update will ever be applied.'; return }
    if (-not [System.IO.Path]::IsPathRooted($source)) { Write-Err "EnterpriseAgentUpdate.SourceDir must be an absolute path (a drive path or a UNC share). Value=$source"; return }
    if (Test-Placeholder $source) { Write-Warn "EnterpriseAgentUpdate.SourceDir still looks like a placeholder: $source" }
    Write-Warn 'EnterpriseAgentUpdate is enabled. Each endpoint also needs TrustedUpdateSigningKeyIds and a public certificate (TrustedUpdateSigningCertificates or TrustedUpdateSigningCertificateFiles) in its local-security-policy.json; without them every update is refused and logged. The pins are never read from the share.'
}

function Test-HardwareInventoryPolicy { param($Config)
    if ($null -eq $Config.HardwareInventory) { return }
    if ((Get-Prop $Config.HardwareInventory 'Enabled' $false) -ne $true) {
        if ((Get-Prop $Config.HardwareInventory 'IncludeIdentifiers' $true) -ne $true) { Write-Warn 'HardwareInventory.IncludeIdentifiers is disabled but HardwareInventory.Enabled is false, so the setting has no effect.' }
        return
    }
    $maxItems = [int](Get-Prop $Config.HardwareInventory 'MaxItems' 64)
    if ($maxItems -le 0) { Write-Warn 'HardwareInventory is enabled but MaxItems is zero or blank. Set a practical cap such as 64; the server clamps to 1-512.' }
    if ($maxItems -gt 512) { Write-Warn "HardwareInventory.MaxItems is $maxItems. The server clamps this to 512 per list (memory modules, disks)." }
    $resend = [int](Get-Prop $Config.HardwareInventory 'CollectEveryNCheckIns' 24)
    if ($resend -le 0) { Write-Warn 'HardwareInventory.CollectEveryNCheckIns is zero or blank; the default of 24 will be used. Hardware is always re-sent as soon as it changes, so this only controls the unchanged-refresh interval.' }
    if ($resend -eq 1) { Write-Warn 'HardwareInventory.CollectEveryNCheckIns is 1, so the full hardware block is sent on every check-in even when nothing changed. A change is detected and sent immediately regardless, so a higher value costs no detection latency.' }
    if ((Get-Prop $Config.HardwareInventory 'IncludeIdentifiers' $true) -eq $true) {
        Write-Warn 'HardwareInventory.IncludeIdentifiers is enabled, so serial numbers, asset tags and the SMBIOS UUID are collected. These identify a device more strongly than an installed-software list and may tie it to a person via an asset register. See DATA-COLLECTED.md before enabling in a regulated environment.'
    }
}



Test-UpdateProxyCachePolicy -Config $config

if ($config.PSObject.Properties.Name -contains 'TrayCompanion' -and $config.TrayCompanion) {
    if ((Get-Prop $config.TrayCompanion 'Enabled' $false) -eq $true) {
        Write-Info 'TrayCompanion is enabled. Confirm the tray task is deployed in the logged-in user context and runs least-privilege.'
        if ((Get-Prop $config.TrayCompanion 'AllowManualUpdate' $false) -eq $true) {
            Write-Warn 'TrayCompanion.AllowManualUpdate is enabled. Manual requests must remain queue-only and validated by the elevated request processor.'
        }
        if ((Get-Prop $config.TrayCompanion 'RequireConfirmation' $true) -ne $true) { Write-Warn 'TrayCompanion.RequireConfirmation is false. Users can queue updates without an extra prompt.' }
        $minManual = [int](Get-Prop $config.TrayCompanion 'MinimumMinutesBetweenManualRuns' 60)
        if ($minManual -lt 15) { Write-Warn 'TrayCompanion.MinimumMinutesBetweenManualRuns is low. Use throttling to prevent repeated manual runs.' }
        if ((Get-Prop $config.PowerShell 'ExecutionPolicyBypass' $false) -eq $true) { Write-Warn 'PowerShell.ExecutionPolicyBypass also affects tray launch examples. Prefer signed scripts.' }
    }
}


if ($config.PSObject.Properties.Name -contains 'LogForwarding' -and $config.LogForwarding) {
    $lf=$config.LogForwarding
    if ((Get-Prop $lf 'Enabled' $false) -eq $true) {
        if (-not ($lf.PSObject.Properties.Name -contains 'Wazuh') -or -not $lf.Wazuh) { Write-Warn 'LogForwarding.Enabled=true but LogForwarding.Wazuh is missing.' }
        else {
            $w=$lf.Wazuh
            if ((Get-Prop $w 'Enabled' $false) -eq $true) {
                if ([string]::IsNullOrWhiteSpace([string](Get-Prop $w 'EndpointUrl' ''))) { Write-Err 'LogForwarding.Wazuh.Enabled=true but EndpointUrl is blank.' }
                if ([string]::IsNullOrWhiteSpace([string](Get-Prop $w 'ApiTokenFile' ''))) { Write-Warn 'LogForwarding.Wazuh.ApiTokenFile is blank. Use a server-side token file, not a token pasted into config.' }
                if ((Get-Prop $w 'VerifyTls' $true) -ne $true) { Write-Warn 'LogForwarding.Wazuh.VerifyTls=false. Use only for lab/self-signed testing.' }
            }
        }
    }
}

Test-ServiceChecksPolicy -Config $config
Test-PackageLayoutsPolicy -Config $config
Test-HardwareInventoryPolicy -Config $config
Test-EppInventoryPolicy -Config $config
Test-EnterpriseAgentUpdatePolicy -Config $config
Test-BitLockerEscrowPolicy -Config $config

$liveFiles = @(
    @{Path=(Resolve-ConfigFilePath -ConfigShare ([string]$config.ConfigShare) -FileName $exclusionList); Name='Exclusions.csv'},
    @{Path=(Resolve-ConfigFilePath -ConfigShare ([string]$config.ConfigShare) -FileName $uninstallList); Name='UninstallList.csv'},
    @{Path=(Resolve-ConfigFilePath -ConfigShare ([string]$config.ConfigShare) -FileName $complianceList); Name='ComplianceSoftware.csv'}
)
foreach($lf in $liveFiles){ if($lf.Path){ Test-CsvNoActiveSamples -Path $lf.Path -Name $lf.Name } }
$requiredManifestPath = Resolve-ConfigFilePath -ConfigShare ([string]$config.ConfigShare) -FileName $requiredFilesManifest
if($ProductionGate -and $requiredManifestPath){ Test-RequiredFilesManifestForProduction -Path $requiredManifestPath }

if($ProductionGate){ Test-UserPromptProductionPolicy -Config $config; Test-WebAppProductionPolicy -Config $config }

# Linux beta production gate checks
if($config.PSObject.Properties.Name -contains 'Linux' -and $config.Linux -and (Get-Prop $config.Linux 'Enabled' $false)){
    Write-Info 'Linux section is enabled.'
    if($ProductionGate){
        $linuxVersion = [string](Get-Prop $config.Linux 'Version' '')
        $isBetaChannel = $false
        if($linuxVersion -match '^(?:v)?\d+\.\d{2}\.\d{2}\.(?<channel>[01])\.\d+$'){
            $isBetaChannel = ($Matches['channel'] -eq '0')
        } elseif($linuxVersion){
            Write-Warn "Linux version '$linuxVersion' does not match expected format v[major version].[yy].[mm].[0/1].[iteration]."
        }
        if($isBetaChannel){ Write-Warn 'Linux package is marked beta (fourth version segment is 0). Do not deploy broadly without pilot sign-off.' }
    }
    $linuxMode=[string](Get-Prop $config.Linux.PackageUpdates 'Mode' 'CheckOnly')
    if($linuxMode -ne 'CheckOnly'){ Write-Warn "Linux update mode is $linuxMode. Confirm maintenance windows and reboot policy before production." }
    if((Get-Prop $config.Linux.PackageUpdates 'AllowKernelUpdates' $false) -eq $true){ Write-Warn 'Linux kernel updates are allowed. Confirm reboot and kernel compatibility policy.' }
    $linuxSvc = Get-Prop $config.Linux 'ServiceChecks' $null
    if($linuxSvc -and (Get-Prop $linuxSvc 'Enabled' $false) -eq $true){
        $linuxSvcNamed = @(@(Get-Prop $linuxSvc 'Checks' @()) | Where-Object { $_ -and (Get-Prop $_ 'Enabled' $true) -ne $false -and ([string](Get-Prop $_ 'LinuxServiceName' '') -or [string](Get-Prop $_ 'SystemdUnit' '')) })
        if($linuxSvcNamed.Count -eq 0){ Write-Warn 'Linux.ServiceChecks.Enabled=true but no enabled check names a LinuxServiceName or SystemdUnit. The Enterprise Linux agent skips checks that name no systemd unit, so nothing will be evaluated.' }
    }
    $linuxSw = Get-Prop $config.Linux 'SoftwareInventory' $null
    if($linuxSw -and (Get-Prop $linuxSw 'Enabled' $false) -eq $true){ Write-Warn 'Linux.SoftwareInventory.Enabled=true: every run reports the installed package list (name, version, publisher). Confirm this is wanted before enabling it fleet-wide.' }
}

# Standard-mode LinuxAppUpdates/MacOSAppUpdates: warn-only checks on Mode, TargetPackages and
# AllowKernelUpdates; both blocks are optional.
if($config.PSObject.Properties.Name -contains 'LinuxAppUpdates' -and $config.LinuxAppUpdates){
    $luMode = [string](Get-Prop $config.LinuxAppUpdates 'Mode' 'UpdateAll')
    if($luMode -eq 'TargetedPackages' -and -not (Get-Prop $config.LinuxAppUpdates 'TargetPackages' @())){ Write-Warn 'LinuxAppUpdates.Mode is TargetedPackages but TargetPackages is empty. Nothing will ever be upgraded.' }
    if($luMode -eq 'KernelOnly'){
        if((Get-Prop $config.LinuxAppUpdates 'AllowKernelUpdates' $false) -ne $true){ Write-Warn 'LinuxAppUpdates.Mode is KernelOnly but AllowKernelUpdates is false. The Standard agent will skip every run.' }
        if(-not (Get-Prop $config.LinuxAppUpdates 'KernelPackages' @())){ Write-Warn 'LinuxAppUpdates.Mode is KernelOnly but KernelPackages is empty. The Standard agent will skip every run.' }
    }
    if((Get-Prop $config.LinuxAppUpdates 'AutoReboot' $false) -eq $true){ Write-Warn 'LinuxAppUpdates.AutoReboot is enabled. Confirm maintenance windows before production.' }
}
if($config.PSObject.Properties.Name -contains 'MacOSAppUpdates' -and $config.MacOSAppUpdates){
    $muMode2 = [string](Get-Prop $config.MacOSAppUpdates 'Mode' 'UpdateAll')
    if($muMode2 -eq 'TargetedPackages' -and -not (Get-Prop $config.MacOSAppUpdates 'TargetPackages' @())){ Write-Warn 'MacOSAppUpdates.Mode is TargetedPackages but TargetPackages is empty. Nothing will ever be upgraded.' }
}

Write-Host "Validation completed. Warnings=$Script:Warnings Errors=$Script:Errors" -ForegroundColor Cyan
if($Script:Errors -gt 0){ exit 2 }
if(($ProductionGate -or $FailOnWarning) -and $Script:Warnings -gt 0){ exit 1 }
exit 0

# SIG # Begin signature block
# MIIFrQYJKoZIhvcNAQcCoIIFnjCCBZoCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCBvHIWlHed7OhQl
# bTsEP0z0BpUNLNQlAVEoj1B1kW3XT6CCAxowggMWMIIB/qADAgECAhAd3AO4yQeW
# jkwDd9Ji2oERMA0GCSqGSIb3DQEBCwUAMCMxITAfBgNVBAMMGEVuZHBvaW50T3Bz
# IENvZGUgU2lnbmluZzAeFw0yNjA3MTgxNzM2NTRaFw0zMTA3MTgxNzQ2NTRaMCMx
# ITAfBgNVBAMMGEVuZHBvaW50T3BzIENvZGUgU2lnbmluZzCCASIwDQYJKoZIhvcN
# AQEBBQADggEPADCCAQoCggEBAON/nh5fXUEJSdYFwVxQmTb6AIoJ+fWwHGVCEtXb
# fxqc+6QRwt61tyAUMsaY43WEcWeyVexk2hAXG/WGuBiujFbu8rKYjuJGiQoGQdjm
# ofwReaP6OCaGSGvyU/pt5LTZTgiCv8LN00TaNo+4goIuGN9n29qQQCsJe4tJHYuX
# 8qnsl9SKWa0MCrCK2j/1recJtJVewEm0YwDyEVOWjsCK33pssD6QFIHb7lyqXWJg
# 6wZIJK+SXB3BePXIflwgyY8Z0Q1zzGW6tlTU0dwUQpqD295neXMXHVNER4IeIATJ
# j3GcoshTrJRiYID7Irv173bcghX2iWeT6mEgyqYNifkbztkCAwEAAaNGMEQwDgYD
# VR0PAQH/BAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUFBwMDMB0GA1UdDgQWBBQo14gc
# ocyiw/wTaxorIGTmX53ipTANBgkqhkiG9w0BAQsFAAOCAQEAs0VsZU5sOASGe3Ek
# xKbGprT8xiXMrl7VUJ2r6f35s6ffxzARX1c2c+XCI4hYb8f1tMet5i5Wrfa/YuJd
# 4zpI7JADdUNhCZE6/5uUZWLUqC/4HzPn8jh5yuo1cGau3kLqBGUwynzfDI7s+KN5
# l7J1gQY89tvckM0bRUOSilw6OsW0EU6qkoeqhtjHv7HrQIEpmcdHzhH6KhyMYuQt
# Lu64g79glhTAu74B3h4QPbxkmmz4Wx2c31Tcu2wSW1qgQUVTTXRvuPki+++QD4KE
# mFHfgrHTyrkQgNca5mar/jpgeGfCYiRxEJgikpdR3oa4vQX3w/wbv6hQe49e7JIZ
# cl+KIzGCAekwggHlAgEBMDcwIzEhMB8GA1UEAwwYRW5kcG9pbnRPcHMgQ29kZSBT
# aWduaW5nAhAd3AO4yQeWjkwDd9Ji2oERMA0GCWCGSAFlAwQCAQUAoIGEMBgGCisG
# AQQBgjcCAQwxCjAIoAKAAKECgAAwGQYJKoZIhvcNAQkDMQwGCisGAQQBgjcCAQQw
# HAYKKwYBBAGCNwIBCzEOMAwGCisGAQQBgjcCARUwLwYJKoZIhvcNAQkEMSIEIFIL
# UlmXI6OrhcizlhL9Gn+vYzUa4B9NdtuL3ofK3o7OMA0GCSqGSIb3DQEBAQUABIIB
# AJ2C2Us5y1libRuh4eZYRbPVieY8lKTOjLksCIaVY3XilZO5XVbrvYUpS9YTMXAk
# QOApXrdlJcEdOliQwyPQapAeqsQVn3gx+s0svRDHsMTIf4lTHxJKMQQ88TuhCwjS
# 99DRHTr2eZtl512pwDWtvr16GouLxxH5xEN6dKLI8dz9Bf6wk837bxXsTuCpiKtE
# hXjd/9adyaQ0L74ZckhftWvxchusTTNs+6wBDIMFziwBWyp0i0G359PhxWSH54XA
# IU7r6w8sMkxu9wiJ+Oys8XLBLMETrcenbytqufPQ/LO9XnwNg9mXZ7RWHlqXAo/7
# ntJozD4mjHo2o720iKTmj5o=
# SIG # End signature block

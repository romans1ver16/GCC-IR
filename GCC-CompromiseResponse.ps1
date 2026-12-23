#Requires -Version 5.1
<#
.SYNOPSIS
    GCC Compromise Response Toolkit (GCC-IR) - sweeps a Windows workstation for unauthorized
    remote-access software, persistence and intrusion indicators, preserves evidence, and
    (optionally) removes what it finds.

.DESCRIPTION
    Built for GC Computers, Inc. MSP use. Runs as SYSTEM from Datto RMM or interactively as admin.

    NEVER TOUCHED (protected): TeamViewer, Datto RMM (CentraStage / AEMAgent / CagService), Kaseya One / Kaseya 365,
    Datto AV, Datto EDR (Infocyte / HUNTAgent), Datto backup agents (Datto Windows Agent,
    ShadowSnap/StorageCraft), and this tool's own output folder. Add more with -AllowList.

    PHASES
      1. Discovery        55+ remote-access / RMM / tunnel products across services,
                          processes (incl. renamed EXEs via file metadata), installed programs
                          (machine + every user hive), scheduled tasks, Run keys, startup folders,
                          program/user folders, portable EXEs, firewall rules, printers, registry.
                          Plus: files Microsoft Defender flagged that are STILL on disk (and the
                          services/tasks/Run keys that launch them), and services disguised with
                          Windows-sounding names.
      1b. Containment     (Remediate) BEFORE anything else: disables/stops the intruder's services,
                          kills their processes, and blocks their servers - relay hosts pulled from
                          the tools' own config, live connections, and download URLs/IPs from
                          Defender detections - via Windows Firewall rules (group "GCC-IR Blocks")
                          and hosts-file entries.
      2. Evidence         Exports event logs, remote-tool logs, TeamViewer logs, hosts file and
                          full inventory snapshots BEFORE anything is changed.
      3. Security audit   RDP logons, brute force, account/group changes, log clearing, new
                          services/tasks, TeamViewer incoming sessions (vs. your trusted IDs),
                          AnyDesk connection trace, PowerShell abuse, Defender detections and
                          exclusions, WMI persistence, IFEO / sticky-keys backdoors, replaced
                          accessibility binaries, Winlogon/AppInit hijacks, unsigned autoruns,
                          hosts/proxy hijack, live network connections, RDP exposure.
      4. Remediation      (-Mode Remediate) disable/stop services, kill processes, run silent
                          uninstallers, delete services/tasks/Run keys/startup items/firewall
                          rules/printers/folders/files/registry keys, remove backdoors, clean
                          suspicious Defender exclusions and WMI consumers.
      5. Verification     Re-scans and reports anything that survived; optional Defender scan.
      6. Report           HTML report + CSVs + ZIP in C:\ProgramData\GCC\IncidentResponse\
                          (folder locked to SYSTEM/Administrators). Optional Datto UDF summary.

.PARAMETER Mode
    Remediate (default) = contain, block and remove what is found. Audit = report only, changes nothing.

.PARAMETER DaysBack
    How far back to review logs (default 30).

.PARAMETER TrustedTeamViewerIds
    Your TeamViewer IDs (comma separated OK). Incoming sessions from any other ID are flagged HIGH.

.PARAMETER AllowList
    Extra names/paths never to touch, e.g. 'Splashtop' if you use Datto's Splashtop integration.

.PARAMETER KeepTunnels
    Do not remove tunnel/VPN tools (Tailscale, ZeroTier, ngrok, cloudflared, Hamachi).

.PARAMETER RemoveQuickAssist
    Remove Microsoft Quick Assist (heavily abused in tech-support scams).

.PARAMETER DisableRDP
    Disable Remote Desktop + Remote Assistance and their firewall rules.

.PARAMETER DefenderScan
    None / Quick / Full. Runs in Remediate mode by default (Quick); in Audit only if set explicitly.

.PARAMETER SiteSweep
    For running across a whole client site. Defaults to Audit unless Mode is set. Removes only remote-access tools and
    known attacker files/backdoors; heuristic hits (startup scripts, old Defender detections, exclusions) are REPORTED,
    not deleted. No Defender scan, no client PDF, and no full log export on clean machines.

.PARAMETER BlockHosts
    Extra attacker domains/IPs to block in Remediate mode, comma separated (added to the built-in list).

.PARAMETER UdfSlot
    Datto RMM UDF number (1-30) to write a one-line summary into. 0 = off.

.EXAMPLE
    .\GCC-IR-Launcher.ps1 -TrustedTeamViewerIds '1839597889' -RemoveQuickAssist
    Full automatic run (contain, block, remove, report) via the launcher.

.EXAMPLE
    .\GCC-CompromiseResponse.ps1 -Mode Audit
    Report only.

.NOTES
    Datto RMM component variables (all optional, read from environment):
      Mode (Audit|Remediate)  DaysBack  TrustedTVIds  AllowList  KeepTunnels  RemoveQuickAssist
      DisableRDP  DefenderScan (None|Quick|Full)  UdfSlot  SiteSweep  BlockHosts
    Author : GC Computers, Inc.   Version: 1.3.0
#>
[CmdletBinding()]
param(
    [ValidateSet('Audit','Remediate')]
    [string]$Mode = 'Remediate',
    [ValidateRange(1,365)]
    [int]$DaysBack = 30,
    [string[]]$TrustedTeamViewerIds = @(),
    [string[]]$AllowList = @(),
    [switch]$KeepTunnels,
    [switch]$RemoveQuickAssist,
    [switch]$DisableRDP,
    [switch]$SiteSweep,
    [string[]]$BlockHosts = @(),
    [ValidateSet('None','Quick','Full')]
    [string]$DefenderScan = 'Quick',
    [ValidateRange(0,30)]
    [int]$UdfSlot = 0,
    [string]$OutputRoot = (Join-Path $env:ProgramData 'GCC\IncidentResponse')
)

#region ---------------------------------------------------------------- Bootstrap
# Relaunch in 64-bit PowerShell if started from a 32-bit host (registry/file redirection breaks detection)
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess -and $PSCommandPath) {
    $ps64 = Join-Path $env:WINDIR 'sysnative\WindowsPowerShell\v1.0\powershell.exe'
    if (Test-Path $ps64) {
        $argList = @('-NoProfile','-ExecutionPolicy','Bypass','-File',"`"$PSCommandPath`"")
        foreach ($k in $PSBoundParameters.Keys) {
            $v = $PSBoundParameters[$k]
            if ($v -is [System.Management.Automation.SwitchParameter]) { if ($v.IsPresent) { $argList += "-$k" } }
            elseif ($v -is [array]) { $argList += "-$k"; $argList += "`"$($v -join ',')`"" }
            else { $argList += "-$k"; $argList += "`"$v`"" }
        }
        $relaunch = Start-Process -FilePath $ps64 -ArgumentList $argList -Wait -NoNewWindow -PassThru
        exit $relaunch.ExitCode
    }
}

$ErrorActionPreference = 'Continue'
$ProgressPreference    = 'SilentlyContinue'

function ConvertTo-Bool([string]$Value) { return ($Value -match '^(1|true|yes|y|on)$') }

# Datto RMM component variables arrive as environment variables
if (-not $PSBoundParameters.ContainsKey('Mode') -and $env:Mode -in @('Audit','Remediate')) { $Mode = $env:Mode }
if (-not $PSBoundParameters.ContainsKey('DaysBack') -and $env:DaysBack -match '^\d+$') { $DaysBack = [math]::Min([math]::Max([int]$env:DaysBack,1),365) }
if (-not $PSBoundParameters.ContainsKey('TrustedTeamViewerIds') -and $env:TrustedTVIds) { $TrustedTeamViewerIds = @($env:TrustedTVIds) }
if (-not $PSBoundParameters.ContainsKey('AllowList') -and $env:AllowList) { $AllowList = @($env:AllowList) }
if (-not $PSBoundParameters.ContainsKey('KeepTunnels') -and $env:KeepTunnels) { $KeepTunnels = [switch](ConvertTo-Bool $env:KeepTunnels) }
if (-not $PSBoundParameters.ContainsKey('RemoveQuickAssist') -and $env:RemoveQuickAssist) { $RemoveQuickAssist = [switch](ConvertTo-Bool $env:RemoveQuickAssist) }
if (-not $PSBoundParameters.ContainsKey('DisableRDP') -and $env:DisableRDP) { $DisableRDP = [switch](ConvertTo-Bool $env:DisableRDP) }
$defenderScanExplicit = $PSBoundParameters.ContainsKey('DefenderScan')
if (-not $defenderScanExplicit -and $env:DefenderScan -in @('None','Quick','Full')) { $DefenderScan = $env:DefenderScan; $defenderScanExplicit = $true }
if (-not $PSBoundParameters.ContainsKey('UdfSlot') -and $env:UdfSlot -match '^\d+$') { $UdfSlot = [math]::Min([int]$env:UdfSlot,30) }

if (-not $PSBoundParameters.ContainsKey('SiteSweep') -and $env:SiteSweep) { $SiteSweep = [switch](ConvertTo-Bool $env:SiteSweep) }
if (-not $PSBoundParameters.ContainsKey('BlockHosts') -and $env:BlockHosts) { $BlockHosts = @($env:BlockHosts) }
if ($SiteSweep) {
    # Site-wide runs never change anything unless Remediate was asked for explicitly
    if (-not $PSBoundParameters.ContainsKey('Mode') -and $env:Mode -notin @('Audit','Remediate')) { $Mode = 'Audit' }
    if (-not $defenderScanExplicit) { $DefenderScan = 'None' }
}

# Normalise list inputs (accepts "a,b;c" in a single string)
$TrustedTeamViewerIds = @($TrustedTeamViewerIds | ForEach-Object { $_ -split '[,;]' } | ForEach-Object { $_ -replace '\s','' } | Where-Object { $_ })
$AllowList            = @($AllowList | ForEach-Object { $_ -split '[,;]' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })

$BlockHosts           = @($BlockHosts | ForEach-Object { $_ -split '[,;\s]+' } | ForEach-Object { ($_ -replace '\[\.\]', '.').Trim() } | Where-Object { $_ })

$script:ToolVersion  = '1.3.0'
$script:Timeline     = New-Object System.Collections.Generic.List[object]
$script:Blocked      = New-Object System.Collections.Generic.List[object]
$script:DefenderIOCs = New-Object System.Collections.Generic.List[object]
$script:BlockTargets = @{}
$script:Profiles     = @()
$script:InVerify     = $false
$script:Fatal        = $false
$script:ReviewOnly   = New-Object System.Collections.Generic.List[object]
$script:IocHits      = New-Object System.Collections.Generic.List[string]
$script:LsaBad       = @()
$script:MissingAgents = @()
$script:QuickAssistPresent = $false
$script:ClientReportPath = $null
$script:ClientPdfPath = $null
$script:HandoutDir = $null
$script:ReportPath = $null

# Plain-English explanation used when a finding does not supply its own
$script:PlainByCategory = @{
    'Remote Access'  = 'A program that lets someone control this computer from somewhere else was found. It is not one of the tools GC Computers uses (TeamViewer and Datto), so it may be how an outsider got in.'
    'Malware'        = 'Microsoft Defender identified this as malicious software.'
    'Disguise'       = 'A program is using a name that makes it look like a normal part of Windows. Hiding behind a trusted name is a common trick to avoid being noticed.'
    'TeamViewer'     = 'TeamViewer is the remote-support program GC Computers uses. This checks who connected to the computer through it.'
    'AnyDesk'        = 'AnyDesk is a remote-control program. Its own log shows outside connections to this computer.'
    'RDP'            = 'Remote Desktop is a feature built into Windows that lets people log in to this computer over the network.'
    'Brute force'    = 'Something repeatedly tried to guess a password to log in to this computer.'
    'Accounts'       = 'These are the logins on this computer. A new or changed login can mean someone created their own way back in.'
    'Anti-forensics' = 'Windows keeps activity logs. Someone erased them, which is usually done to hide what they did.'
    'Persistence'    = 'Something was set up to start on its own whenever the computer starts or someone logs in. Intruders use this to keep their access.'
    'Backdoor'       = 'A hidden way into the computer was found.'
    'Antivirus'      = 'This is about the computer''s virus protection (Microsoft Defender).'
    'PowerShell'     = 'PowerShell is a Windows tool for running commands. Windows itself flagged commands that look like what attackers use.'
    'Network'        = 'This is about which other computers on the internet this PC is talking to.'
    'Remediation'    = 'Some items could not be completely removed yet.'
    'Attacker tool'  = 'A small program that attackers use to hide what they are doing on the screen was found. It has no normal business use.'
    'Coverage'       = 'One of the security programs GC Computers uses is not installed on this computer.'
    'Containment'    = 'Steps taken to immediately cut off the intruder.'
}

$script:IsRemediate  = ($Mode -eq 'Remediate')
$script:StartTime    = Get-Date
$script:Since        = $script:StartTime.AddDays(-$DaysBack)
$script:Findings     = New-Object System.Collections.Generic.List[object]
$script:Actions      = New-Object System.Collections.Generic.List[object]
$script:Detected     = New-Object System.Collections.Generic.List[object]
$script:DetectedKeys = New-Object 'System.Collections.Generic.HashSet[string]'
$script:Tables       = [ordered]@{}
$script:MountedHives = New-Object System.Collections.Generic.List[string]
$script:UserHives    = New-Object System.Collections.Generic.List[object]
$script:SigCache     = @{}
$script:MetaCache    = @{}
$script:Inv          = @{}
$script:RebootNeeded = $false
$script:Remaining    = @()
$script:WmiToRemove  = New-Object System.Collections.Generic.List[object]
$script:IfeoToFix    = New-Object System.Collections.Generic.List[string]
$script:BinToRepair  = New-Object System.Collections.Generic.List[string]
$script:ExclToRemove = New-Object System.Collections.Generic.List[object]
#endregion

#region ---------------------------------------------------------------- Output / logging
$stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
$script:OutDir      = Join-Path $OutputRoot ("{0}_{1}" -f $env:COMPUTERNAME, $stamp)
$script:EvidenceDir = Join-Path $script:OutDir 'Evidence'
$script:LogFile     = Join-Path $script:OutDir 'GCC-IR.log'

function Write-Log {
    param([string]$Message, [ValidateSet('INFO','OK','WARN','ERROR','STEP','FIND')][string]$Level = 'INFO')
    $line  = "[{0}] [{1,-5}] {2}" -f (Get-Date -Format 'HH:mm:ss'), $Level, $Message
    $color = switch ($Level) { 'OK' {'Green'} 'WARN' {'Yellow'} 'ERROR' {'Red'} 'STEP' {'Cyan'} 'FIND' {'Magenta'} default {'Gray'} }
    Write-Host $line -ForegroundColor $color
    try { Add-Content -LiteralPath $script:LogFile -Value $line -Encoding UTF8 -ErrorAction Stop } catch {}
}

function Write-Section([string]$Title) {
    $bar = '-' * 78
    Write-Host ''
    Write-Host $bar -ForegroundColor DarkCyan
    Write-Host ("  " + $Title.ToUpper()) -ForegroundColor Cyan
    Write-Host $bar -ForegroundColor DarkCyan
    try { Add-Content -LiteralPath $script:LogFile -Value "`r`n== $Title ==" -Encoding UTF8 } catch {}
}

function Add-Finding {
    param(
        [Parameter(Mandatory)][ValidateSet('Critical','High','Medium','Low','Info')][string]$Severity,
        [Parameter(Mandatory)][string]$Category,
        [Parameter(Mandatory)][string]$Title,
        [string]$Detail = '',
        [string]$Recommendation = '',
        [string]$Plain = ''
    )
    if (-not $Plain) { $Plain = $script:PlainByCategory[$Category] }
    $script:Findings.Add([pscustomobject]@{
        Severity = $Severity; Category = $Category; Title = $Title; Plain = $Plain; Detail = $Detail; Recommendation = $Recommendation
    })
    if ($Severity -in @('Critical','High','Medium')) {
        $msg = "{0}: {1}" -f $Severity.ToUpper(), $Title
        if ($Detail) { $msg += " | " + ($(if ($Detail.Length -gt 160) { $Detail.Substring(0,160) + '...' } else { $Detail })) }
        Write-Log $msg 'FIND'
    }
}

function Add-Action {
    param([string]$Target, [string]$Action, [ValidateSet('Success','Failed','Skipped')][string]$Result, [string]$Detail = '')
    $script:Actions.Add([pscustomobject]@{ Time = (Get-Date -Format 'HH:mm:ss'); Action = $Action; Target = $Target; Result = $Result; Detail = $Detail })
    $lvl = switch ($Result) { 'Success' {'OK'} 'Failed' {'ERROR'} default {'INFO'} }
    $msg = "{0} -> {1} : {2}" -f $Action, $Target, $Result
    if ($Detail) { $msg += " ($Detail)" }
    Write-Log $msg $lvl
}

function Add-Table([string]$Name, $Rows) { $script:Tables[$Name] = @($Rows) }

function Add-Timeline {
    param([datetime]$Time, [string]$Event, [ValidateSet('Critical','High','Medium','Low','Info')][string]$Severity = 'Info', [string]$Source = '', [switch]$AnyDate)
    if ($Time -eq [datetime]::MinValue) { return }
    if (-not $AnyDate -and $Time -lt $script:Since) { return }
    $script:Timeline.Add([pscustomobject]@{ Time = $Time; Severity = $Severity; Event = $Event; Source = $Source })
}
#endregion

#region ---------------------------------------------------------------- Catalog & matching
# Protected products - anything whose name/path/metadata matches this is NEVER touched
$script:ProtectedRx = '(?i)teamviewer|datto|kaseyaone|kaseya one|kaseya 365|centrastage|cagservice|aemagent|infocyte|huntagent|storagecraft|shadowsnap|shadowprotect|autotask endpoint|rocketcyber|rocketagent|rocket agent|\\gcc\\incidentresponse|^[a-z]:\\gcc\\|[\s"''][a-z]:\\gcc\\'
foreach ($a in $AllowList) { $script:ProtectedRx += '|' + [regex]::Escape($a) }
# ScreenConnect and attacker utilities cannot hide behind a protected name (e.g. a service displayed as "TeamViewer").
# Only your own -AllowList and the Datto RMM / GCC working folders exempt them.
$script:HardTools  = @('ConnectWise ScreenConnect','HideUL / HideCursor')
$script:HardSafeRx = '(?i)\\program files( \(x86\))?\\centrastage\\|\\programdata\\centrastage\\|^[a-z]:\\gcc\\'
foreach ($a in $AllowList) { $script:HardSafeRx += '|' + [regex]::Escape($a) }
# Servers/clients seen in real incidents. Blocked on every PC the tool runs on in Remediate mode.
$script:KnownBadHosts = @{
    'gardenworldsi.live'                        = 'RocketCyber SOC alert, December 2026'
    'relay.goldenmelon.us'                      = 'Huntress report on HideUL attacks'
    'relay.illuminantgroup.net'                 = 'Huntress report on HideUL attacks'
    'scx.illuminantgroup.net'                   = 'Huntress report on HideUL attacks'
    'wir.consultingics.com'                     = 'Huntress report on HideUL attacks'
    'adoube.vu'                                 = 'Huntress report on HideUL attacks'
    'hosthiifran.screenconnect.com'             = 'Huntress report on HideUL attacks'
    'instance-uxh86b-relay.screenconnect.com'   = 'Huntress report on HideUL attacks'
    '144.172.115.59'                            = 'Huntress report on HideUL attacks'
    '204.197.160.162'                           = 'Earlier GC Computers incident, December 2026'
}
foreach ($h in $BlockHosts) { $script:KnownBadHosts[$h.ToLowerInvariant()] = 'Added by technician' }
$script:KnownBadInstances = @('af0434cd0cd55549','3eb6b27ae06ef18b','bfeb57bc3f586887','9c1aea531ba4c511','7c1d255d0efefde6','d751818fd46e5ca9','c19e38a20f1ba492')
if ($PSCommandPath) { $script:ProtectedRx += '|' + [regex]::Escape($PSCommandPath) }

$script:Catalog = @(
    [pscustomobject]@{ Name='HideUL / HideCursor';         Category='Evasion';      Rx='\bhideul|\bhidecursor\.exe';                                  Silent=$null }
    # ---- Remote access / remote support
    [pscustomobject]@{ Name='AnyDesk';                     Category='RemoteAccess'; Rx='anydesk';                                                     Silent='--remove --silent' }
    [pscustomobject]@{ Name='ConnectWise ScreenConnect';   Category='RemoteAccess'; Rx='screenconnect|connectwise control';                            Silent=$null }
    [pscustomobject]@{ Name='Splashtop';                   Category='RemoteAccess'; Rx='splashtop|\bsrservice|\bsrmanager|\bsrapp\b|\bsrfeature';     Silent=$null }
    [pscustomobject]@{ Name='RustDesk';                    Category='RemoteAccess'; Rx='rustdesk';                                                    Silent='--uninstall' }
    [pscustomobject]@{ Name='HopToDesk';                   Category='RemoteAccess'; Rx='hoptodesk';                                                   Silent=$null }
    [pscustomobject]@{ Name='LogMeIn / Rescue / Hamachi';  Category='RemoteAccess'; Rx='logmein|\blmiguardian|lmi_rescue|lmirescue|\bhamachi';        Silent=$null }
    [pscustomobject]@{ Name='GoTo Resolve / Assist / MyPC';Category='RemoteAccess'; Rx='gotoassist|goto resolve|gotoresolve|gotomypc|\bg2ax|g2a service'; Silent=$null }
    [pscustomobject]@{ Name='Chrome Remote Desktop';       Category='RemoteAccess'; Rx='chrome remote desktop|remoting_host|chromoting';               Silent=$null }
    [pscustomobject]@{ Name='VNC (Ultra/Tight/Real/Tiger)';Category='RemoteAccess'; Rx='ultravnc|uvnc_service|\bwinvnc|tightvnc|\btvnserver|realvnc|\bvncserver|tigervnc|vnc server'; Silent=$null }
    [pscustomobject]@{ Name='Remote Utilities';            Category='RemoteAccess'; Rx='remote utilities|\brutserv|\brfusclient';                     Silent=$null }
    [pscustomobject]@{ Name='SimpleHelp';                  Category='RemoteAccess'; Rx='simplehelp|simple-help|\bjwrapper';                           Silent=$null }
    [pscustomobject]@{ Name='Zoho Assist';                 Category='RemoteAccess'; Rx='zoho assist|zohoassist|\bzaservice';                          Silent=$null }
    [pscustomobject]@{ Name='BeyondTrust / Bomgar';        Category='RemoteAccess'; Rx='bomgar|beyondtrust remote support';                           Silent=$null }
    [pscustomobject]@{ Name='DameWare';                    Category='RemoteAccess'; Rx='dameware|\bdwrcs|\bdntus';                                    Silent=$null }
    [pscustomobject]@{ Name='Supremo';                     Category='RemoteAccess'; Rx='\bsupremo';                                                   Silent=$null }
    [pscustomobject]@{ Name='Ammyy Admin';                 Category='RemoteAccess'; Rx='ammyy';                                                       Silent=$null }
    [pscustomobject]@{ Name='AeroAdmin';                   Category='RemoteAccess'; Rx='aeroadmin';                                                   Silent=$null }
    [pscustomobject]@{ Name='Radmin';                      Category='RemoteAccess'; Rx='\bradmin|\brserver3|famatech';                                Silent=$null }
    [pscustomobject]@{ Name='LiteManager';                 Category='RemoteAccess'; Rx='litemanager|\bromserver|\bromviewer';                         Silent=$null }
    [pscustomobject]@{ Name='NetSupport Manager';          Category='RemoteAccess'; Rx='netsupport|\\client32\.exe|\bclient32ui';                     Silent=$null }
    [pscustomobject]@{ Name='Parsec';                      Category='RemoteAccess'; Rx='\bparsec';                                                    Silent=$null }
    [pscustomobject]@{ Name='Iperius Remote';              Category='RemoteAccess'; Rx='iperius remote|iperiusremote';                                Silent=$null }
    [pscustomobject]@{ Name='DWService';                   Category='RemoteAccess'; Rx='dwservice|\bdwagent|\bdwagsvc';                               Silent=$null }
    [pscustomobject]@{ Name='ISL Light / ISL Online';      Category='RemoteAccess'; Rx='isl light|isl online|islalwayson|isllight';                   Silent=$null }
    [pscustomobject]@{ Name='FixMe.it';                    Category='RemoteAccess'; Rx='fixme\.it|fixmeit';                                           Silent=$null }
    [pscustomobject]@{ Name='RemotePC';                    Category='RemoteAccess'; Rx='remotepc';                                                    Silent=$null }
    [pscustomobject]@{ Name='Getscreen.me';                Category='RemoteAccess'; Rx='getscreen\.me|\bgetscreen\b';                                              Silent=$null }
    [pscustomobject]@{ Name='UltraViewer';                 Category='RemoteAccess'; Rx='ultraviewer';                                                 Silent=$null }
    [pscustomobject]@{ Name='ShowMyPC';                    Category='RemoteAccess'; Rx='showmypc';                                                    Silent=$null }
    [pscustomobject]@{ Name='Mikogo';                      Category='RemoteAccess'; Rx='mikogo';                                                      Silent=$null }
    [pscustomobject]@{ Name='NoMachine';                   Category='RemoteAccess'; Rx='nomachine|\bnxservice|\bnxnode';                              Silent=$null }
    [pscustomobject]@{ Name='Goverlan';                    Category='RemoteAccess'; Rx='goverlan';                                                    Silent=$null }
    # ---- RMM agents (not yours = someone else's control channel)
    [pscustomobject]@{ Name='ConnectWise Automate';        Category='RMM';          Rx='\bltsvc|\blttray|labtech|connectwise automate';               Silent=$null }
    [pscustomobject]@{ Name='Atera';                       Category='RMM';          Rx='\batera';                                                     Silent=$null }
    [pscustomobject]@{ Name='NinjaOne';                    Category='RMM';          Rx='ninjarmm|ninjaone|\bncstreamer';                              Silent=$null }
    [pscustomobject]@{ Name='N-able (N-central/N-sight/Take Control)'; Category='RMM'; Rx='\bn-able\b|n-central|take control agent|\bbasupsrvc|beanywhere|solarwinds msp|advanced monitoring agent'; Silent=$null }
    [pscustomobject]@{ Name='Kaseya VSA';                  Category='RMM';          Rx='kaseya agent|kaseya vsa|\bagentmon\b';              Silent=$null }
    [pscustomobject]@{ Name='ManageEngine';                Category='RMM';          Rx='manageengine|uemsagent|desktopcentral';                       Silent=$null }
    [pscustomobject]@{ Name='Action1';                     Category='RMM';          Rx='\baction1(?![0-9a-z])|\ba1agent';                                                     Silent=$null }
    [pscustomobject]@{ Name='MeshCentral / MeshAgent';     Category='RMM';          Rx='meshagent|meshcentral|mesh agent';                            Silent=$null }
    [pscustomobject]@{ Name='Tactical RMM';                Category='RMM';          Rx='tacticalrmm|tacticalagent|tactical rmm';                      Silent=$null }
    [pscustomobject]@{ Name='Syncro';                      Category='RMM';          Rx='\bsyncro|kabuto|repairtech';                                  Silent=$null }
    [pscustomobject]@{ Name='Pulseway';                    Category='RMM';          Rx='pulseway|pcmonitorsrv|pcmonitormanager';                      Silent=$null }
    [pscustomobject]@{ Name='ITarian / Comodo One';        Category='RMM';          Rx='itarian|itsmagent|itsm agent|comodo one';                     Silent=$null }
    [pscustomobject]@{ Name='Level RMM';                   Category='RMM';          Rx='level\.io|levelagent|level agent';                            Silent=$null }
    [pscustomobject]@{ Name='Fleetdeck';                   Category='RMM';          Rx='fleetdeck';                                                   Silent=$null }
    [pscustomobject]@{ Name='PDQ Connect';                 Category='RMM';          Rx='pdq ?connect';                                                Silent=$null }
    [pscustomobject]@{ Name='SuperOps';                    Category='RMM';          Rx='\bsuperops';                                                 Silent=$null }
    [pscustomobject]@{ Name='Bluetrait';                   Category='RMM';          Rx='bluetrait';                                                   Silent=$null }
    [pscustomobject]@{ Name='OptiTune';                    Category='RMM';          Rx='\boptitune';                                                 Silent=$null }
    [pscustomobject]@{ Name='XEOX';                        Category='RMM';          Rx='\bxeox';                                                     Silent=$null }
    [pscustomobject]@{ Name='ToDesk';                      Category='RemoteAccess'; Rx='\btodesk';                                                   Silent=$null }
    [pscustomobject]@{ Name='Sunlogin / AweSun';           Category='RemoteAccess'; Rx='\bsunlogin|\bawesun';                                        Silent=$null }
    [pscustomobject]@{ Name='GotoHTTP';                    Category='RemoteAccess'; Rx='\bgotohttp';                                                 Silent=$null }
    [pscustomobject]@{ Name='HelpWire';                    Category='RemoteAccess'; Rx='\bhelpwire';                                                 Silent=$null }
    # ---- Tunnels
    [pscustomobject]@{ Name='ngrok';                       Category='Tunnel';       Rx='\bngrok';                                                     Silent=$null }
    [pscustomobject]@{ Name='Cloudflare Tunnel';           Category='Tunnel';       Rx='cloudflared';                                                 Silent=$null }
    [pscustomobject]@{ Name='ZeroTier';                    Category='Tunnel';       Rx='zerotier';                                                    Silent=$null }
    [pscustomobject]@{ Name='Tailscale';                   Category='Tunnel';       Rx='tailscale';                                                   Silent=$null }
    [pscustomobject]@{ Name='Plink SSH tunnel';            Category='Tunnel';       Rx='\bplink\.exe';                                                Silent=$null }
)
if ($KeepTunnels) { $script:Catalog = @($script:Catalog | Where-Object { $_.Category -ne 'Tunnel' }) }
# Pseudo-entry for leftovers Microsoft Defender already flagged (not matched by name)
$script:MalwareTool = [pscustomobject]@{ Name = 'Malware flagged by Defender'; Category = 'Malware'; Rx = '(?!)'; Silent = $null }
# Pseudo-entry for hidden startup scripts (wscript/cscript/mshta/powershell running a script from a user folder)
$script:ScriptTool  = [pscustomobject]@{ Name = 'Hidden startup script'; Category = 'Malware'; Rx = '(?!)'; Silent = $null }
$script:MasterRx = '(?i)' + (($script:Catalog | ForEach-Object { "(?:$($_.Rx))" }) -join '|')

function Test-Protected([string]$Text) {
    if ([string]::IsNullOrWhiteSpace($Text)) { return $false }
    return ($Text -match $script:ProtectedRx)
}

function Get-ToolMatch {
    param([string[]]$Text, [string[]]$Context = @())
    $joined = (@($Text) | Where-Object { $_ }) -join ' | '
    if (-not $joined) { return $null }
    if ($joined -notmatch $script:MasterRx) { return $null }
    $ctx = ((@($Text) + @($Context)) | Where-Object { $_ }) -join ' | '
    $shielded = Test-Protected $ctx
    foreach ($t in $script:Catalog) {
        if ($joined -notmatch "(?i)$($t.Rx)") { continue }
        if ($t.Name -in $script:HardTools) { if ($ctx -match $script:HardSafeRx) { continue } } elseif ($shielded) { continue }
        return $t
    }
    return $null
}

function Register-Detection {
    param($Tool, [string]$Type, [string]$Name, [string]$Path, $Data)
    $key = ("{0}|{1}|{2}" -f $Type, $Name, $Path).ToLowerInvariant()
    if (-not $script:DetectedKeys.Add($key)) { return }
    if ($SiteSweep -and $Tool.Name -in @($script:MalwareTool.Name, $script:ScriptTool.Name)) {
        # Heuristic hits are never deleted across a whole site; list them for a person to look at
        if (-not $script:InVerify) { $script:ReviewOnly.Add([pscustomobject]@{ Reason = $Tool.Name; Type = $Type; Name = $Name; Path = $Path }) }
        return
    }
    $script:Detected.Add([pscustomobject]@{
        Tool = $Tool.Name; Category = $Tool.Category; ToolRef = $Tool; Type = $Type; Name = $Name; Path = $Path; Data = $Data
    })
}
#endregion

#region ---------------------------------------------------------------- Helpers
function Enc([string]$s) { return [System.Net.WebUtility]::HtmlEncode($s) }

function Get-ExecutablePath([string]$CommandLine) {
    if ([string]::IsNullOrWhiteSpace($CommandLine)) { return $null }
    $c = [Environment]::ExpandEnvironmentVariables($CommandLine.Trim()) -replace '^\\\?\?\\', ''
    if ($c.StartsWith('"')) {
        $end = $c.IndexOf('"', 1)
        if ($end -gt 1) { return $c.Substring(1, $end - 1) }
    }
    $m = [regex]::Match($c, '^(.+?\.(exe|com|bat|cmd|ps1|vbs|js|dll|scr|msi))(\s|,|$)', 'IgnoreCase')
    if ($m.Success) { return $m.Groups[1].Value }
    $first = (($c -split '\s+')[0]).Trim('"')
    if ([string]::IsNullOrWhiteSpace($first)) { return $null }
    return $first
}

function Get-CommandRemainder([string]$CommandLine) {
    if ([string]::IsNullOrWhiteSpace($CommandLine)) { return '' }
    $c = $CommandLine.Trim()
    if ($c.StartsWith('"')) { $end = $c.IndexOf('"', 1); if ($end -gt 0) { return $c.Substring($end + 1).Trim() } }
    $m = [regex]::Match($c, '^(.+?\.exe)(.*)$', 'IgnoreCase')
    if ($m.Success) { return $m.Groups[2].Value.Trim() }
    return ''
}

function Get-FileMeta([string]$Path) {
    # Product/description only - NOT CompanyName (LogMeIn Inc. also signs LastPass/GoTo Meeting, etc.)
    if (-not $Path) { return @() }
    if ($script:MetaCache.ContainsKey($Path)) { return $script:MetaCache[$Path] }
    $r = @()
    try {
        $vi = (Get-Item -LiteralPath $Path -Force -ErrorAction Stop).VersionInfo
        $r  = @($vi.ProductName, $vi.FileDescription, $vi.OriginalFilename) | Where-Object { $_ }
    } catch {}
    $script:MetaCache[$Path] = $r
    return $r
}

function Get-SignatureInfo([string]$Path) {
    if (-not $Path) { return [pscustomobject]@{ Exists = $false; Status = 'NoPath'; Signer = '' } }
    if ($script:SigCache.ContainsKey($Path)) { return $script:SigCache[$Path] }
    $r = [pscustomobject]@{ Exists = $false; Status = 'Missing'; Signer = '' }
    if ($Path.IndexOfAny([IO.Path]::GetInvalidPathChars()) -ge 0 -or $Path -match '["<>|*?]') { $script:SigCache[$Path] = $r; return $r }
    if (Test-Path -LiteralPath $Path -PathType Leaf -ErrorAction SilentlyContinue) {
        try {
            $s = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
            $signer = ''
            if ($s.SignerCertificate) { $signer = ($s.SignerCertificate.Subject -replace '^CN="?([^,"]+)"?.*$', '$1') }
            $r = [pscustomobject]@{ Exists = $true; Status = [string]$s.Status; Signer = $signer }
        } catch { $r = [pscustomobject]@{ Exists = $true; Status = 'Error'; Signer = '' } }
    }
    $script:SigCache[$Path] = $r
    return $r
}

function Test-UserWritablePath([string]$Path) {
    if (-not $Path) { return $false }
    return ($Path -match '(?i)\\Users\\|\\AppData\\|\\Temp\\|\\Windows\\Tasks\\|\\Users\\Public\\|\\Downloads\\|\\PerfLogs\\|\\\$Recycle|\\ProgramData\\[^\\]+\.(exe|dll|ps1|bat|vbs)$')
}

function Test-PublicIP([string]$Ip) {
    if (-not $Ip -or $Ip -in @('-','::1','127.0.0.1','0.0.0.0','::','')) { return $false }
    $Ip = $Ip -replace '^::ffff:', ''
    if ($Ip -match '^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)') { return $false }
    if ($Ip -match '(?i)^(fe80:|fc|fd)') { return $false }
    return $true
}

function Get-CommandRisk {
    param([string]$Command, [string]$Exe)
    $reasons = @()
    # OneDrive's own update clean-up (RunOnce) deletes its old files through cmd.exe
    if ($Command -match '(?i)^"?[a-z]:\\windows\\(system32|syswow64)\\cmd\.exe"? /q /c (del|rmdir /s) /q "[a-z]:\\users\\[^\\"&|]+\\appdata\\local\\microsoft\\onedrive\\[^"&|]*"$') {
        return [pscustomobject]@{ Severity = $null; Reasons = '' }
    }
    if ($Exe -match '(?i)\\AppData\\Local\\Microsoft\\WindowsApps\\') { $Exe = $null }   # Store app aliases (Teams etc.) - reparse points, not real binaries
    if ($Command -match '(?i)\b(powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin|cmd)(\.exe)?\b' -and
        $Command -match '(?i)https?://|\s-e(nc|ncodedcommand)?\s|frombase64|downloadstring|downloadfile|\\appdata\\|\\temp\\|\\users\\public\\|\\downloads\\|\\programdata\\[^\\]+\.(ps1|vbs|js|jse|hta|bat|cmd)\b') {
        $reasons += 'Script host with suspicious arguments'
    }
    if ($Exe) {
        $sig = Get-SignatureInfo $Exe
        if ($sig.Exists -and $sig.Status -ne 'Valid') {
            if (Test-UserWritablePath $Exe) { $reasons += 'Unsigned binary in user-writable path' } else { $reasons += 'Unsigned binary' }
        } elseif (-not $sig.Exists) { $reasons += 'Target file missing' }
    }
    $sev = $null
    if (@($reasons | Where-Object { $_ -match 'Script host|user-writable' }).Count) { $sev = 'High' }
    elseif (@($reasons | Where-Object { $_ -match 'Unsigned' }).Count) { $sev = 'Medium' }
    elseif ($reasons.Count) { $sev = 'Low' }
    return [pscustomobject]@{ Severity = $sev; Reasons = ($reasons -join '; ') }
}

function Get-EventsX {
    param([string]$LogName, [string]$Filter, [string]$DataFilter = '', [int]$Max = 1000)
    $ms = [int64]$DaysBack * 86400000
    $xp = "*[System[$Filter and TimeCreated[timediff(@SystemTime) <= $ms]]]"
    if ($DataFilter) { $xp += " and $DataFilter" }
    try { return @(Get-WinEvent -LogName $LogName -FilterXPath $xp -MaxEvents $Max -ErrorAction Stop) } catch { return @() }
}

function Get-EventData($EventRecord) {
    $h = @{}
    try {
        $x = [xml]$EventRecord.ToXml()
        if ($x.Event.EventData) { foreach ($d in $x.Event.EventData.Data) { if ($d.Name) { $h[$d.Name] = [string]$d.'#text' } } }
        if ($x.Event.UserData) { foreach ($n in $x.Event.UserData.FirstChild.ChildNodes) { $h[$n.LocalName] = [string]$n.InnerText } }
    } catch {}
    return $h
}

function Get-UserProfiles {
    @(Get-CimInstance Win32_UserProfile -ErrorAction SilentlyContinue |
        Where-Object { -not $_.Special -and $_.LocalPath -and (Test-Path -LiteralPath $_.LocalPath) -and $_.SID -match '^S-1-5-21-|^S-1-12-1-' } |
        ForEach-Object { [pscustomobject]@{ SID = $_.SID; Path = $_.LocalPath; User = (Split-Path $_.LocalPath -Leaf); Loaded = $_.Loaded } })
}

function Mount-UserHives {
    foreach ($p in $script:Profiles) {
        if (Test-Path -LiteralPath "Registry::HKEY_USERS\$($p.SID)") {
            $script:UserHives.Add([pscustomobject]@{ User = $p.User; SID = $p.SID; Root = "Registry::HKEY_USERS\$($p.SID)" })
            continue
        }
        $dat = Join-Path $p.Path 'NTUSER.DAT'
        if (-not (Test-Path -LiteralPath $dat)) { continue }
        $mount = "GCCIR_$($p.SID)"
        $null = & reg.exe load "HKU\$mount" "$dat" 2>&1
        if ($LASTEXITCODE -eq 0) {
            $script:MountedHives.Add($mount)
            $script:UserHives.Add([pscustomobject]@{ User = $p.User; SID = $p.SID; Root = "Registry::HKEY_USERS\$mount" })
        } else { Write-Log "Could not load registry hive for $($p.User) (in use or corrupt)" 'WARN' }
    }
    Write-Log ("User registry hives available: {0} ({1} mounted offline)" -f $script:UserHives.Count, $script:MountedHives.Count)
}

function Dismount-UserHives {
    if ($script:MountedHives.Count -eq 0) { return }
    [gc]::Collect(); [gc]::WaitForPendingFinalizers(); Start-Sleep -Seconds 1
    foreach ($m in $script:MountedHives) { $null = & reg.exe unload "HKU\$m" 2>&1 }
}
#endregion

#region ---------------------------------------------------------------- Discovery
function Test-ProcessIsTool($Proc) {
    if (-not $Proc -or $Proc.ProcessId -eq $PID -or $Proc.ProcessId -le 4) { return $null }
    $meta = @()
    if ($Proc.ExecutablePath -and $Proc.ExecutablePath -notmatch '(?i)^[a-z]:\\windows\\') { $meta = Get-FileMeta $Proc.ExecutablePath }
    return (Get-ToolMatch -Text (@($Proc.Name, $Proc.ExecutablePath) + $meta))
}

function Find-RemoteServices {
    $svcs = @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue)
    $script:Inv.Services = $svcs
    foreach ($s in $svcs) {
        $exe  = Get-ExecutablePath $s.PathName
        $meta = @(); if ($exe -and $exe -notmatch '(?i)^[a-z]:\\windows\\') { $meta = Get-FileMeta $exe }
        $t = Get-ToolMatch -Text (@($s.Name, $s.DisplayName, $s.PathName) + $meta)
        if ($t) { Register-Detection $t 'Service' $s.Name $s.PathName $s }
    }
}

function Find-RemoteProcesses {
    $procs = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)
    $script:Inv.Processes = $procs
    $tvRows = @()
    foreach ($p in $procs) {
        $t = Test-ProcessIsTool $p
        if ($t) { Register-Detection $t 'Process' ("{0} (PID {1})" -f $p.Name, $p.ProcessId) $p.ExecutablePath $p }
        if ($p.Name -match '(?i)teamviewer' -and $p.ExecutablePath -and -not $script:InVerify) {
            $tvRows += [pscustomobject]@{ Process = $p.Name; PID = $p.ProcessId; Path = $p.ExecutablePath }
            if (Test-UserWritablePath $p.ExecutablePath) {
                Add-Finding 'Medium' 'TeamViewer' "TeamViewer running from a user folder: $($p.ExecutablePath)" `
                    'This is usually a QuickSupport module. Scammers use QuickSupport too.' 'Confirm this is YOUR customized QuickSupport (letmein1234.com) and that the active session is yours.'
            }
        }
    }
    if ($tvRows -and -not $script:InVerify) { Add-Table 'TeamViewer processes running' $tvRows }
}

function Get-InstalledPrograms {
    $roots = @('Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
               'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')
    $owner = @{}
    foreach ($h in $script:UserHives) { $r = "$($h.Root)\Software\Microsoft\Windows\CurrentVersion\Uninstall"; $roots += $r; $owner[$r] = $h.User }
    foreach ($r in $roots) {
        if (-not (Test-Path -LiteralPath $r)) { continue }
        foreach ($k in (Get-ChildItem -LiteralPath $r -ErrorAction SilentlyContinue)) {
            $p = Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue
            if (-not $p.DisplayName) { continue }
            [pscustomobject]@{
                Name = $p.DisplayName; Version = $p.DisplayVersion; Publisher = $p.Publisher; InstallDate = $p.InstallDate
                InstallLocation = $p.InstallLocation; Uninstall = $p.UninstallString; QuietUninstall = $p.QuietUninstallString
                Scope = $(if ($owner[$r]) { "User:$($owner[$r])" } else { 'Machine' }); KeyPath = $k.PSPath; KeyName = $k.PSChildName
            }
        }
    }
}

function Find-RemotePrograms {
    $progs = @(Get-InstalledPrograms)
    $script:Inv.Programs = $progs
    foreach ($p in $progs) {
        $t = Get-ToolMatch -Text @($p.Name, $p.InstallLocation) -Context @($p.Publisher, $p.Uninstall)
        if ($t) { Register-Detection $t 'Program' $p.Name $p.KeyPath $p }
    }
}

function Find-RemoteTasks {
    $tasks = @(Get-ScheduledTask -ErrorAction SilentlyContinue)
    $script:Inv.Tasks = $tasks
    foreach ($tk in $tasks) {
        $exes = @($tk.Actions | ForEach-Object { $_.Execute } | Where-Object { $_ })
        $taskArgs = @($tk.Actions | ForEach-Object { $_.Arguments } | Where-Object { $_ })
        $t = Get-ToolMatch -Text (@($tk.TaskName) + $exes) -Context (@($tk.TaskPath, $tk.Author) + $taskArgs)
        if ($t) { Register-Detection $t 'ScheduledTask' ($tk.TaskPath + $tk.TaskName) (($exes + $taskArgs) -join ' ') $tk }
    }
}

function Get-AutorunEntries {
    $keys = @(
        @{ Scope = 'HKLM';     Path = 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' }
        @{ Scope = 'HKLM';     Path = 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce' }
        @{ Scope = 'HKLM-x86'; Path = 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run' }
        @{ Scope = 'HKLM-x86'; Path = 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce' }
        @{ Scope = 'HKLM';     Path = 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run' }
    )
    foreach ($h in $script:UserHives) {
        foreach ($sub in 'Run','RunOnce','Policies\Explorer\Run') {
            $keys += @{ Scope = "User:$($h.User)"; Path = "$($h.Root)\Software\Microsoft\Windows\CurrentVersion\$sub" }
        }
    }
    foreach ($k in $keys) {
        if (-not (Test-Path -LiteralPath $k.Path)) { continue }
        $item = Get-Item -LiteralPath $k.Path -ErrorAction SilentlyContinue
        if (-not $item) { continue }
        foreach ($v in $item.GetValueNames()) {
            if ([string]::IsNullOrEmpty($v)) { continue }
            $data = [string]$item.GetValue($v)
            [pscustomobject]@{ Scope = $k.Scope; Key = $k.Path; Name = $v; Command = $data; Exe = (Get-ExecutablePath $data) }
        }
    }
}

function Get-StartupItems {
    $dirs = @(Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\StartUp')
    foreach ($p in $script:Profiles) { $dirs += Join-Path $p.Path 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup' }
    $shell = $null
    try { $shell = New-Object -ComObject WScript.Shell } catch {}
    foreach ($d in $dirs) {
        if (-not (Test-Path -LiteralPath $d)) { continue }
        foreach ($f in (Get-ChildItem -LiteralPath $d -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'desktop.ini' })) {
            $target = $null; $targetExe = $null
            if ($f.Extension -eq '.lnk' -and $shell) {
                try { $lnk = $shell.CreateShortcut($f.FullName); $targetExe = $lnk.TargetPath; $target = ("{0} {1}" -f $lnk.TargetPath, $lnk.Arguments).Trim() } catch {}
            } else { $targetExe = $f.FullName; $target = $f.FullName }
            [pscustomobject]@{ Path = $f.FullName; Target = $target; Exe = $targetExe; Created = $f.CreationTime }
        }
    }
}

function Find-RemoteAutoruns {
    $runs = @(Get-AutorunEntries)
    $script:Inv.Autoruns = $runs
    foreach ($e in $runs) {
        $t = Get-ToolMatch -Text (@($e.Name, $e.Exe) + (Get-FileMeta $e.Exe)) -Context @($e.Command, $e.Key)
        if ($t) { Register-Detection $t 'RunKey' ("{0}: {1}" -f $e.Scope, $e.Name) $e.Command ([pscustomobject]@{ Key = $e.Key; Name = $e.Name }) }
    }
    $start = @(Get-StartupItems)
    $script:Inv.Startup = $start
    foreach ($s in $start) {
        $t = Get-ToolMatch -Text @((Split-Path $s.Path -Leaf), $s.Exe) -Context @($s.Target)
        if ($t) { Register-Detection $t 'StartupItem' (Split-Path $s.Path -Leaf) $s.Path $s }
    }
}

function Find-RemoteFolders {
    $bases = @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramData, (Join-Path $env:SystemRoot 'Temp'), (Join-Path $env:SystemDrive 'Users\Public'))
    foreach ($p in $script:Profiles) {
        $bases += @("$($p.Path)\AppData\Local", "$($p.Path)\AppData\Roaming", "$($p.Path)\AppData\Local\Programs",
                    "$($p.Path)\AppData\Local\Temp", "$($p.Path)\AppData\LocalLow")
    }
    foreach ($b in ($bases | Where-Object { $_ } | Select-Object -Unique)) {
        if (-not (Test-Path -LiteralPath $b)) { continue }
        foreach ($d in (Get-ChildItem -LiteralPath $b -Directory -Force -ErrorAction SilentlyContinue)) {
            $t = Get-ToolMatch -Text @($d.Name) -Context @($d.FullName)
            if ($t) { Register-Detection $t 'Folder' $d.Name $d.FullName $null }
        }
    }
}

function Find-PortableExecutables {
    $targets = @(
        @{ Path = (Join-Path $env:SystemDrive 'Users\Public'); Depth = 3 }
        @{ Path = (Join-Path $env:SystemRoot 'Temp');           Depth = 2 }
        @{ Path = $env:ProgramData;                             Depth = 0 }
    )
    foreach ($p in $script:Profiles) {
        $targets += @(
            @{ Path = "$($p.Path)\Downloads"; Depth = 2 }, @{ Path = "$($p.Path)\Desktop"; Depth = 2 },
            @{ Path = "$($p.Path)\Documents"; Depth = 1 }, @{ Path = "$($p.Path)\AppData\Local\Temp"; Depth = 2 },
            @{ Path = "$($p.Path)\AppData\Roaming"; Depth = 0 }, @{ Path = "$($p.Path)\AppData\Local"; Depth = 0 }
        )
    }
    $tvFiles = @()
    foreach ($tg in $targets) {
        if (-not $tg.Path -or -not (Test-Path -LiteralPath $tg.Path)) { continue }
        $files = Get-ChildItem -LiteralPath $tg.Path -File -Force -Recurse -Depth $tg.Depth -ErrorAction SilentlyContinue |
                 Where-Object { $_.Extension -match '^\.(exe|msi|msix|scr)$' -and $_.Length -lt 400MB }
        foreach ($f in $files) {
            $meta = Get-FileMeta $f.FullName
            if ((@($f.Name) + $meta) -join ' ' -match '(?i)teamviewer') {
                $tvFiles += [pscustomobject]@{ File = $f.FullName; Product = ($meta -join ' / '); Modified = $f.LastWriteTime }
                continue
            }
            $t = Get-ToolMatch -Text (@($f.Name) + $meta) -Context @($f.FullName)
            if ($t) { Register-Detection $t 'File' $f.Name $f.FullName $f }
        }
    }
    if ($tvFiles -and -not $script:InVerify) {
        Add-Table 'TeamViewer executables in user folders' $tvFiles
        Add-Finding 'Low' 'TeamViewer' ("{0} TeamViewer executable(s) found in user folders" -f $tvFiles.Count) `
            'Left in place (protected). Could be your QuickSupport or one a scammer had the user download.' 'Confirm each one is your customized module.'
    }
}

function Find-RemoteFirewallRules {
    try { $rules = @(Get-NetFirewallRule -ErrorAction Stop) } catch { return }
    $apps = @{}
    foreach ($a in (Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue)) { $apps[[string]$a.InstanceID] = $a.Program }
    foreach ($r in $rules) {
        $prog = $apps[[string]$r.Name]
        $t = Get-ToolMatch -Text @($r.DisplayName, $prog) -Context @($r.Group, $r.Description)
        if ($t) { Register-Detection $t 'FirewallRule' $r.DisplayName $prog ([string]$r.Name) }
    }
}

function Find-RemotePrinters {
    try {
        foreach ($pr in (Get-Printer -ErrorAction Stop)) {
            $t = Get-ToolMatch -Text @($pr.Name, $pr.DriverName, $pr.PortName)
            if ($t) { Register-Detection $t 'Printer' $pr.Name $pr.DriverName $pr }
        }
    } catch {}
}

function Find-RemoteRegistryKeys {
    $roots = @('Registry::HKEY_LOCAL_MACHINE\SOFTWARE', 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node')
    foreach ($h in $script:UserHives) { $roots += "$($h.Root)\Software" }
    foreach ($r in $roots) {
        foreach ($k in (Get-ChildItem -LiteralPath $r -ErrorAction SilentlyContinue)) {
            $t = Get-ToolMatch -Text @($k.PSChildName)
            if ($t) { Register-Detection $t 'RegistryKey' $k.PSChildName $k.PSPath $null }
        }
    }
}

function Find-QuickAssist {
    $qa = @()
    try { $qa += @(Get-AppxPackage -AllUsers -Name 'MicrosoftCorporationII.QuickAssist' -ErrorAction Stop) } catch {}
    $cap = $null
    try { $cap = Get-WindowsCapability -Online -Name 'App.Support.QuickAssist*' -ErrorAction Stop | Where-Object { $_.State -eq 'Installed' } } catch {}
    $script:QuickAssistPresent = ($qa.Count -gt 0 -or $cap)
    if ($script:QuickAssistPresent) {
        $sev = 'Low'; $rec = 'Remove with -RemoveQuickAssist unless the client relies on it.'
        if ($RemoveQuickAssist) { $rec = 'Scheduled for removal.' }
        Add-Finding $sev 'Remote Access' 'Microsoft Quick Assist is installed' 'Built into Windows; a favorite of tech-support scammers.' $rec
    }
}

function Find-AttackerFiles {
    # HideUL / HideCursor anywhere in the usual drop locations, plus ScreenConnect's transfer folder in user profiles
    $evasion = @($script:Catalog | Where-Object { $_.Name -eq 'HideUL / HideCursor' })[0]
    $sc      = @($script:Catalog | Where-Object { $_.Name -eq 'ConnectWise ScreenConnect' })[0]
    $roots = @((Join-Path $env:SystemDrive 'Users'), $env:ProgramData, $env:ProgramFiles, ${env:ProgramFiles(x86)}, (Join-Path $env:SystemRoot 'Temp'),
               (Join-Path $env:SystemDrive 'Temp'), (Join-Path $env:SystemDrive 'PerfLogs')) | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique
    foreach ($r in $roots) {
        # cmd's dir is many times faster than Get-ChildItem on big profiles
        $hits = @(& cmd.exe /d /c "dir /s /b /a-d `"$r\hideul*`" `"$r\hidecursor*`" 2>nul")
        foreach ($h in $hits) {
            if ($h -notmatch '(?i)\\(hideul|hidecursor)[^\\]*\.(exe|dll|zip|7z|rar|msi)$' -or $h -match $script:HardSafeRx) { continue }
            if ($h -match '(?i)\\All Users\\') { continue }
            Register-Detection $evasion 'File' (Split-Path $h -Leaf) $h $null
        }
    }
    $dirs = @("$env:SystemDrive\", (Join-Path $env:SystemDrive 'Temp'))
    foreach ($p in $script:Profiles) { $dirs += @($p.Path, "$($p.Path)\Documents", "$($p.Path)\Desktop", "$($p.Path)\Downloads") }
    foreach ($b in $dirs) {
        foreach ($d in (Get-ChildItem -LiteralPath $b -Directory -Force -ErrorAction SilentlyContinue)) {
            if ($d.FullName -match $script:HardSafeRx) { continue }
            if ($d.Name -match '(?i)^(hideul|hidecursor)$') { Register-Detection $evasion 'Folder' $d.Name $d.FullName $null }
            elseif ($d.Name -match '(?i)^(screenconnect( client \([0-9a-f]+\))?|connectwise ?control)$') { Register-Detection $sc 'Folder' $d.Name $d.FullName $null }
        }
    }
}

function Find-ScreenConnectRegistry {
    # Pieces the ScreenConnect uninstaller can leave behind: Safe Mode entry, sc- link handler, event source, sign-in hooks
    $sc = @($script:Catalog | Where-Object { $_.Name -eq 'ConnectWise ScreenConnect' })[0]
    $rx = '(?i)screenconnect'
    if ($rx -and ('ScreenConnect' -match $script:HardSafeRx)) { return }   # allow-listed
    $cc = 'Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet'
    foreach ($r in "$cc\Control\SafeBoot\Network", "$cc\Control\SafeBoot\Minimal", "$cc\Services\EventLog\Application") {
        foreach ($k in (Get-ChildItem -LiteralPath $r -ErrorAction SilentlyContinue)) {
            if ($k.PSChildName -match '(?i)^screenconnect') { Register-Detection $sc 'RegistryKey' $k.PSChildName $k.PSPath $null }
        }
    }
    $cls = 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Classes'
    foreach ($k in (Get-Item -Path "$cls\sc-*" -ErrorAction SilentlyContinue)) {
        $cmd = (Get-ItemProperty -LiteralPath "$($k.PSPath)\shell\open\command" -ErrorAction SilentlyContinue).'(default)'
        if ($cmd -match $rx) { Register-Detection $sc 'RegistryKey' $k.PSChildName $k.PSPath $null }
    }
    foreach ($k in (Get-ChildItem -LiteralPath 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers' -ErrorAction SilentlyContinue)) {
        $clsid = "$cls\CLSID\$($k.PSChildName)"
        $dll = (Get-ItemProperty -LiteralPath "$clsid\InprocServer32" -ErrorAction SilentlyContinue).'(default)'
        if ("$dll" -match $rx) {
            Register-Detection $sc 'RegistryKey' "Sign-in screen hook $($k.PSChildName)" $k.PSPath $null
            Register-Detection $sc 'RegistryKey' "Sign-in screen hook class $($k.PSChildName)" $clsid $null
        }
    }
    $pk = @((Get-ItemProperty -LiteralPath "$cc\Control\Lsa" -ErrorAction SilentlyContinue).'Authentication Packages')
    $script:LsaBad = @($pk | Where-Object { $_ -match $rx })
    if ($script:LsaBad.Count -and -not $script:InVerify) {
        Add-Finding 'High' 'Persistence' 'ScreenConnect is hooked into the Windows sign-in process (LSA)' ($script:LsaBad -join ', ') $(if ($script:IsRemediate) { 'The entry is removed. Restart to unload it.' } else { 'Run in Remediate mode to remove.' })
    }
}

function Test-KnownAttacker {
    # Traces that this PC met the known attacker, even if the files are already gone. Runs BEFORE any blocking.
    $ids = @()
    foreach ($d in ($script:Detected | Where-Object { $_.Tool -eq 'ConnectWise ScreenConnect' })) {
        foreach ($m in [regex]::Matches("$($d.Name) $($d.Path)", '\(([0-9a-fA-F]{16})\)')) { $ids += $m.Groups[1].Value.ToLowerInvariant() }
    }
    foreach ($e in (Get-EventsX -LogName 'System' -Filter '(EventID=7045)' -Max 500)) {
        foreach ($m in [regex]::Matches([string](Get-EventData $e).ServiceName, '(?i)ScreenConnect Client \(([0-9a-f]{16})\)')) { $ids += $m.Groups[1].Value.ToLowerInvariant() }
    }
    $script:ScIds = @($ids | Select-Object -Unique)
    foreach ($i in $script:ScIds) {
        if ($i -in $script:KnownBadInstances) {
            $script:IocHits.Add("ScreenConnect ID $i")
            Add-Finding 'Critical' 'Remote Access' "ScreenConnect ID $i belongs to a known attacker" 'Matches an earlier incident or SOC alert.' 'Treat this PC as compromised: change passwords and consider reimaging.'
        }
    }
    foreach ($c in (Get-DnsClientCache -ErrorAction SilentlyContinue)) {
        $n = ([string]$c.Entry).TrimEnd('.').ToLowerInvariant()
        if ([string]$c.Data -in @('0.0.0.0', '127.0.0.1')) { continue }     # our own hosts-file block
        foreach ($k in $script:KnownBadHosts.Keys) {
            if ($n -eq $k -or $n.EndsWith(".$k")) {
                if ("DNS $n" -in $script:IocHits) { continue }
                $script:IocHits.Add("DNS $n")
                Add-Finding 'Critical' 'Network' "This PC recently looked up a known attacker server: $n" $script:KnownBadHosts[$k] 'Find out which program contacted it.'
            }
        }
    }
    foreach ($f in (Get-ChildItem -Path (Join-Path $env:SystemRoot 'Prefetch\*') -Include 'HIDEUL*.pf','HIDECURSOR.EXE*.pf' -Force -ErrorAction SilentlyContinue)) {
        $script:IocHits.Add("Ran: $($f.Name)")
        Add-Timeline $f.LastWriteTime "$(($f.Name -split '-')[0]) was run on this computer" 'Critical' 'Windows Prefetch' -AnyDate
        Add-Finding 'Critical' 'Attacker tool' "$(($f.Name -split '-')[0]) has been RUN on this PC (last about $($f.LastWriteTime.ToString('yyyy-MM-dd HH:mm')))" $f.FullName 'An attacker had hands-on access around this time.'
    }
    # Whose profile were the attacker's files in?
    $who = @($script:Detected | Where-Object { $_.Tool -in $script:HardTools -and $_.Path -match '(?i)^[a-z]:\\users\\([^\\]+)\\' } | ForEach-Object { [regex]::Match($_.Path, '(?i)^[a-z]:\\users\\([^\\]+)\\').Groups[1].Value } | Select-Object -Unique)
    foreach ($w in $who) {
        if ($w -in @('Public','Default')) { continue }
        $det = 'Not a local account (domain or Microsoft 365 user, or a deleted account).'
        $u = Get-LocalUser -Name $w -ErrorAction SilentlyContinue
        if ($u) {
            $adm = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction SilentlyContinue | Where-Object { $_.SID.Value -eq $u.SID.Value }).Count -gt 0
            $det = "Local account | Enabled: $($u.Enabled) | Administrator: $adm | Password set: $($u.PasswordLastSet) | Last logon: $($u.LastLogon)"
        }
        $pf = Get-Item -LiteralPath (Join-Path $env:SystemDrive "Users\$w") -Force -ErrorAction SilentlyContinue
        if ($pf) { $det += " | Profile created: $($pf.CreationTime)" }
        Add-Finding 'High' 'Accounts' "Attacker files were in the profile of '$w'" $det "If you did not create '$w', disable it. If it is real, reset its password everywhere it is used." `
            -Plain "The intruder's files were stored under the login '$w', so that login was probably being used by them."
    }
}

function Test-AgentCoverage {
    $want = [ordered]@{ 'Datto RMM' = 'cagservice|centrastage'; 'Datto EDR' = 'huntagent|infocyte|datto edr'; 'RocketCyber' = 'rocketagent|rocketcyber|rocket agent'; 'TeamViewer' = 'teamviewer' }
    $have = @(); $miss = @()
    foreach ($k in $want.Keys) {
        if (@($script:Inv.Services | Where-Object { "$($_.Name) $($_.DisplayName) $($_.PathName)" -match "(?i)$($want[$k])" }).Count) { $have += $k } else { $miss += $k }
    }
    $script:MissingAgents = $miss
    $script:SysInfo['GC Computers agents'] = "Installed: $($have -join ', ')$(if ($miss) { " | MISSING: $($miss -join ', ')" })"
    if ($miss) { Add-Finding 'Low' 'Coverage' "Not installed: $($miss -join ', ')" 'Matched by Windows service name.' 'Install the missing agent(s).' }
}

function Invoke-Discovery {
    param([switch]$Quiet)
    $steps = @(
        @{ N = 'Services';             S = { Find-RemoteServices } }
        @{ N = 'Processes';            S = { Find-RemoteProcesses } }
        @{ N = 'Installed programs';   S = { Find-RemotePrograms } }
        @{ N = 'Scheduled tasks';      S = { Find-RemoteTasks } }
        @{ N = 'Run keys / Startup';   S = { Find-RemoteAutoruns } }
        @{ N = 'Program/user folders'; S = { Find-RemoteFolders } }
        @{ N = 'Portable executables'; S = { Find-PortableExecutables } }
        @{ N = 'Firewall rules';       S = { Find-RemoteFirewallRules } }
        @{ N = 'Printers';             S = { Find-RemotePrinters } }
        @{ N = 'Registry keys';        S = { Find-RemoteRegistryKeys } }
        @{ N = 'Defender leftovers';   S = { Find-DefenderMalware; Find-MalwareReferences } }
        @{ N = 'Attacker files';       S = { Find-AttackerFiles } }
        @{ N = 'ScreenConnect hooks';  S = { Find-ScreenConnectRegistry } }
        @{ N = 'Disguised services';   S = { Find-DisguisedServices } }
    )
    foreach ($st in $steps) {
        $before = $script:Detected.Count
        try { & $st.S } catch { Write-Log "Discovery step '$($st.N)' error: $($_.Exception.Message)" 'WARN' }
        if (-not $Quiet) { Write-Log ("Scanned {0,-22} +{1} artifact(s)" -f $st.N, ($script:Detected.Count - $before)) }
    }
}

function Get-MalwareFolder([string]$Path) {
    # Returns the program's own top folder if the file lives under a dedicated app folder
    # (e.g. C:\Program Files\Agta Backup or %LOCALAPPDATA%\ComponentCache). Never returns shared/system folders.
    $bases = @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramData)
    foreach ($p in $script:Profiles) { $bases += @("$($p.Path)\AppData\Local", "$($p.Path)\AppData\Roaming", "$($p.Path)\AppData\Local\Programs", "$($p.Path)\AppData\LocalLow") }
    $cur = Split-Path $Path -Parent
    while ($cur) {
        $parent = Split-Path $cur -Parent
        if (-not $parent) { return $null }
        if (@($bases | Where-Object { $_ -and ($_.TrimEnd('\') -ieq $parent.TrimEnd('\')) }).Count -gt 0) {
            $leaf = Split-Path $cur -Leaf
            if ($leaf -match '(?i)^(microsoft|windows|common files|temp|packages|google|mozilla|intel|nvidia|amd|dell|hp|lenovo|adobe|apple|java|internet explorer|windowsapps|installer|package cache|regid\.|ssh|usoshared|programs|desktop|downloads|documents|comms|connecteddevicesplatform|d3dscache|crashdumps|publishers|virtualstore|history|identities)$') { return $null }
            if (Test-Protected $cur) { return $null }
            return $cur
        }
        $cur = $parent
    }
    return $null
}

function Find-DefenderMalware {
    # Files Microsoft Defender flagged that are STILL on disk. Behaviour detections often kill the process but leave the files.
    try { $dets = @(Get-MpThreatDetection -ErrorAction Stop) } catch { return }
    $names = @{}
    try { foreach ($t in (Get-MpThreat -ErrorAction SilentlyContinue)) { $names[[string]$t.ThreatID] = $t.ThreatName } } catch {}
    $folders = @{}
    foreach ($d in $dets) {
        $tname = $names[[string]$d.ThreatID]
        if (-not $tname) { $tname = "Threat ID $($d.ThreatID)" }
        $paths = @()
        foreach ($r in @($d.Resources)) {
            $s = [string]$r
            if ($s -match '(?i)\\GCC\\|GCC-CompromiseResponse|GCC-IR-Launcher') { continue }   # this toolkit
            $script:DefenderIOCs.Add([pscustomobject]@{ Time = $d.InitialDetectionTime; Threat = $tname; Resource = $s })
            foreach ($m in [regex]::Matches($s, '(?i)[A-Za-z]:\\[^|"<>*?]+?\.(exe|dll|scr|ps1|vbs|js|bat|cmd|msi|hta|lnk|jar)\b')) { $paths += $m.Value }
        }
        if ($d.ProcessName -and $d.ProcessName -ne 'Unknown') { $paths += $d.ProcessName }
        # Scheduled tasks named in the detection (e.g. file:_C:\WINDOWS\System32\Tasks\AgtaBackupAgentGuardian)
        foreach ($r in @($d.Resources)) {
            $m = [regex]::Match([string]$r, '(?i)\\System32\\Tasks\\(.+?)(?:->|$)')
            if (-not $m.Success) { continue }
            $rel  = $m.Groups[1].Value.Trim()
            $tn   = Split-Path $rel -Leaf
            $tp   = '\' + ($rel.Substring(0, $rel.Length - $tn.Length))
            $task = Get-ScheduledTask -TaskPath $tp -TaskName $tn -ErrorAction SilentlyContinue
            if ($task -and -not (Test-Protected "$tn $(($task.Actions | ForEach-Object { $_.Execute }) -join ' ')")) {
                Register-Detection $script:MalwareTool 'ScheduledTask' ($tp + $tn) (($task.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ' ') $task
                foreach ($a in $task.Actions) { if ($a.Execute) { $paths += [Environment]::ExpandEnvironmentVariables($a.Execute.Trim('"')) } }
            }
        }
        foreach ($p in ($paths | Select-Object -Unique)) {
            if ($p -match '(?i)^[a-z]:\\windows\\' -or (Test-Protected $p)) { continue }
            $folder = Get-MalwareFolder $p
            if ($folder -and (Test-Path -LiteralPath $folder)) { $folders[$folder] = $tname }   # folder can remain after Defender quarantines the .exe
            elseif (Test-Path -LiteralPath $p -PathType Leaf) { Register-Detection $script:MalwareTool 'File' (Split-Path $p -Leaf) $p $tname }
        }
    }
    foreach ($f in $folders.Keys) { Register-Detection $script:MalwareTool 'Folder' (Split-Path $f -Leaf) $f $folders[$f] }
}

function Find-MalwareReferences {
    # Anything that launches the Defender-flagged leftovers: services, processes, tasks, Run keys, startup items, uninstall entries
    $targets = @($script:Detected | Where-Object { $_.Category -eq 'Malware' -and $_.Type -in @('Folder','File') } | ForEach-Object { $_.Path })
    if (-not $targets.Count) { return }
    $hit = {
        param($s)
        if (-not $s) { return $false }
        $x = [Environment]::ExpandEnvironmentVariables([string]$s)
        foreach ($t in $targets) { if ($x.IndexOf($t, [StringComparison]::OrdinalIgnoreCase) -ge 0) { return $true } }
        return $false
    }
    foreach ($s in $script:Inv.Services)  { if (& $hit $s.PathName) { Register-Detection $script:MalwareTool 'Service' $s.Name $s.PathName $s } }
    foreach ($p in $script:Inv.Processes) { if (& $hit $p.ExecutablePath) { Register-Detection $script:MalwareTool 'Process' ("{0} (PID {1})" -f $p.Name, $p.ProcessId) $p.ExecutablePath $p } }
    foreach ($tk in $script:Inv.Tasks) {
        $a = (($tk.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ' ')
        if (& $hit $a) { Register-Detection $script:MalwareTool 'ScheduledTask' ($tk.TaskPath + $tk.TaskName) $a $tk }
    }
    foreach ($e in $script:Inv.Autoruns) { if (& $hit $e.Command) { Register-Detection $script:MalwareTool 'RunKey' ("{0}: {1}" -f $e.Scope, $e.Name) $e.Command ([pscustomobject]@{ Key = $e.Key; Name = $e.Name }) } }
    foreach ($s in $script:Inv.Startup)  { if (& $hit $s.Target) { Register-Detection $script:MalwareTool 'StartupItem' (Split-Path $s.Path -Leaf) $s.Path $s } }
    foreach ($p in $script:Inv.Programs) {
        # Never run a malware "uninstaller" - just remove its entry
        if ((& $hit $p.InstallLocation) -or (& $hit $p.Uninstall)) { Register-Detection $script:MalwareTool 'UninstallEntry' $p.Name $p.KeyPath $p }
    }
}

function Find-DisguisedServices {
    $rows = @()
    foreach ($s in $script:Inv.Services) {
        if (-not $s.PathName -or -not $s.DisplayName) { continue }
        $exe = Get-ExecutablePath $s.PathName
        if (-not $exe -or $exe -match '(?i)^[a-z]:\\windows\\') { continue }
        if ($s.DisplayName -notmatch '(?i)^(windows|microsoft|runtime broker|service host|host process|system |security |credential|svchost|win32|update service|defender)') { continue }
        if (Test-Protected "$($s.Name) $($s.PathName)") { continue }
        $sig = Get-SignatureInfo $exe
        if ($sig.Status -eq 'Valid' -and $sig.Signer -match '(?i)microsoft') { continue }
        $rows += [pscustomobject]@{ DisplayName = $s.DisplayName; RealServiceName = $s.Name; Program = $s.PathName; Signer = $sig.Signer; State = $s.State }
        Add-Finding 'Critical' 'Disguise' "Program disguised as Windows: '$($s.DisplayName)'" "Service $($s.Name) runs $($s.PathName) (signer: $(if ($sig.Signer) { $sig.Signer } else { 'none' }))" `
            $(if (Get-ToolMatch -Text @($s.Name, $s.PathName)) { 'Removed with the remote-access tool it belongs to.' } else { 'Investigate this program and remove it if it is not legitimate.' }) `
            -Plain "A background program calls itself '$($s.DisplayName)' so it looks like a normal part of Windows, but it is really '$exe'. Real Windows components do not live there. Disguising a program like this is a deliberate trick to avoid being noticed."
    }
    Add-Table 'Programs disguised as Windows' $rows
}

function Get-BlockTargets {
    # Servers to cut off: relay hosts in the tools' own configuration, live connections, and Defender download sources
    $targets = @{}
    $add = {
        param($v, $why)
        if (-not $v) { return }
        $v = ([string]$v).Trim().TrimEnd('.').ToLowerInvariant()
        if ($v -match '(^|\.)(microsoft\.com|windows\.com|windowsupdate\.com|office\.com|office365\.com|live\.com|azure\.com|msftncsi\.com|teamviewer\.com|datto\.com|centrastage\.net|google\.com|googleapis\.com|gstatic\.com|apple\.com)$') { return }
        if ($v -match '^(localhost|127\.|0\.0\.0\.0)') { return }
        if ($v -match '^\d{1,3}(\.\d{1,3}){3}$' -or $v -match '^[0-9a-f:]+:[0-9a-f:]+$') { if (-not (Test-PublicIP $v)) { return } }
        elseif ($v -notmatch '^[a-z0-9][a-z0-9\-\.]*\.[a-z]{2,}$') { return }
        if (-not $targets.ContainsKey($v)) { $targets[$v] = $why }
    }
    foreach ($i in $script:DefenderIOCs) {
        foreach ($m in [regex]::Matches($i.Resource, '(?i)\b(?:https?|ftp)://([^/:\s?"''<>]+)')) { & $add $m.Groups[1].Value "Download source in a malware detection by Microsoft Defender ($($i.Threat))" }
    }
    foreach ($d in ($script:Detected | Where-Object { $_.Type -in @('Service','ScheduledTask','RunKey') })) {
        $cmd = [string]$d.Path
        foreach ($m in [regex]::Matches($cmd, '(?i)[?&]h=([^&\s"'']+)')) { & $add $m.Groups[1].Value "Relay server that $($d.Tool) connects to" }
        foreach ($m in [regex]::Matches($cmd, '(?i)https?://([^/:\s?"''<>]+)')) { & $add $m.Groups[1].Value "Server address configured in $($d.Tool)" }
    }
    foreach ($d in ($script:Detected | Where-Object { $_.Type -eq 'Folder' -and $_.Tool -eq 'ConnectWise ScreenConnect' })) {
        foreach ($f in (Get-ChildItem -LiteralPath $d.Path -Filter '*.config' -File -Recurse -Depth 1 -Force -ErrorAction SilentlyContinue | Where-Object { $_.Length -lt 1MB })) {
            foreach ($m in [regex]::Matches([string](Get-Content -LiteralPath $f.FullName -Raw -ErrorAction SilentlyContinue), '(?i)(?:[?&]|&amp;)h=([^&\s"''<>]+)')) { & $add $m.Groups[1].Value "Relay server in $($d.Tool) settings" }
        }
    }
    foreach ($e in (Get-EventsX -LogName 'System' -Filter '(EventID=7045)' -Max 300)) {
        $ed = Get-EventData $e
        if (-not (Get-ToolMatch -Text @($ed.ServiceName, $ed.ImagePath))) { continue }
        foreach ($m in [regex]::Matches([string]$ed.ImagePath, '(?i)[?&]h=([^&\s"'']+)')) { & $add $m.Groups[1].Value "Relay server of a remote-control service installed $($e.TimeCreated.ToString('yyyy-MM-dd HH:mm'))" }
    }
    $pids = @{}
    foreach ($d in ($script:Detected | Where-Object { $_.Type -eq 'Process' -and $_.Data })) { $pids[[int]$d.Data.ProcessId] = $d.Tool }
    if ($pids.Count) {
        foreach ($c in (Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue)) {
            if ($pids.ContainsKey([int]$c.OwningProcess)) { & $add $c.RemoteAddress "Live connection from $($pids[[int]$c.OwningProcess]) at the time of the scan" }
        }
    }
    $script:BlockTargets = $targets
    $script:Relays = @($targets.Keys)
    if ($targets.Count) { Write-Log ("Intruder servers identified: {0}" -f ($targets.Keys -join ', ')) 'FIND' }
    foreach ($k in $script:KnownBadHosts.Keys) { & $add $k "Known attacker server ($($script:KnownBadHosts[$k]))" }
}

function Invoke-Containment {
    Write-Section 'Containment: cutting off remote access before anything else'
    $svcs  = @($script:Detected | Where-Object { $_.Type -eq 'Service' })
    $procs = @($script:Detected | Where-Object { $_.Type -eq 'Process' })

    # Work out IPs / hostnames to block (also used to show "would block" in Audit mode)
    $ips = New-Object System.Collections.Generic.List[string]
    $hostNames = @()
    foreach ($k in $script:BlockTargets.Keys) {
        $why = $script:BlockTargets[$k]
        if ($k -match '^\d{1,3}(\.\d{1,3}){3}$' -or $k -match ':') {
            $ips.Add($k)
            $script:Blocked.Add([pscustomobject]@{ Address = $k; Type = 'Internet address (IP)'; Why = $why; Status = '' })
        } else {
            $hostNames += $k
            $res = @()
            # Known-bad names nobody here contacted: block by name only. Their current IP may be shared hosting used by real sites.
            if ($why -notmatch '^Known attacker server') { try { $res = @(Resolve-DnsName -Name $k -DnsOnly -ErrorAction Stop | Where-Object { $_.IPAddress } | ForEach-Object { $_.IPAddress }) } catch {} }
            foreach ($r in $res) { if (Test-PublicIP $r) { $ips.Add($r) } }
            $script:Blocked.Add([pscustomobject]@{ Address = $k; Type = 'Web address (domain)'; Why = ($why + $(if ($res) { " | currently resolves to $($res -join ', ')" } else { '' })); Status = '' })
        }
    }
    $ipList = @($ips | Select-Object -Unique)

    if (-not $script:IsRemediate) {
        foreach ($b in $script:Blocked) { $b.Status = 'Not applied (Audit mode)' }
        Write-Log 'Audit mode: containment skipped (nothing stopped or blocked).' 'WARN'
        return
    }
    if (-not $svcs.Count -and -not $procs.Count -and -not $script:BlockTargets.Count) { Write-Log 'Nothing to contain.' 'OK'; return }

    foreach ($d in $svcs) {
        if (Stop-ServiceHard $d.Name) { Add-Action $d.Name 'Contain: stop + disable service' 'Success' $d.Tool }
        else { Add-Action $d.Name 'Contain: stop + disable service' 'Failed' "$($d.Tool) - still running" }
    }
    Stop-ToolProcesses 'containment'

    $fwOk = $false
    if ($ipList.Count) {
        try {
            New-NetFirewallRule -DisplayName "GCC-IR Block OUT $stamp" -Group 'GCC-IR Blocks' -Direction Outbound -RemoteAddress $ipList -Action Block -Profile Any -ErrorAction Stop | Out-Null
            New-NetFirewallRule -DisplayName "GCC-IR Block IN $stamp"  -Group 'GCC-IR Blocks' -Direction Inbound  -RemoteAddress $ipList -Action Block -Profile Any -ErrorAction Stop | Out-Null
            Add-Action ($ipList -join ', ') 'Contain: firewall block' 'Success' 'Windows Firewall rule group "GCC-IR Blocks"'
            $fwOk = $true
        } catch { Add-Action ($ipList -join ', ') 'Contain: firewall block' 'Failed' $_.Exception.Message }
    }
    $hostsOk = $false
    if ($hostNames.Count) {
        $hf = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
        $existing = @(Get-Content -LiteralPath $hf -ErrorAction SilentlyContinue)
        $new = foreach ($h in $hostNames) {
            if (-not ($existing | Where-Object { $_ -match "^\s*0\.0\.0\.0\s+$([regex]::Escape($h))(\s|$)" })) { "0.0.0.0`t$h`t# GCC-IR block $stamp" }
        }
        if ($new) {
            try { Add-Content -LiteralPath $hf -Value (@('') + @($new)) -Encoding ASCII -ErrorAction Stop; $null = & ipconfig.exe /flushdns 2>&1
                  Add-Action ($hostNames -join ', ') 'Contain: hosts-file block' 'Success'; $hostsOk = $true }
            catch { Add-Action ($hostNames -join ', ') 'Contain: hosts-file block' 'Failed' $_.Exception.Message }
        } else { $hostsOk = $true }
    }
    foreach ($b in $script:Blocked) {
        $b.Status = if ($b.Type -like 'Web*') { if ($hostsOk -or $fwOk) { 'Blocked' } else { 'Block failed' } } else { if ($fwOk) { 'Blocked' } else { 'Block failed' } }
    }
    if ($script:Blocked.Count) {
        Add-Finding 'Info' 'Containment' "Blocked $($script:Blocked.Count) attacker server address(es)" (($script:Blocked | ForEach-Object { "$($_.Address)" }) -join ', ') `
            'Add the same addresses to the client''s UniFi firewall so other computers are protected too.' `
            -Plain 'This computer can no longer talk to servers that attackers are known to use. The rules are in Windows Firewall under the group "GCC-IR Blocks".'
    }
}

function Get-PrimaryTools {
    # A tool only counts as present if something other than a leftover registry key / firewall rule / printer exists
    return @($script:Detected | Where-Object { $_.Type -notin @('RegistryKey','FirewallRule','Printer') } | Select-Object -ExpandProperty Tool -Unique)
}

function Add-ToolFindings {
    $primary = Get-PrimaryTools
    foreach ($g in ($script:Detected | Where-Object { $_.Tool -in $primary } | Group-Object Tool)) {
        $cat     = $g.Group[0].Category
        $name    = $g.Name
        $types   = ($g.Group | Group-Object Type | ForEach-Object { "$($_.Count) $($_.Name)" }) -join ', '
        $running = @($g.Group | Where-Object { $_.Type -eq 'Process' }).Count
        $copies  = @($g.Group | Where-Object { $_.Type -eq 'Service' }).Count
        $rec     = if ($script:IsRemediate) { 'Cut off and removed automatically - see "What we did".' } else { 'Run the tool in Remediate mode to remove it.' }
        switch ($cat) {
            'Malware' {
                $where  = ($g.Group | Where-Object { $_.Type -in @('Folder','File') } | ForEach-Object { $_.Path }) -join ', '
                $threat = ($g.Group | Where-Object { $_.Type -in @('Folder','File') } | ForEach-Object { [string]$_.Data } | Select-Object -Unique) -join ', '
                Add-Finding 'Critical' 'Malware' "Malicious files still on the computer: $where" "$threat | $types" $rec `
                    -Plain "Microsoft Defender identified these files as malicious ($threat) and stopped them from running at the time, but the files were still on the computer, along with whatever was set up to start them again. Malware like this can steal passwords, install other programs, or open the door for an outsider."
            }
            'Evasion' {
                $where = ($g.Group | Where-Object { $_.Type -in @('Folder','File','Process') } | ForEach-Object { $_.Path } | Select-Object -Unique) -join ', '
                Add-Finding 'Critical' 'Attacker tool' "HideUL / HideCursor found: $where" $types $rec `
                    -Plain "A small program attackers use to hide what they are doing on the screen was found$(if ($running) { ' and was running' }). It has no normal business use and means someone was controlling this computer."
            }
            'RMM' {
                Add-Finding 'High' 'Remote Access' "$name is installed (remote management software)" $types $rec `
                    -Plain "$name is software that IT companies use to fully control computers remotely. GC Computers does not use it, so it was put here by someone else and gives them complete control of this PC."
            }
            'Tunnel' {
                Add-Finding 'Medium' 'Remote Access' "$name is installed (network tunnel)" $types $rec `
                    -Plain "$name creates a private connection into this computer from the internet that goes around the normal firewall. Unless the client knowingly uses it, it should not be here."
            }
            default {
                $extra = ''
                if ($copies -gt 1) { $extra += " There were $copies separate copies installed, which usually means the intruder set up a backup way back in." }
                if ($running) { $extra += ' It was running when the scan started.' }
                Add-Finding 'High' 'Remote Access' "$name is installed (remote-control program)" $types $rec `
                    -Plain "$name is a remote-control program. GC Computers did not install it. Whoever set it up can see the screen and move the mouse and type from anywhere in the world, usually without the user knowing.$extra"
            }
        }
        foreach ($f in ($g.Group | Where-Object { $_.Type -eq 'Folder' })) {
            $it = Get-Item -LiteralPath $f.Path -Force -ErrorAction SilentlyContinue
            if ($it) { Add-Timeline $it.CreationTime "$name was installed on the computer (folder created: $($f.Path))" $(if ($cat -eq 'Malware') { 'Critical' } else { 'High' }) 'File system' -AnyDate }
        }
    }
    $rows = $script:Detected | Where-Object { $_.Tool -in $primary -or $_.Type -eq 'RegistryKey' } |
            Select-Object Tool, Category, Type, Name, Path
    Add-Table 'Detected remote-access artifacts' $rows
}
#endregion

#region ---------------------------------------------------------------- Evidence
function Save-Evidence {
    Write-Section 'Preserving evidence (before anything is deleted)'
    $evtDir = Join-Path $script:EvidenceDir 'EventLogs'
    New-Item -ItemType Directory -Path $evtDir -Force | Out-Null
    $logs = @('Security','System','Application',
              'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational',
              'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational',
              'Microsoft-Windows-PowerShell/Operational','Microsoft-Windows-Windows Defender/Operational',
              'Microsoft-Windows-TaskScheduler/Operational','Microsoft-Windows-Sysmon/Operational',
              'Microsoft-Windows-Bits-Client/Operational')
    $ok = 0
    $free = (Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$env:SystemDrive'" -ErrorAction SilentlyContinue).FreeSpace
    $script:LowDisk = ($null -ne $free -and $free -lt 3GB)
    if ($script:LowDisk) { Write-Log ("Only {0:N1} GB free: event log copies and ZIP skipped so the drive does not fill up" -f ($free / 1GB)) 'WARN'; $logs = @() }
    elseif ($SiteSweep -and -not (Get-PrimaryTools).Count -and -not $script:IocHits.Count) { $logs = @() }
    foreach ($l in $logs) {
        $f = Join-Path $evtDir (($l -replace '[\\/ ]', '_') + '.evtx')
        $null = & wevtutil.exe epl "$l" "$f" 2>&1
        if (Test-Path -LiteralPath $f) { $ok++ }
    }
    Write-Log "Exported $ok event log(s)" 'OK'

    # Remote tool logs/configs from detected folders (connection traces, IDs, etc.)
    $toolDir = Join-Path $script:EvidenceDir 'ToolLogs'
    $copied = 0
    foreach ($d in ($script:Detected | Where-Object { $_.Type -eq 'Folder' })) {
        $dest = Join-Path $toolDir (($d.Path -replace '^[A-Za-z]:\\', '') -replace '[\\/:*?"<>|]', '_')
        $files = Get-ChildItem -LiteralPath $d.Path -Recurse -File -Force -ErrorAction SilentlyContinue |
                 Where-Object { $_.Extension -match '^\.(log|trace|txt|conf|toml|ini|xml|json|cfg)$' -and $_.Length -lt 10MB } |
                 Select-Object -First 300
        foreach ($f in $files) {
            if (-not (Test-Path -LiteralPath $dest)) { New-Item -ItemType Directory -Path $dest -Force | Out-Null }
            $name = ($f.FullName.Substring($d.Path.Length).TrimStart('\') -replace '[\\/]', '__')
            try { Copy-Item -LiteralPath $f.FullName -Destination (Join-Path $dest $name) -Force -ErrorAction Stop; $copied++ } catch {}
        }
    }
    if ($copied) { Write-Log "Copied $copied remote-tool log/config file(s)" 'OK' }

    # Hashes of portable executables about to be deleted
    $hashRows = @(foreach ($d in ($script:Detected | Where-Object { $_.Type -eq 'File' })) {
        $h = $null; try { $h = (Get-FileHash -LiteralPath $d.Path -Algorithm SHA256 -ErrorAction Stop).Hash } catch {}
        [pscustomobject]@{ Tool = $d.Tool; File = $d.Path; SHA256 = $h }
    })
    foreach ($d in ($script:Detected | Where-Object { $_.Type -eq 'Folder' -and ($_.Category -eq 'Malware' -or $_.Tool -in $script:HardTools) })) {
        foreach ($f in (Get-ChildItem -LiteralPath $d.Path -Recurse -File -Force -ErrorAction SilentlyContinue | Select-Object -First 200)) {
            $h = $null; try { $h = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256 -ErrorAction Stop).Hash } catch {}
            $hashRows += [pscustomobject]@{ Tool = $d.Tool; File = $f.FullName; SHA256 = $h }
        }
    }
    if ($hashRows) { $hashRows | Export-Csv (Join-Path $script:EvidenceDir 'Deleted_Files_SHA256.csv') -NoTypeInformation; Add-Table 'Files to be deleted (SHA256 fingerprints)' $hashRows }
    if ($script:DefenderIOCs.Count) { $script:DefenderIOCs | Export-Csv (Join-Path $script:EvidenceDir 'Defender_Detections.csv') -NoTypeInformation }
    if ($script:Blocked.Count) { $script:Blocked | Export-Csv (Join-Path $script:EvidenceDir 'Blocked_Addresses.csv') -NoTypeInformation }

    # Misc
    $hosts = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
    if (Test-Path -LiteralPath $hosts) { Copy-Item -LiteralPath $hosts -Destination (Join-Path $script:EvidenceDir 'hosts.txt') -Force -ErrorAction SilentlyContinue }

    # Inventory snapshots
    $invDir = Join-Path $script:EvidenceDir 'Inventory'
    New-Item -ItemType Directory -Path $invDir -Force | Out-Null
    try {
        $script:Inv.Services  | Select-Object Name, DisplayName, State, StartMode, StartName, PathName, ProcessId | Export-Csv (Join-Path $invDir 'Services.csv') -NoTypeInformation
        $script:Inv.Processes | Select-Object ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine, CreationDate | Export-Csv (Join-Path $invDir 'Processes.csv') -NoTypeInformation
        $script:Inv.Programs  | Select-Object Name, Version, Publisher, InstallDate, Scope, InstallLocation, Uninstall | Export-Csv (Join-Path $invDir 'InstalledPrograms.csv') -NoTypeInformation
        $script:Inv.Autoruns  | Export-Csv (Join-Path $invDir 'RunKeys.csv') -NoTypeInformation
        $script:Inv.Startup   | Export-Csv (Join-Path $invDir 'StartupFolders.csv') -NoTypeInformation
        $script:Inv.Tasks     | ForEach-Object {
            [pscustomobject]@{ Path = $_.TaskPath; Name = $_.TaskName; State = $_.State; Author = $_.Author
                               Actions = (($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)".Trim() }) -join ' ; ') }
        } | Export-Csv (Join-Path $invDir 'ScheduledTasks.csv') -NoTypeInformation
        Get-NetTCPConnection -ErrorAction SilentlyContinue | Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess |
            Export-Csv (Join-Path $invDir 'TcpConnections.csv') -NoTypeInformation
        & ipconfig.exe /displaydns 2>$null | Out-File (Join-Path $invDir 'DnsCache.txt') -Encoding UTF8
    } catch { Write-Log "Inventory snapshot error: $($_.Exception.Message)" 'WARN' }
    Write-Log "Evidence folder: $script:EvidenceDir" 'OK'
}
#endregion

#region ---------------------------------------------------------------- Security audit
function Test-TeamViewer {
    Write-Section 'TeamViewer audit (protected - audited, not removed)'
    $dirs = @("$env:ProgramFiles\TeamViewer", "${env:ProgramFiles(x86)}\TeamViewer") | Where-Object { $_ -and (Test-Path -LiteralPath $_) }
    if (-not $dirs) { Write-Log 'TeamViewer not installed.'; return }

    foreach ($rk in 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\TeamViewer', 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\TeamViewer') {
        $p = Get-ItemProperty -LiteralPath $rk -ErrorAction SilentlyContinue
        if ($p -and $p.ClientID) {
            $hasPwd = [bool]($p.PSObject.Properties.Name -match 'SecurityPasswordAES|PermanentPassword')
            Write-Log ("TeamViewer ID {0}, version {1}, unattended password set: {2}" -f $p.ClientID, $p.Version, $hasPwd)
            $script:SysInfo['TeamViewer ID'] = "$($p.ClientID) (v$($p.Version))"
            break
        }
    }

    $tvEvid = Join-Path $script:EvidenceDir 'TeamViewer'
    New-Item -ItemType Directory -Path $tvEvid -Force | Out-Null
    $rows = @()
    foreach ($d in $dirs) {
        Get-ChildItem -LiteralPath $d -File -Force -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -match '(?i)^connections.*\.txt$|\.log$' -and $_.Length -lt 50MB } |
            ForEach-Object { Copy-Item -LiteralPath $_.FullName -Destination $tvEvid -Force -ErrorAction SilentlyContinue }
        $f = Join-Path $d 'Connections_incoming.txt'
        if (-not (Test-Path -LiteralPath $f)) { continue }
        foreach ($line in (Get-Content -LiteralPath $f -ErrorAction SilentlyContinue)) {
            $c = $line -split "`t"
            if ($c.Count -lt 4) { continue }
            $start = [datetime]::MinValue; $end = [datetime]::MinValue
            $fmts = [string[]]@('dd-MM-yyyy HH:mm:ss', 'MM-dd-yyyy HH:mm:ss', 'yyyy-MM-dd HH:mm:ss')
            [void][datetime]::TryParseExact($c[2].Trim(), $fmts, [Globalization.CultureInfo]::InvariantCulture, 'None', [ref]$start)
            [void][datetime]::TryParseExact($c[3].Trim(), $fmts, [Globalization.CultureInfo]::InvariantCulture, 'None', [ref]$end)
            if ($start -lt $script:Since) { continue }
            $id = ($c[0] -replace '\s', '')
            $afterHours = ($start.Hour -lt 7 -or $start.Hour -ge 20 -or $start.DayOfWeek -in @('Saturday','Sunday'))
            $trusted = if ($TrustedTeamViewerIds.Count) { [bool]($id -in $TrustedTeamViewerIds) } else { $null }
            $rows += [pscustomobject]@{
                Start = $start; End = $end; Minutes = $(if ($end -gt $start) { [math]::Round(($end - $start).TotalMinutes, 1) } else { '' })
                RemoteID = $id; RemoteName = $c[1]; LocalUser = $(if ($c.Count -gt 4) { $c[4] } else { '' })
                Type = $(if ($c.Count -gt 5) { $c[5] } else { '' }); AfterHours = $afterHours
                Trusted = $(if ($null -eq $trusted) { 'n/a' } elseif ($trusted) { 'Yes' } else { 'NO' })
            }
        }
    }
    $rows = @($rows | Sort-Object Start -Descending)
    foreach ($r in $rows) {
        if ($r.Trusted -eq 'NO') { Add-Timeline $r.Start "Someone connected through TeamViewer from an UNKNOWN device (ID $($r.RemoteID), name '$($r.RemoteName)') $(if ($r.Minutes) { "for $($r.Minutes) min" })" 'Critical' 'TeamViewer log' }
        elseif ($r.Trusted -eq 'Yes') { Add-Timeline $r.Start "GC Computers connected through TeamViewer (ID $($r.RemoteID)) $(if ($r.Minutes) { "for $($r.Minutes) min" })" 'Info' 'TeamViewer log' }
        else { Add-Timeline $r.Start "TeamViewer connection from ID $($r.RemoteID) ('$($r.RemoteName)') $(if ($r.Minutes) { "for $($r.Minutes) min" })" 'Medium' 'TeamViewer log' }
    }
    Add-Table "TeamViewer incoming sessions (last $DaysBack days)" $rows
    Write-Log ("{0} incoming TeamViewer session(s) in the last {1} days" -f $rows.Count, $DaysBack)
    if ($rows.Count -eq 0) { return }

    $ids = ($rows | Group-Object RemoteID | Sort-Object Count -Descending | ForEach-Object { "$($_.Name) x$($_.Count)" }) -join ', '
    if ($TrustedTeamViewerIds.Count) {
        $bad = @($rows | Where-Object { $_.Trusted -eq 'NO' })
        if ($bad.Count) {
            $badIds = ($bad | Group-Object RemoteID | ForEach-Object { "$($_.Name) ($($_.Group[0].RemoteName)) x$($_.Count)" }) -join ', '
            Add-Finding 'Critical' 'TeamViewer' "$($bad.Count) incoming TeamViewer session(s) from UNTRUSTED IDs" $badIds `
                'TeamViewer was likely the entry point. Rotate the unattended password, enforce TeamViewer account 2FA, enable the Allowlist (your company only) and check TeamViewer Management Console > Connection reports.' `
                -Plain 'TeamViewer itself was used to connect to this computer from devices that do not belong to GC Computers. That means someone else had the access details for TeamViewer on this PC, and it may be how they got in.'
        } else { Add-Finding 'Info' 'TeamViewer' 'All incoming TeamViewer sessions came from trusted IDs' $ids }
    } else {
        Add-Finding 'Medium' 'TeamViewer' "Review $($rows.Count) incoming TeamViewer session(s) - verify every ID is yours" $ids `
            'Re-run with -TrustedTeamViewerIds to auto-flag unknown IDs.'
    }
    $ah = @($rows | Where-Object { $_.AfterHours })
    if ($ah.Count) { Add-Finding 'Medium' 'TeamViewer' "$($ah.Count) TeamViewer session(s) outside business hours (before 7am / after 8pm / weekends)" (($ah | Select-Object -First 10 | ForEach-Object { "$($_.Start.ToString('yyyy-MM-dd HH:mm')) $($_.RemoteID)" }) -join '; ') }
}

function Test-AnyDeskTrace {
    $files = @()
    $files += Get-ChildItem -LiteralPath (Join-Path $env:ProgramData 'AnyDesk') -Filter 'connection_trace.txt' -Recurse -Force -ErrorAction SilentlyContinue
    foreach ($p in $script:Profiles) { $files += Get-ChildItem -LiteralPath "$($p.Path)\AppData\Roaming\AnyDesk" -Filter 'connection_trace.txt' -Recurse -Force -ErrorAction SilentlyContinue }
    $rows = foreach ($f in ($files | Where-Object { $_ })) {
        Get-Content -LiteralPath $f.FullName -ErrorAction SilentlyContinue | Where-Object { $_ -match '(?i)incoming' } | Select-Object -Last 50 |
            ForEach-Object { [pscustomobject]@{ Source = $f.FullName; Entry = ($_ -replace '\s{2,}', '  ') } }
    }
    if ($rows) {
        Add-Table 'AnyDesk incoming connection trace' $rows
        Add-Finding 'High' 'AnyDesk' "AnyDesk incoming connection records found ($(@($rows).Count))" 'Remote IDs and timestamps are in the report/evidence - give these to the client/insurer.'
    }
}

function Test-RemoteToolEvents {
    try {
        $provs = @((Get-WinEvent -ListLog Application -ErrorAction Stop).ProviderNames | Where-Object { Get-ToolMatch -Text @($_) })
        if (-not $provs) { return }
        $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = $provs; StartTime = $script:Since } -MaxEvents 300 -ErrorAction Stop)
        $rows = $ev | ForEach-Object { [pscustomobject]@{ Time = $_.TimeCreated; Provider = $_.ProviderName; Id = $_.Id; Message = ($_.Message -replace '\s+', ' ') } }
        if ($rows) {
            Add-Table 'Remote-tool events in Application log' $rows
            Add-Finding 'High' 'Remote Access' "Remote-tool activity logged in Application log ($(@($rows).Count) events)" (($provs | Select-Object -Unique) -join ', ')
        }
    } catch {}
}

function Test-LogonActivity {
    Write-Section "Logon & account activity (last $DaysBack days)"

    # RDP logons (type 10) - XPath filtered for speed
    $rdp = Get-EventsX -LogName 'Security' -Filter '(EventID=4624)' -DataFilter "*[EventData[Data[@Name='LogonType']='10']]" -Max 500
    $rdpRows = foreach ($e in $rdp) {
        $d = Get-EventData $e
        [pscustomobject]@{ Time = $e.TimeCreated; User = "$($d.TargetDomainName)\$($d.TargetUserName)"; SourceIP = $d.IpAddress; Workstation = $d.WorkstationName; Public = (Test-PublicIP $d.IpAddress) }
    }
    $rcm = Get-EventsX -LogName 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational' -Filter '(EventID=1149)' -Max 500
    $rdpRows = @($rdpRows) + @(foreach ($e in $rcm) {
        $d = Get-EventData $e
        [pscustomobject]@{ Time = $e.TimeCreated; User = "$($d.Param2)\$($d.Param1)"; SourceIP = $d.Param3; Workstation = '(RCM 1149 auth)'; Public = (Test-PublicIP $d.Param3) }
    })
    $rdpRows = @($rdpRows | Where-Object { $_ } | Sort-Object Time -Descending)
    foreach ($r in $rdpRows) { Add-Timeline $r.Time "Remote Desktop login as $($r.User) from $($r.SourceIP)$(if ($r.Public) { ' (an INTERNET address)' })" $(if ($r.Public) { 'Critical' } else { 'Medium' }) 'Windows Security log' }
    Add-Table 'Remote Desktop logons' $rdpRows
    if ($rdpRows.Count) {
        $pub = @($rdpRows | Where-Object { $_.Public })
        if ($pub.Count) { Add-Finding 'Critical' 'RDP' "RDP logons from PUBLIC IP addresses ($($pub.Count))" ((($pub | Select-Object -ExpandProperty SourceIP -Unique) -join ', ')) 'RDP is exposed to the internet or via a tunnel. Close it at the firewall/UniFi immediately and reset the affected passwords.' }
        else { Add-Finding 'Medium' 'RDP' "$($rdpRows.Count) RDP logon(s) from internal addresses" ((($rdpRows | Select-Object -ExpandProperty User -Unique) -join ', ')) 'Verify each one was expected.' }
    }

    # Failed logons
    $fail = Get-EventsX -LogName 'Security' -Filter '(EventID=4625)' -Max 5000
    if ($fail.Count) {
        $fRows = foreach ($e in $fail) { $d = Get-EventData $e; [pscustomobject]@{ IP = $d.IpAddress; User = $d.TargetUserName; Type = $d.LogonType } }
        $grp = $fRows | Group-Object IP | Sort-Object Count -Descending | ForEach-Object {
            [pscustomobject]@{ SourceIP = $_.Name; Failures = $_.Count; Public = (Test-PublicIP $_.Name); Accounts = (($_.Group.User | Select-Object -Unique | Select-Object -First 8) -join ', '); LogonTypes = (($_.Group.Type | Select-Object -Unique) -join ',') }
        }
        Add-Table 'Failed logons by source' $grp
        foreach ($g in $grp) {
            if ($g.Failures -ge 25 -and $g.Public) { Add-Finding 'Critical' 'Brute force' "Brute-force from public IP $($g.SourceIP) ($($g.Failures) failures)" "Accounts tried: $($g.Accounts)" 'Something is exposed (RDP/SMB). Block at firewall.' }
            elseif ($g.Failures -ge 25) { Add-Finding 'High' 'Brute force' "Repeated failed logons from $($g.SourceIP) ($($g.Failures))" "Accounts: $($g.Accounts)" }
        }
    }

    # Account / group changes
    $acct = Get-EventsX -LogName 'Security' -Filter '(EventID=4720 or EventID=4722 or EventID=4724 or EventID=4726 or EventID=4728 or EventID=4732 or EventID=4756)' -Max 500
    $names = @{ 4720 = 'User created'; 4722 = 'User enabled'; 4724 = 'Password reset'; 4726 = 'User deleted'; 4728 = 'Added to global group'; 4732 = 'Added to local group'; 4756 = 'Added to universal group' }
    $aRows = foreach ($e in $acct) {
        $d = Get-EventData $e
        $member = if ($d.MemberName -and $d.MemberName -ne '-') { $d.MemberName } elseif ($d.MemberSid) { $d.MemberSid } else { $d.TargetUserName }
        [pscustomobject]@{ Time = $e.TimeCreated; Event = $names[$e.Id]; Target = $member; Group = $(if ($e.Id -in 4728, 4732, 4756) { $d.TargetUserName } else { '' }); By = $d.SubjectUserName }
    }
    $aRows = @($aRows)
    Add-Table 'Account & group changes' $aRows
    foreach ($r in $aRows) {
        Add-Timeline $r.Time "Account change: $($r.Event) - $($r.Target)$(if ($r.Group) { " (group: $($r.Group))" }) by $($r.By)" $(if ($r.Event -eq 'User created' -or $r.Group -match '(?i)administrators') { 'High' } else { 'Low' }) 'Windows Security log'
        if ($r.Event -eq 'User created') { Add-Finding 'High' 'Accounts' "Local account created: $($r.Target)" "$($r.Time) by $($r.By)" 'Confirm this account is legitimate; disable/delete if not.' }
        elseif ($r.Group -match '(?i)administrators|remote desktop users|domain admins|enterprise admins') { Add-Finding 'High' 'Accounts' "$($r.Target) added to $($r.Group)" "$($r.Time) by $($r.By)" 'Confirm this was you.' }
    }

    # Log clearing
    $clr = @(Get-EventsX -LogName 'Security' -Filter '(EventID=1102)' -Max 50) + @(Get-EventsX -LogName 'System' -Filter '(EventID=104)' -Max 50)
    foreach ($e in $clr) { Add-Timeline $e.TimeCreated "The Windows $($e.LogName) activity log was ERASED" 'Critical' 'Windows event log' }
    foreach ($e in $clr) { Add-Finding 'Critical' 'Anti-forensics' "Event log CLEARED ($($e.LogName))" "$($e.TimeCreated)" 'Strong indicator of hands-on-keyboard intrusion. Consider reimaging.' }

    # New services
    $svc = Get-EventsX -LogName 'System' -Filter '(EventID=7045)' -Max 300
    $sRows = foreach ($e in $svc) {
        $d = Get-EventData $e
        $risk = ''
        if (Get-ToolMatch -Text @($d.ServiceName, $d.ImagePath)) { $risk = 'Remote tool' }
        elseif ($d.ImagePath -match '(?i)powershell|cmd(\.exe)?\s*/c|mshta|rundll32|\\temp\\|\\appdata\\|\\users\\public\\|%comspec%') { $risk = 'Suspicious path/command' }
        [pscustomobject]@{ Time = $e.TimeCreated; Service = $d.ServiceName; ImagePath = $d.ImagePath; Account = $d.AccountName; Risk = $risk }
    }
    $sRows = @($sRows)
    foreach ($r in $sRows) {
        $sev = if ($r.Risk -and -not (Test-Protected "$($r.Service) $($r.ImagePath)")) { 'High' } else { 'Info' }
        Add-Timeline $r.Time "New background service installed: '$($r.Service)'$(if ($r.Risk) { " [$($r.Risk)]" })" $sev 'Windows System log'
    }
    Add-Table 'Services installed' $sRows
    foreach ($r in ($sRows | Where-Object { $_.Risk })) {
        if (-not (Test-Protected "$($r.Service) $($r.ImagePath)")) { Add-Finding 'High' 'Persistence' "Service installed: $($r.Service) [$($r.Risk)]" "$($r.Time) - $($r.ImagePath)" }
    }

    # Scheduled task creation (if auditing enabled)
    $tk = Get-EventsX -LogName 'Security' -Filter '(EventID=4698)' -Max 200
    $tRows = foreach ($e in $tk) { $d = Get-EventData $e; [pscustomobject]@{ Time = $e.TimeCreated; Task = $d.TaskName; By = $d.SubjectUserName } }
    if ($tRows) { Add-Table 'Scheduled tasks created (Security 4698)' $tRows }

    # Software installed (MSI)
    $msi = Get-EventsX -LogName 'Application' -Filter "(EventID=11707 or EventID=1033) and Provider[@Name='MsiInstaller']" -Max 300
    $mRows = foreach ($e in $msi) { [pscustomobject]@{ Time = $e.TimeCreated; Message = (($e.Message -replace '\s+', ' ') -replace '^(.{0,220}).*$', '$1') } }
    foreach ($r in $mRows) {
        $sev = if (Get-ToolMatch -Text @($r.Message)) { 'High' } else { 'Info' }
        Add-Timeline $r.Time "Software installed: $(($r.Message -replace '^Product:\s*', '') -replace '\s+--.*$', '')" $sev 'Windows Installer log'
    }
    $progRecent = @($script:Inv.Programs | Where-Object { $_.InstallDate -match '^\d{8}$' -and ([datetime]::ParseExact($_.InstallDate, 'yyyyMMdd', $null) -ge $script:Since.Date) } |
                    Select-Object @{n='Installed';e={[datetime]::ParseExact($_.InstallDate,'yyyyMMdd',$null).ToString('yyyy-MM-dd')}}, Name, Version, Publisher, Scope)
    Add-Table "Programs installed in last $DaysBack days" $progRecent
    if ($mRows) { Add-Table 'MSI install events' $mRows }

    # PowerShell abuse: Windows itself logs script blocks it considers suspicious as 4104 at Warning level (Level=3)
    $ps = Get-EventsX -LogName 'Microsoft-Windows-PowerShell/Operational' -Filter '(EventID=4104) and (Level=3)' -Max 1000
    $pRows = foreach ($e in $ps) {
        if ($e.TimeCreated -ge $script:StartTime) { continue }
        $text = [string]$e.Properties[2].Value
        $path = [string]$e.Properties[4].Value
        if (Test-Protected $path) { continue }
        [pscustomobject]@{ Time = $e.TimeCreated; ScriptPath = $path; Snippet = (($text -replace '\s+', ' ') -replace '^(.{0,300}).*$', '$1') }
    }
    $pRows = @($pRows | Select-Object -First 60)
    foreach ($r in $pRows) { Add-Timeline $r.Time 'Windows flagged a suspicious PowerShell command' 'High' 'PowerShell log' }
    if ($pRows.Count) {
        Add-Table 'Suspicious PowerShell script blocks' $pRows
        Add-Finding 'Medium' 'PowerShell' "$($pRows.Count) PowerShell script block(s) flagged by Windows" 'Windows flags many normal admin scripts too. Review the table for anything that is not yours.'
    }
}

function Test-LocalAccounts {
    Write-Section 'Local accounts & privileged groups'
    try {
        $users = @(Get-LocalUser -ErrorAction Stop)
        $uRows = $users | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Enabled = $_.Enabled; LastLogon = $_.LastLogon; PasswordLastSet = $_.PasswordLastSet; PasswordRequired = $_.PasswordRequired; Description = $_.Description } }
        Add-Table 'Local user accounts' $uRows
        foreach ($u in $users) {
            if (-not $u.Enabled) { continue }
            if ($u.SID.Value -match '-501$') { Add-Finding 'High' 'Accounts' 'Guest account is ENABLED' '' 'Disable the Guest account.' }
            if ($u.SID.Value -match '-500$') { Add-Finding 'Medium' 'Accounts' "Built-in Administrator account ($($u.Name)) is enabled" '' 'Disable unless managed by LAPS.' }
            if (-not $u.PasswordRequired) { Add-Finding 'High' 'Accounts' "Enabled account '$($u.Name)' does not require a password" }
            if ($u.PasswordLastSet -and $u.PasswordLastSet -ge $script:Since) { Add-Finding 'Low' 'Accounts' "Password for '$($u.Name)' changed $($u.PasswordLastSet)" 'Confirm the change was legitimate.' }
        }
    } catch { Write-Log 'Get-LocalUser unavailable' 'WARN' }

    foreach ($g in @(@{ Sid = 'S-1-5-32-544'; N = 'Administrators' }, @{ Sid = 'S-1-5-32-555'; N = 'Remote Desktop Users' })) {
        $members = @()
        try { $members = @(Get-LocalGroupMember -SID $g.Sid -ErrorAction Stop | ForEach-Object { [pscustomobject]@{ Group = $g.N; Member = $_.Name; Type = $_.ObjectClass; Source = $_.PrincipalSource } }) }
        catch {
            try {
                $gname = (New-Object System.Security.Principal.SecurityIdentifier($g.Sid)).Translate([System.Security.Principal.NTAccount]).Value.Split('\')[-1]
                $raw = & net.exe localgroup "$gname" 2>$null
                $in = $false
                foreach ($l in $raw) {
                    if ($l -match '^-{5,}') { $in = $true; continue }
                    if ($in -and $l -and $l -notmatch 'command completed') { $members += [pscustomobject]@{ Group = $g.N; Member = $l.Trim(); Type = ''; Source = '' } }
                }
            } catch {}
        }
        Add-Table "Members of $($g.N)" $members
        if ($g.N -eq 'Remote Desktop Users' -and $members.Count) { Add-Finding 'Medium' 'Accounts' "Remote Desktop Users group has $($members.Count) member(s)" (($members.Member) -join ', ') 'Remove anyone who should not RDP in.' }
    }

    try {
        $q = & quser.exe 2>$null
        if ($q) { Add-Table 'Current sessions (quser)' ($q | ForEach-Object { [pscustomobject]@{ Line = $_ } }) }
    } catch {}
}

function Test-RemoteDesktopConfig {
    $ts  = Get-ItemProperty -LiteralPath 'Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Terminal Server' -ErrorAction SilentlyContinue
    $rdp = Get-ItemProperty -LiteralPath 'Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -ErrorAction SilentlyContinue
    $ra  = Get-ItemProperty -LiteralPath 'Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Remote Assistance' -ErrorAction SilentlyContinue
    $enabled = ($ts.fDenyTSConnections -eq 0)
    $script:SysInfo['RDP enabled'] = "$enabled (port $($rdp.PortNumber), NLA=$($rdp.UserAuthentication))"
    if ($enabled) {
        $sev = if ($rdp.UserAuthentication -eq 0) { 'High' } else { 'Medium' }
        $rec = if ($DisableRDP) { 'Will be disabled (-DisableRDP).' } else { 'Disable unless required (-DisableRDP). Never expose 3389 to the internet.' }
        Add-Finding $sev 'RDP' ("Remote Desktop is ENABLED" + $(if ($rdp.UserAuthentication -eq 0) { ' WITHOUT Network Level Authentication' } else { '' })) "Port $($rdp.PortNumber)" $rec
    }
    if ($rdp.PortNumber -and $rdp.PortNumber -ne 3389) { Add-Finding 'Medium' 'RDP' "RDP listening on non-standard port $($rdp.PortNumber)" 'Attackers sometimes move RDP to evade detection.' }
    if ($ra.fAllowToGetHelp -eq 1) { Add-Finding 'Low' 'RDP' 'Windows Remote Assistance is enabled' '' $(if ($DisableRDP) { 'Will be disabled.' } else { 'Disable with -DisableRDP.' }) }
}

function Test-Defender {
    Write-Section 'Antivirus / Defender'
    try { $st = Get-MpComputerStatus -ErrorAction Stop } catch {
        Add-Finding 'Info' 'Antivirus' 'Microsoft Defender not available (third-party AV such as Datto AV is likely active)' '' 'Run a full scan from the Datto AV / Datto EDR console.'
        return
    }
    $script:SysInfo['Defender'] = "Mode=$($st.AMRunningMode) RTP=$($st.RealTimeProtectionEnabled) SigAge=$($st.AntivirusSignatureAge)d Tamper=$($st.IsTamperProtected)"
    if ($st.AMRunningMode -eq 'Normal' -and -not $st.RealTimeProtectionEnabled) { Add-Finding 'High' 'Antivirus' 'Defender is primary AV but real-time protection is OFF' '' 'Re-enable real-time protection.' }
    if ($st.AMRunningMode -eq 'Normal' -and $st.AntivirusSignatureAge -gt 7) { Add-Finding 'Medium' 'Antivirus' "Defender signatures are $($st.AntivirusSignatureAge) days old" }

    try {
        $threats = @{}; foreach ($t in (Get-MpThreat -ErrorAction SilentlyContinue)) { $threats[[string]$t.ThreatID] = $t.ThreatName }
        $det = @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { $_.InitialDetectionTime -ge $script:Since })
        $dRows = @($det | ForEach-Object { [pscustomobject]@{ Time = $_.InitialDetectionTime; Threat = $threats[[string]$_.ThreatID]; Remediated = $_.ActionSuccess; Process = $_.ProcessName; User = $_.DomainUser; Resources = (($_.Resources | Select-Object -First 3) -join ' ; ') } } |
                   Where-Object { $_.Resources -notmatch '(?i)\\GCC\\|GCC-CompromiseResponse|GCC-IR-Launcher' } | Sort-Object Time)
        Add-Table 'Defender detections' $dRows
        foreach ($r in $dRows) {
            Add-Timeline $r.Time "Microsoft Defender caught '$($r.Threat)' - $($r.Resources)" $(if ($r.Remediated) { 'High' } else { 'Critical' }) 'Microsoft Defender'
        }
        foreach ($g in ($dRows | Group-Object Threat)) {
            $first = $g.Group[0]; $allOk = -not ($g.Group | Where-Object { -not $_.Remediated })
            Add-Finding $(if ($allOk) { 'High' } else { 'Critical' }) 'Malware' "Microsoft Defender detected '$($g.Name)' ($($g.Count)x, first $($first.Time.ToString('yyyy-MM-dd HH:mm')))" (($g.Group | ForEach-Object { $_.Resources } | Select-Object -Unique -First 3) -join ' | ') `
                $(if ($allOk) { 'Defender reported it as handled. Leftover files, if any, are listed separately and removed.' } else { 'Defender could NOT fully remove this. Investigate immediately.' }) `
                -Plain "Microsoft Defender, the virus protection built into Windows, caught malicious activity named '$($g.Name)'. $(if ($allOk) { 'It reported stopping it, but stopping one step of an attack does not mean the whole attack failed.' } else { 'It was NOT able to fully remove it.' })"
        }
    } catch {}

    try {
        $pref = Get-MpPreference -ErrorAction Stop
        $ex = @()
        foreach ($x in @($pref.ExclusionPath))      { if ($x) { $ex += [pscustomobject]@{ Type = 'Path'; Value = $x } } }
        foreach ($x in @($pref.ExclusionProcess))   { if ($x) { $ex += [pscustomobject]@{ Type = 'Process'; Value = $x } } }
        foreach ($x in @($pref.ExclusionExtension)) { if ($x) { $ex += [pscustomobject]@{ Type = 'Extension'; Value = $x } } }
        foreach ($x in @($pref.ExclusionIpAddress)) { if ($x) { $ex += [pscustomobject]@{ Type = 'IpAddress'; Value = $x } } }
        $exRows = foreach ($e in $ex) {
            $risk = 'Review'
            if (Test-Protected $e.Value) { $risk = 'Protected product' }
            elseif ($PSScriptRoot -and $e.Value.TrimEnd('\') -ieq $PSScriptRoot.TrimEnd('\')) { $risk = 'This toolkit (temporary, removed by launcher)' }
            elseif ($e.Value -match '^\s*N/A' ) { $risk = 'Hidden (no permission)' }
            elseif (($e.Type -eq 'Path' -and ((Test-UserWritablePath ($e.Value + '\')) -or $e.Value -match '^[A-Za-z]:\\?$')) -or
                    ($e.Type -eq 'Extension' -and $e.Value -match '(?i)^\.?(exe|dll|ps1|bat|vbs|js|scr|msi)$') -or
                    ($e.Type -eq 'Process' -and (Test-UserWritablePath $e.Value))) {
                $risk = 'Suspicious'
                if (-not $SiteSweep) { $script:ExclToRemove.Add($e) }
            }
            [pscustomobject]@{ Type = $e.Type; Value = $e.Value; Risk = $risk }
        }
        Add-Table 'Defender exclusions' $exRows
        foreach ($r in ($exRows | Where-Object { $_.Risk -eq 'Suspicious' })) {
            Add-Finding 'High' 'Antivirus' "Suspicious Defender exclusion ($($r.Type)): $($r.Value)" 'Attackers add exclusions to hide tools.' $(if ($script:IsRemediate -and -not $SiteSweep) { 'Will be removed.' } else { 'Remove it if it is not yours.' })
        }
    } catch {}

    $tamper = Get-EventsX -LogName 'Microsoft-Windows-Windows Defender/Operational' -Filter '(EventID=5001 or EventID=5010 or EventID=5012)' -Max 50
    foreach ($e in $tamper) {
        Add-Timeline $e.TimeCreated 'Microsoft Defender virus protection was turned OFF' 'High' 'Microsoft Defender'
        Add-Finding 'High' 'Antivirus' "Defender protection was disabled (event $($e.Id))" "$($e.TimeCreated)" -Plain 'The computer''s virus protection was switched off at some point. Attackers often do this before installing their tools.'
    }
}

function Register-StartupScript {
    param([string]$Type, [string]$Name, [string]$Command, $Data, [string]$ItemPath = '')
    $isRemoval = ($script:IsRemediate -and -not $SiteSweep)
    Register-Detection $script:ScriptTool $Type $Name $(if ($ItemPath) { $ItemPath } else { $Command }) $Data
    $files = @([regex]::Matches([string]$Command, '(?i)[A-Za-z]:\\[^"<>|*?]+?\.(js|jse|vbs|vbe|ps1|bat|cmd|hta|wsf|exe|dll)\b') | ForEach-Object { $_.Value } |
               Where-Object { $_ -notmatch '(?i)^[a-z]:\\windows\\' } | Select-Object -Unique)
    $where = @()
    $evid = Join-Path $script:EvidenceDir 'StartupScripts'
    foreach ($f in $files) {
        if (Test-Protected $f) { continue }
        if (Test-Path -LiteralPath $f -PathType Leaf) {
            # Preserve the script before it is deleted (Save-Evidence ran earlier)
            New-Item -ItemType Directory -Path $evid -Force | Out-Null
            $h = $null; try { $h = (Get-FileHash -LiteralPath $f -Algorithm SHA256 -ErrorAction Stop).Hash } catch {}
            Copy-Item -LiteralPath $f -Destination (Join-Path $evid ((Split-Path $f -Leaf) + '.txt')) -Force -ErrorAction SilentlyContinue
            Add-Content -LiteralPath (Join-Path $evid 'hashes.txt') -Value "$h  $f" -ErrorAction SilentlyContinue
        }
        $folder = Get-MalwareFolder $f
        if ($folder -and (Test-Path -LiteralPath $folder)) { Register-Detection $script:ScriptTool 'Folder' (Split-Path $folder -Leaf) $folder 'Hidden startup script'; $where += $folder }
        elseif (Test-Path -LiteralPath $f -PathType Leaf) { Register-Detection $script:ScriptTool 'File' (Split-Path $f -Leaf) $f 'Hidden startup script'; $where += $f }
    }
    Add-Finding 'Critical' 'Persistence' "Hidden startup script: $Name" $Command `
        $(if ($isRemoval) { "Removed automatically$(if ($where) { ' along with ' + ($where -join ', ') })." } elseif ($SiteSweep) { 'Report only. If it is not yours, run the tool on this PC with SiteSweep off to remove it.' } else { 'Run in Remediate mode to remove.' }) `
        -Plain 'Something was set up to secretly run a script every time this user logs in, using a Windows scripting tool with no window, from a hidden folder in the user''s profile. Legitimate software almost never does this; it is a common way for malware to keep itself running and reinstall the intruder''s tools.'
}

function Test-Persistence {
    Write-Section 'Persistence & backdoor checks'
    $ifeoRoot = 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
    $acc = @('sethc.exe','utilman.exe','osk.exe','narrator.exe','magnify.exe','displayswitch.exe','atbroker.exe')
    foreach ($k in (Get-ChildItem -LiteralPath $ifeoRoot -ErrorAction SilentlyContinue)) {
        $dbg = (Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue).Debugger
        if (-not $dbg) { continue }
        if ($k.PSChildName -in $acc) {
            Add-Finding 'Critical' 'Backdoor' "Accessibility backdoor: IFEO Debugger on $($k.PSChildName)" $dbg 'Gives a SYSTEM shell at the logon screen. Will be removed in Remediate mode.'
            $script:IfeoToFix.Add($k.PSPath)
        } elseif ($dbg -notmatch '(?i)vsjitdebugger|windbg|procexp') {
            Add-Finding 'High' 'Persistence' "IFEO Debugger hijack on $($k.PSChildName)" $dbg
            if (-not $SiteSweep) { $script:IfeoToFix.Add($k.PSPath) }
        }
    }

    $sys = Join-Path $env:SystemRoot 'System32'
    $refHashes = @{}
    foreach ($r in 'cmd.exe','WindowsPowerShell\v1.0\powershell.exe','explorer.exe','taskmgr.exe') {
        $p = Join-Path $sys $r; if ($r -eq 'explorer.exe') { $p = Join-Path $env:SystemRoot 'explorer.exe' }
        try { $refHashes[(Get-FileHash -LiteralPath $p -Algorithm SHA256 -ErrorAction Stop).Hash] = $r } catch {}
    }
    foreach ($a in $acc) {
        $p = Join-Path $sys $a
        if (-not (Test-Path -LiteralPath $p)) { continue }
        try {
            $h = (Get-FileHash -LiteralPath $p -Algorithm SHA256 -ErrorAction Stop).Hash
            if ($refHashes.ContainsKey($h)) {
                Add-Finding 'Critical' 'Backdoor' "$a has been REPLACED with $($refHashes[$h])" $p 'Logon-screen backdoor. Will run SFC repair in Remediate mode. Strongly consider reimaging.'
                $script:BinToRepair.Add($p)
            }
        } catch {}
    }

    $wl = Get-ItemProperty -LiteralPath 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction SilentlyContinue
    if ($wl.Shell -and $wl.Shell -notmatch '^\s*explorer\.exe\s*$') { Add-Finding 'High' 'Persistence' 'Winlogon Shell modified' $wl.Shell }
    if ($wl.Userinit -and $wl.Userinit -notmatch '(?i)^\s*[a-z]:\\windows\\system32\\userinit\.exe,?\s*$') { Add-Finding 'High' 'Persistence' 'Winlogon Userinit modified' $wl.Userinit }
    $win = Get-ItemProperty -LiteralPath 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows' -ErrorAction SilentlyContinue
    if ($win.AppInit_DLLs -and $win.LoadAppInit_DLLs -eq 1) { Add-Finding 'High' 'Persistence' 'AppInit_DLLs is active' $win.AppInit_DLLs }

    # WMI event subscriptions
    $cons = @()
    foreach ($cls in 'CommandLineEventConsumer','ActiveScriptEventConsumer') {
        $cons += @(Get-CimInstance -Namespace 'root\subscription' -ClassName $cls -ErrorAction SilentlyContinue)
    }
    $wRows = foreach ($c in $cons) {
        if ($c.Name -eq 'SCM Event Log Consumer') { continue }
        $cmd = ("{0} {1} {2}" -f $c.CommandLineTemplate, $c.ExecutablePath, $c.ScriptText).Trim()
        $sus = ((Get-ToolMatch -Text @($cmd)) -or $cmd -match '(?i)powershell|cmd\.exe|mshta|wscript|cscript|http|\\temp\\|\\appdata\\|frombase64|-enc')
        if ($sus -and (-not $SiteSweep -or (Get-ToolMatch -Text @($cmd)))) { $script:WmiToRemove.Add($c) }
        [pscustomobject]@{ Consumer = $c.Name; Class = $c.CimClass.CimClassName; Command = ($cmd -replace '\s+', ' '); Suspicious = $sus }
    }
    $wRows = @($wRows)
    if ($wRows.Count) {
        Add-Table 'WMI event consumers' $wRows
        foreach ($r in $wRows) { Add-Finding $(if ($r.Suspicious) { 'Critical' } else { 'Medium' }) 'Persistence' "WMI event consumer: $($r.Consumer)" $r.Command }
    }

    # Autoruns (Run keys, startup folders, non-Microsoft scheduled tasks, auto-start services)
    $aRows = @()
    foreach ($e in $script:Inv.Autoruns) {
        if (Test-Protected "$($e.Command)") { continue }
        $r = Get-CommandRisk -Command $e.Command -Exe $e.Exe
        if ($r.Reasons -match 'Script host') { Register-StartupScript 'RunKey' ("{0}: {1}" -f $e.Scope, $e.Name) $e.Command ([pscustomobject]@{ Key = $e.Key; Name = $e.Name }) }
        $sig = Get-SignatureInfo $e.Exe
        $aRows += [pscustomobject]@{ Type = 'Run key'; Location = $e.Scope; Name = $e.Name; Command = $e.Command; Signer = $sig.Signer; Risk = $r.Severity; Reasons = $r.Reasons }
    }
    foreach ($s in $script:Inv.Startup) {
        if (Test-Protected "$($s.Path) $($s.Target)") { continue }
        $r = Get-CommandRisk -Command $s.Target -Exe $s.Exe
        if ($r.Reasons -match 'Script host') { Register-StartupScript 'StartupItem' (Split-Path $s.Path -Leaf) $s.Target $s -ItemPath $s.Path }
        $sig = Get-SignatureInfo $s.Exe
        $aRows += [pscustomobject]@{ Type = 'Startup folder'; Location = (Split-Path $s.Path -Parent); Name = (Split-Path $s.Path -Leaf); Command = $s.Target; Signer = $sig.Signer; Risk = $r.Severity; Reasons = $r.Reasons }
    }
    foreach ($tk in ($script:Inv.Tasks | Where-Object { $_.TaskPath -notmatch '^\\Microsoft\\' })) {
        foreach ($act in $tk.Actions) {
            if (-not $act.Execute) { continue }
            $cmd = ("{0} {1}" -f $act.Execute, $act.Arguments).Trim()
            if (Test-Protected "$($tk.TaskName) $cmd") { continue }
            $exe = Get-ExecutablePath ('"' + [Environment]::ExpandEnvironmentVariables($act.Execute.Trim('"')) + '"')
            $r = Get-CommandRisk -Command $cmd -Exe $exe
            if ($r.Reasons -match 'Script host') { Register-StartupScript 'ScheduledTask' ($tk.TaskPath + $tk.TaskName) $cmd $tk }
            $sig = Get-SignatureInfo $exe
            $aRows += [pscustomobject]@{ Type = 'Scheduled task'; Location = $tk.TaskPath; Name = $tk.TaskName; Command = $cmd; Signer = $sig.Signer; Risk = $r.Severity; Reasons = $r.Reasons }
        }
    }
    foreach ($s in ($script:Inv.Services | Where-Object { $_.StartMode -eq 'Auto' -and $_.PathName })) {
        $exe = Get-ExecutablePath $s.PathName
        if (-not $exe -or $exe -match '(?i)^[a-z]:\\windows\\(system32|syswow64)\\svchost\.exe$') { continue }
        if (Test-Protected "$($s.Name) $($s.PathName)") { continue }
        if ($exe -match '(?i)^[a-z]:\\windows\\') {
            # Windows-folder services: only report if unsigned
            $sig = Get-SignatureInfo $exe
            if ($sig.Status -eq 'Valid' -or -not $sig.Exists) { continue }
        }
        $r = Get-CommandRisk -Command $s.PathName -Exe $exe
        if (-not $r.Severity -or $r.Severity -eq 'Low') { continue }
        $sig = Get-SignatureInfo $exe
        $aRows += [pscustomobject]@{ Type = 'Service'; Location = $s.StartName; Name = $s.Name; Command = $s.PathName; Signer = $sig.Signer; Risk = $r.Severity; Reasons = $r.Reasons }
    }
    Add-Table 'Autostart entries (non-Microsoft)' ($aRows | Sort-Object @{e={ switch ($_.Risk) { 'High' {0} 'Medium' {1} 'Low' {2} default {3} } }}, Type)
    foreach ($r in ($aRows | Where-Object { $_.Risk -in @('High','Medium') })) {
        if (Get-ToolMatch -Text @($r.Name, $r.Command)) { continue }   # already reported as a remote tool
        if ($r.Reasons -match 'Script host') { continue }                # reported by Register-StartupScript
        Add-Finding $r.Risk 'Persistence' "$($r.Type): $($r.Name)" "$($r.Reasons) | $($r.Command)" 'Investigate; remove if not legitimate.'
    }
}

function Test-NetworkActivity {
    Write-Section 'Network: connections, listeners, hosts, proxy'
    $procMap = @{}
    foreach ($p in $script:Inv.Processes) { $procMap[[int]$p.ProcessId] = $p }
    try { $conns = @(Get-NetTCPConnection -ErrorAction Stop) } catch { $conns = @() }

    $est = foreach ($c in ($conns | Where-Object { $_.State -eq 'Established' -and $_.RemoteAddress -notmatch '^(127\.|::1$|0\.0\.0\.0)' })) {
        $p = $procMap[[int]$c.OwningProcess]
        $path = if ($p) { $p.ExecutablePath } else { '' }
        $flag = ''
        if (-not (Test-Protected "$($p.Name) $path")) {
            if ($p -and (Test-ProcessIsTool $p)) { $flag = 'Remote tool' }
            elseif ($path -and (Test-PublicIP $c.RemoteAddress) -and (Test-UserWritablePath $path) -and (Get-SignatureInfo $path).Status -ne 'Valid') { $flag = 'Unsigned binary from user folder talking to internet' }
        }
        [pscustomobject]@{ Process = $(if ($p) { $p.Name } else { "PID $($c.OwningProcess)" }); PID = $c.OwningProcess; Remote = "$($c.RemoteAddress):$($c.RemotePort)"; Local = "$($c.LocalAddress):$($c.LocalPort)"; Public = (Test-PublicIP $c.RemoteAddress); Path = $path; Flag = $flag }
    }
    $est = @($est | Sort-Object @{e={ if ($_.Flag) { 0 } else { 1 } }}, Process)
    Add-Table 'Established TCP connections' $est
    foreach ($e in ($est | Where-Object { $_.Flag })) { Add-Finding 'High' 'Network' "$($e.Process) connected to $($e.Remote) [$($e.Flag)]" $e.Path }

    $lis = foreach ($c in ($conns | Where-Object { $_.State -eq 'Listen' -and $_.LocalAddress -in @('0.0.0.0','::') } | Sort-Object LocalPort -Unique)) {
        $p = $procMap[[int]$c.OwningProcess]
        [pscustomobject]@{ Port = $c.LocalPort; Process = $(if ($p) { $p.Name } else { "PID $($c.OwningProcess)" }); Path = $(if ($p) { $p.ExecutablePath } else { '' }) }
    }
    Add-Table 'Listening ports (all interfaces)' $lis
    foreach ($l in $lis) {
        if ($l.Port -in 5800, 5900, 5901, 5902, 5938, 7070, 6568, 3389) {
            if ($l.Port -eq 5938 -or (Test-Protected $l.Path)) { continue }
            if ($l.Port -eq 3389) { continue }  # covered by RDP config check
            Add-Finding 'High' 'Network' "Remote-control port $($l.Port) listening ($($l.Process))" $l.Path
        }
    }

    $hostsFile = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
    $entries = @(Get-Content -LiteralPath $hostsFile -ErrorAction SilentlyContinue | Where-Object { $_ -match '\S' -and $_ -notmatch '^\s*#' -and $_ -notmatch '# GCC-IR block' -and $_ -notmatch '^\s*(127\.0\.0\.1|::1)\s+localhost\s*$' })
    if ($entries.Count) {
        Add-Table 'Hosts file entries' ($entries | ForEach-Object { [pscustomobject]@{ Entry = $_ } })
        Add-Finding 'Medium' 'Network' "Hosts file has $($entries.Count) custom entr(y/ies)" (($entries | Select-Object -First 5) -join ' ; ') 'Check for redirects of banking/Microsoft/security domains.'
    }

    $wh = (& netsh.exe winhttp show proxy 2>$null) -join ' '
    if ($wh -and $wh -notmatch '(?i)direct access') { Add-Finding 'Medium' 'Network' 'System WinHTTP proxy is set' ($wh -replace '\s+', ' ') }
    foreach ($h in $script:UserHives) {
        $is = Get-ItemProperty -LiteralPath "$($h.Root)\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -ErrorAction SilentlyContinue
        if ($is.ProxyEnable -eq 1 -and $is.ProxyServer) { Add-Finding 'Medium' 'Network' "User $($h.User) has a proxy configured" $is.ProxyServer 'Verify; malicious proxies intercept browser traffic.' }
        if ($is.AutoConfigURL) { Add-Finding 'Medium' 'Network' "User $($h.User) has a PAC/auto-config URL" $is.AutoConfigURL }
    }

    try {
        $dns = Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction Stop | Where-Object { $_.ServerAddresses } |
               ForEach-Object { [pscustomobject]@{ Interface = $_.InterfaceAlias; DnsServers = ($_.ServerAddresses -join ', ') } }
        Add-Table 'DNS servers' $dns
    } catch {}
}
#endregion

#region ---------------------------------------------------------------- Remediation
function Stop-ServiceHard([string]$Name) {
    $null = & sc.exe config "$Name" start= disabled 2>&1
    $null = & sc.exe stop "$Name" 2>&1
    $deadline = (Get-Date).AddSeconds(20)
    do {
        Start-Sleep -Milliseconds 500
        $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    } while ($svc -and $svc.Status -ne 'Stopped' -and (Get-Date) -lt $deadline)
    if ($svc -and $svc.Status -ne 'Stopped') {
        $w = Get-CimInstance Win32_Service -Filter ("Name='{0}'" -f ($Name -replace "'", "\'")) -ErrorAction SilentlyContinue
        if ($w -and $w.ProcessId -gt 4) {
            $hp = Get-Process -Id $w.ProcessId -ErrorAction SilentlyContinue
            if ($hp -and $hp.ProcessName -ne 'svchost') { Stop-Process -Id $w.ProcessId -Force -ErrorAction SilentlyContinue }
        }
        Start-Sleep -Seconds 1
        $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    }
    return (-not $svc -or $svc.Status -eq 'Stopped')
}

function Stop-ToolProcesses([string]$Pass) {
    $folders = @($script:Detected | Where-Object { $_.Type -eq 'Folder' } | ForEach-Object { $_.Path.TrimEnd('\') + '\' })
    $malPaths = @($script:Detected | Where-Object { $_.Category -eq 'Malware' -and $_.Type -in @('Folder','File') } | ForEach-Object { $_.Path })
    foreach ($p in (Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)) {
        if ($p.ProcessId -eq $PID -or $p.ProcessId -le 4) { continue }
        $t = Test-ProcessIsTool $p
        $hit = [bool]$t
        if (-not $hit -and $p.ExecutablePath) {
            foreach ($f in $folders) { if ($p.ExecutablePath.StartsWith($f, [StringComparison]::OrdinalIgnoreCase)) { $hit = $true; break } }
        }
        if (-not $hit -and $p.CommandLine) {
            foreach ($m in $malPaths) { if ($p.CommandLine.IndexOf($m, [StringComparison]::OrdinalIgnoreCase) -ge 0) { $hit = $true; break } }
        }
        if (-not $hit) { continue }
        if (-not $t -and (Test-Protected "$($p.Name) $($p.ExecutablePath)")) { continue }   # $t is already checked against the protected list
        try { Stop-Process -Id $p.ProcessId -Force -ErrorAction Stop; Add-Action "$($p.Name) (PID $($p.ProcessId))" "Kill process [$Pass]" 'Success' $p.ExecutablePath }
        catch { if (Get-Process -Id $p.ProcessId -ErrorAction SilentlyContinue) { Add-Action "$($p.Name) (PID $($p.ProcessId))" "Kill process [$Pass]" 'Failed' $_.Exception.Message } }
    }
}

function Invoke-Uninstallers {
    foreach ($d in ($script:Detected | Where-Object { $_.Type -eq 'Program' })) {
        $p = $d.Data; $file = $null; $argStr = ''
        $guid = $null
        if ($p.KeyName -match '^\{[0-9A-Fa-f\-]{36}\}$') { $guid = $p.KeyName }
        elseif ($p.Uninstall -match '(?i)msiexec') { $guid = [regex]::Match($p.Uninstall, '\{[0-9A-Fa-f\-]{36}\}').Value }
        if ($guid) { $file = 'msiexec.exe'; $argStr = "/x $guid /qn /norestart REBOOT=ReallySuppress" }
        elseif ($p.QuietUninstall) { $file = Get-ExecutablePath $p.QuietUninstall; $argStr = Get-CommandRemainder $p.QuietUninstall }
        elseif ($p.Uninstall) {
            $file = Get-ExecutablePath $p.Uninstall
            $rest = Get-CommandRemainder $p.Uninstall
            if ($d.ToolRef.Silent) { $argStr = $d.ToolRef.Silent }
            elseif ($file -match '(?i)unins\d+\.exe$') { $argStr = "$rest /VERYSILENT /SUPPRESSMSGBOXES /NORESTART".Trim() }
            else { $argStr = "$rest /S".Trim() }
        }
        if (-not $file) { Add-Action $p.Name 'Uninstall' 'Skipped' 'No uninstall command'; continue }
        if ($file -ne 'msiexec.exe' -and -not (Test-Path -LiteralPath $file)) { Add-Action $p.Name 'Uninstall' 'Skipped' "Uninstaller missing: $file"; continue }
        try {
            $proc = if ($argStr) { Start-Process -FilePath $file -ArgumentList $argStr -PassThru -WindowStyle Hidden -ErrorAction Stop }
                    else { Start-Process -FilePath $file -PassThru -WindowStyle Hidden -ErrorAction Stop }
            if (-not $proc.WaitForExit(180000)) {
                try { $proc.Kill() } catch {}
                Add-Action $p.Name 'Uninstall' 'Failed' 'Timed out after 180s (manual cleanup will continue)'
            } else {
                $code = $proc.ExitCode
                if ($code -in 0, 1605, 1614, 1641, 3010) {
                    if ($code -in 1641, 3010) { $script:RebootNeeded = $true }
                    Add-Action $p.Name 'Uninstall' 'Success' "exit $code"
                } else { Add-Action $p.Name 'Uninstall' 'Failed' "exit $code ($file $argStr)" }
            }
        } catch { Add-Action $p.Name 'Uninstall' 'Failed' $_.Exception.Message }
        Start-Sleep -Seconds 2
    }
}

function Remove-PathForce([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return 'gone' }
    try { Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction Stop; return 'ok' } catch {}
    $null = & takeown.exe /f "$Path" /r /d y 2>&1
    $null = & icacls.exe "$Path" /grant "*S-1-5-32-544:F" /t /c /q 2>&1
    try { Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction Stop; return 'ok' } catch { return $_.Exception.Message }
}

function Invoke-Remediation {
    Write-Section 'Remediation'
    $primary = Get-PrimaryTools
    $leftKeys = @($script:Detected | Where-Object { $_.Type -eq 'RegistryKey' -and $_.Tool -in $script:HardTools })
    if (-not $primary.Count -and -not $leftKeys.Count) { Write-Log 'No remote-access tools to remove.' 'OK' }
    else {
        Write-Log ("Removing: {0}" -f $(if ($primary.Count) { $primary -join ', ' } else { 'ScreenConnect leftover settings' })) 'STEP'

        # 1. Disable + stop services (disabled first so recovery actions cannot restart them)
        foreach ($d in ($script:Detected | Where-Object { $_.Type -eq 'Service' })) {
            $cur = Get-Service -Name $d.Name -ErrorAction SilentlyContinue
            if (-not $cur -or ($cur.Status -eq 'Stopped' -and [string]$cur.StartType -eq 'Disabled')) { continue }   # already contained
            if (Stop-ServiceHard $d.Name) { Add-Action $d.Name 'Disable + stop service' 'Success' }
            else { Add-Action $d.Name 'Disable + stop service' 'Failed' 'Still running' }
        }
        # 2. Kill processes
        Stop-ToolProcesses 'pass 1'
        # 3. Vendor uninstallers
        Invoke-Uninstallers
        # 4. Kill anything relaunched by uninstallers/watchdogs
        Stop-ToolProcesses 'pass 2'
        # 5. Delete services
        foreach ($d in ($script:Detected | Where-Object { $_.Type -eq 'Service' })) {
            if (-not (Get-Service -Name $d.Name -ErrorAction SilentlyContinue)) { Add-Action $d.Name 'Delete service' 'Success' 'Removed by uninstaller'; continue }
            $out = & sc.exe delete "$($d.Name)" 2>&1
            if ($LASTEXITCODE -eq 0 -or $LASTEXITCODE -eq 1072) { Add-Action $d.Name 'Delete service' 'Success' $(if ($LASTEXITCODE -eq 1072) { 'Marked for deletion (reboot)' } else { '' }); if ($LASTEXITCODE -eq 1072) { $script:RebootNeeded = $true } }
            else { Add-Action $d.Name 'Delete service' 'Failed' ($out -join ' ') }
        }
        # 6. Scheduled tasks
        foreach ($d in ($script:Detected | Where-Object { $_.Type -eq 'ScheduledTask' })) {
            try { Unregister-ScheduledTask -TaskName $d.Data.TaskName -TaskPath $d.Data.TaskPath -Confirm:$false -ErrorAction Stop; Add-Action $d.Name 'Delete scheduled task' 'Success' }
            catch { if (Get-ScheduledTask -TaskName $d.Data.TaskName -TaskPath $d.Data.TaskPath -ErrorAction SilentlyContinue) { Add-Action $d.Name 'Delete scheduled task' 'Failed' $_.Exception.Message } else { Add-Action $d.Name 'Delete scheduled task' 'Success' 'Already gone' } }
        }
        # 7. Run keys
        foreach ($d in ($script:Detected | Where-Object { $_.Type -eq 'RunKey' })) {
            try { Remove-ItemProperty -LiteralPath $d.Data.Key -Name $d.Data.Name -Force -ErrorAction Stop; Add-Action $d.Name 'Delete Run value' 'Success' }
            catch { Add-Action $d.Name 'Delete Run value' 'Failed' $_.Exception.Message }
        }
        # 8. Startup items, portable files
        foreach ($d in ($script:Detected | Where-Object { $_.Type -in @('StartupItem','File') })) {
            $r = Remove-PathForce $d.Path
            if ($r -in @('ok','gone')) { Add-Action $d.Path "Delete $($d.Type)" 'Success' } else { Add-Action $d.Path "Delete $($d.Type)" 'Failed' $r; $script:RebootNeeded = $true }
        }
        # 9. Firewall rules / printers (only for tools actually present)
        foreach ($d in ($script:Detected | Where-Object { $_.Type -eq 'FirewallRule' })) {
            try { Remove-NetFirewallRule -Name $d.Data -ErrorAction Stop; Add-Action $d.Name 'Delete firewall rule' 'Success' } catch { Add-Action $d.Name 'Delete firewall rule' 'Failed' $_.Exception.Message }
        }
        foreach ($d in ($script:Detected | Where-Object { $_.Type -eq 'Printer' })) {
            try { Remove-Printer -Name $d.Name -ErrorAction Stop; Add-Action $d.Name 'Delete printer' 'Success' } catch { Add-Action $d.Name 'Delete printer' 'Failed' $_.Exception.Message }
            try { Remove-PrinterDriver -Name $d.Path -ErrorAction Stop; Add-Action $d.Path 'Delete printer driver' 'Success' } catch {}
        }
        # 10. Folders
        foreach ($d in ($script:Detected | Where-Object { $_.Type -eq 'Folder' } | Sort-Object { $_.Path.Length } -Descending)) {
            $r = Remove-PathForce $d.Path
            if ($r -in @('ok','gone')) { Add-Action $d.Path 'Delete folder' 'Success' } else { Add-Action $d.Path 'Delete folder' 'Failed' $r; $script:RebootNeeded = $true }
        }
        # 11. Registry: leftover uninstall entries + vendor keys (only for tools with a primary artifact)
        foreach ($d in ($script:Detected | Where-Object { $_.Type -in @('Program','UninstallEntry') })) {
            if (Test-Path -LiteralPath $d.Path) {
                try { Remove-Item -LiteralPath $d.Path -Recurse -Force -ErrorAction Stop; Add-Action $d.Name 'Delete leftover uninstall entry' 'Success' } catch { Add-Action $d.Name 'Delete leftover uninstall entry' 'Failed' $_.Exception.Message }
            }
        }
        foreach ($d in ($script:Detected | Where-Object { $_.Type -eq 'RegistryKey' -and ($_.Tool -in $primary -or $_.Tool -in $script:HardTools) })) {
            if (-not (Test-Path -LiteralPath $d.Path)) { continue }
            try { Remove-Item -LiteralPath $d.Path -Recurse -Force -ErrorAction Stop; Add-Action $d.Path 'Delete registry key' 'Success' } catch { Add-Action $d.Path 'Delete registry key' 'Failed' $_.Exception.Message }
        }
    }

    # ScreenConnect sign-in hook: take out only its own entry and never leave the Windows default (msv1_0) missing
    if ($script:LsaBad.Count) {
        $lsa = 'Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Lsa'
        try {
            $keep = [string[]]@((Get-ItemProperty -LiteralPath $lsa -ErrorAction Stop).'Authentication Packages' | Where-Object { $_ -and $_ -notin $script:LsaBad })
            if ($keep -contains 'msv1_0') {
                Set-ItemProperty -LiteralPath $lsa -Name 'Authentication Packages' -Value $keep -Type MultiString -ErrorAction Stop
                Add-Action ($script:LsaBad -join ', ') 'Remove sign-in hook' 'Success' "Kept: $($keep -join ', ')"
                $script:RebootNeeded = $true
            } else { Add-Action ($script:LsaBad -join ', ') 'Remove sign-in hook' 'Failed' 'Windows default msv1_0 not found in the list; left alone for a manual check' }
        } catch { Add-Action ($script:LsaBad -join ', ') 'Remove sign-in hook' 'Failed' $_.Exception.Message }
    }

    # Backdoors / persistence
    foreach ($k in $script:IfeoToFix) {
        try { Remove-ItemProperty -LiteralPath $k -Name 'Debugger' -Force -ErrorAction Stop; Add-Action $k 'Remove IFEO Debugger' 'Success' } catch { Add-Action $k 'Remove IFEO Debugger' 'Failed' $_.Exception.Message }
    }
    foreach ($b in $script:BinToRepair) {
        $out = & sfc.exe "/scanfile=$b" 2>&1
        Add-Action $b 'SFC repair replaced binary' $(if ($LASTEXITCODE -eq 0) { 'Success' } else { 'Failed' }) (($out | Where-Object { $_ -match '\S' } | Select-Object -Last 1) -replace "`0", '')
    }
    foreach ($c in $script:WmiToRemove) {
        try {
            Get-CimInstance -Namespace 'root\subscription' -ClassName '__FilterToConsumerBinding' -ErrorAction SilentlyContinue |
                Where-Object { $_.Consumer.Name -eq $c.Name } | ForEach-Object {
                    $fname = $_.Filter.Name
                    Remove-CimInstance -InputObject $_ -ErrorAction SilentlyContinue
                    Get-CimInstance -Namespace 'root\subscription' -ClassName '__EventFilter' -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq $fname } | Remove-CimInstance -ErrorAction SilentlyContinue
                }
            Remove-CimInstance -InputObject $c -ErrorAction Stop
            Add-Action $c.Name 'Remove WMI consumer + binding' 'Success'
        } catch { Add-Action $c.Name 'Remove WMI consumer + binding' 'Failed' $_.Exception.Message }
    }
    foreach ($e in $script:ExclToRemove) {
        try {
            switch ($e.Type) {
                'Path'      { Remove-MpPreference -ExclusionPath $e.Value -ErrorAction Stop }
                'Process'   { Remove-MpPreference -ExclusionProcess $e.Value -ErrorAction Stop }
                'Extension' { Remove-MpPreference -ExclusionExtension $e.Value -ErrorAction Stop }
            }
            Add-Action $e.Value "Remove Defender exclusion ($($e.Type))" 'Success'
        } catch { Add-Action $e.Value "Remove Defender exclusion ($($e.Type))" 'Failed' $_.Exception.Message }
    }

    if ($RemoveQuickAssist -and $script:QuickAssistPresent) {
        try { Get-AppxPackage -AllUsers -Name 'MicrosoftCorporationII.QuickAssist' -ErrorAction Stop | Remove-AppxPackage -AllUsers -ErrorAction Stop; Add-Action 'Quick Assist (Store app)' 'Remove' 'Success' } catch { Add-Action 'Quick Assist (Store app)' 'Remove' 'Failed' $_.Exception.Message }
        try { Get-AppxProvisionedPackage -Online -ErrorAction Stop | Where-Object { $_.DisplayName -eq 'MicrosoftCorporationII.QuickAssist' } | Remove-AppxProvisionedPackage -Online -ErrorAction Stop | Out-Null; Add-Action 'Quick Assist (provisioned)' 'Remove' 'Success' } catch {}
        try { Get-WindowsCapability -Online -Name 'App.Support.QuickAssist*' -ErrorAction Stop | Where-Object { $_.State -eq 'Installed' } | Remove-WindowsCapability -Online -ErrorAction Stop | Out-Null; Add-Action 'Quick Assist (capability)' 'Remove' 'Success' } catch {}
    }

    if ($DisableRDP) {
        try {
            Set-ItemProperty -LiteralPath 'Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name 'fDenyTSConnections' -Value 1 -Type DWord -ErrorAction Stop
            Set-ItemProperty -LiteralPath 'Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Remote Assistance' -Name 'fAllowToGetHelp' -Value 0 -Type DWord -ErrorAction SilentlyContinue
            Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object { $_.Group -in @('@FirewallAPI.dll,-28752','@FirewallAPI.dll,-33002') -or $_.DisplayGroup -in @('Remote Desktop','Remote Assistance') } |
                Disable-NetFirewallRule -ErrorAction SilentlyContinue
            Add-Action 'Remote Desktop + Remote Assistance' 'Disable' 'Success' 'Note: a GPO can re-enable RDP.'
        } catch { Add-Action 'Remote Desktop' 'Disable' 'Failed' $_.Exception.Message }
    }
}

function Invoke-Verification {
    Write-Section 'Verification re-scan'
    $initial   = $script:Detected.ToArray()
    $savedKeys = New-Object System.Collections.Generic.List[string]; foreach ($k in $script:DetectedKeys) { $savedKeys.Add($k) }
    $savedIocs = $script:DefenderIOCs.ToArray()
    $script:Detected.Clear(); $script:DetectedKeys.Clear()
    $script:InVerify = $true
    try { Find-RemoteServices; Find-RemoteProcesses; Find-RemotePrograms; Find-RemoteTasks; Find-RemoteAutoruns; Find-RemoteFolders; Find-PortableExecutables; Find-AttackerFiles; Find-ScreenConnectRegistry; Find-DefenderMalware }
    catch { Write-Log "Verification scan error: $($_.Exception.Message)" 'WARN' }
    $script:InVerify = $false
    $script:DefenderIOCs.Clear(); foreach ($i in $savedIocs) { $script:DefenderIOCs.Add($i) }
    $script:Remaining = @($script:Detected | Where-Object { $_.Type -ne 'RegistryKey' })
    if ($script:Remaining.Count) {
        $script:RebootNeeded = $true
        Add-Table 'Remaining after remediation' ($script:Remaining | Select-Object Tool, Type, Name, Path)
        Add-Finding 'High' 'Remediation' "$($script:Remaining.Count) item(s) survived removal" (($script:Remaining | Select-Object -ExpandProperty Tool -Unique) -join ', ') 'Reboot the workstation and run this tool again.' `
            -Plain 'A few pieces could not be removed while Windows was using them. They are already stopped and blocked, but the computer needs to be restarted and the tool run once more to finish the job.'
    } else { Write-Log 'Verification clean: no remote-access artifacts remain.' 'OK' }
    $script:Detected.Clear(); foreach ($d in $initial) { $script:Detected.Add($d) }
    $script:DetectedKeys.Clear(); foreach ($k in $savedKeys) { [void]$script:DetectedKeys.Add($k) }
}

function Invoke-DefenderScan {
    if ($DefenderScan -eq 'None') { return }
    if (-not $script:IsRemediate -and -not $defenderScanExplicit) { return }
    Write-Section "Microsoft Defender $DefenderScan scan"
    try { $st = Get-MpComputerStatus -ErrorAction Stop } catch { Add-Finding 'Info' 'Antivirus' 'Defender scan skipped (Defender not available)' '' 'Run a full scan from Datto AV / Datto EDR.'; return }
    if (-not $st.AMServiceEnabled) { Add-Finding 'Info' 'Antivirus' 'Defender scan skipped (service disabled)' '' 'Run a full scan from Datto AV / Datto EDR.'; return }
    try { Update-MpSignature -ErrorAction Stop; Add-Action 'Defender signatures' 'Update' 'Success' } catch { Add-Action 'Defender signatures' 'Update' 'Failed' $_.Exception.Message }
    $scanStart = Get-Date
    try {
        Write-Log 'Scanning... (Quick ~5-15 min, Full can take hours)' 'STEP'
        Start-MpScan -ScanType $(if ($DefenderScan -eq 'Full') { 'FullScan' } else { 'QuickScan' }) -ErrorAction Stop
        Add-Action "Defender $DefenderScan scan" 'Run' 'Success' ("{0:N1} min" -f ((Get-Date) - $scanStart).TotalMinutes)
        $new = @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { $_.InitialDetectionTime -ge $scanStart })
        foreach ($n in $new) { Add-Finding 'Critical' 'Malware' "Defender scan detected threat ID $($n.ThreatID)" (($n.Resources | Select-Object -First 3) -join ' ; ') }
        if (-not $new.Count) { Write-Log 'Defender scan: no threats found.' 'OK' }
    } catch { Add-Action "Defender $DefenderScan scan" 'Run' 'Failed' $_.Exception.Message }
}
#endregion

#region ---------------------------------------------------------------- Report
function ConvertTo-HtmlTable {
    param($Rows, [string]$Empty = 'None found.')
    $Rows = @($Rows | Where-Object { $null -ne $_ })
    if ($Rows.Count -eq 0) { return "<p class='muted'>$(Enc $Empty)</p>" }
    $cols = $Rows[0].PSObject.Properties.Name
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('<div class="tbl"><table><thead><tr>')
    foreach ($c in $cols) { [void]$sb.Append("<th>$(Enc $c)</th>") }
    [void]$sb.Append('</tr></thead><tbody>')
    foreach ($r in $Rows) {
        [void]$sb.Append('<tr>')
        foreach ($c in $cols) {
            $v = $r.$c
            if ($v -is [datetime]) { $v = $v.ToString('yyyy-MM-dd HH:mm:ss') }
            elseif ($v -is [array]) { $v = $v -join ', ' }
            $cell = Enc ([string]$v)
            if ($c -in @('Severity','Risk') -and $cell) { $cell = "<span class='sev $cell'>$cell</span>" }
            elseif ($c -eq 'Result') { $cell = "<span class='res-$cell'>$cell</span>" }
            elseif (($c -eq 'Trusted' -and $cell -eq 'NO') -or ($c -eq 'Flag' -and $cell) -or ($c -eq 'Public' -and $cell -eq 'True')) { $cell = "<b class='bad'>$cell</b>" }
            [void]$sb.Append("<td>$cell</td>")
        }
        [void]$sb.Append('</tr>')
    }
    [void]$sb.Append('</tbody></table></div>')
    return $sb.ToString()
}

function Get-PlainAction($a) {
    $t = $a.Target
    switch -Regex ($a.Action) {
        '^Contain: stop \+ disable service|^Disable \+ stop service' { return "Stopped the background program '$t' and prevented it from starting again." }
        '^Kill process'               { return "Closed the running program $t." }
        '^Contain: firewall block'    { return "Blocked this computer from communicating with these internet addresses: $t." }
        '^Contain: hosts-file block'  { return "Blocked this computer from reaching these web addresses: $t." }
        '^Uninstall'                  { return "Ran the uninstaller for '$t'." }
        '^Delete service'             { return "Removed the background service '$t' from Windows." }
        '^Delete scheduled task'      { return "Removed an automatic task ($t) that could have restarted or reinstalled it." }
        '^Delete Run value'           { return "Removed a startup entry ($t) so it no longer runs when someone logs in." }
        '^Delete StartupItem'         { return "Removed a startup shortcut ($t)." }
        '^Delete File'                { return "Deleted the file $t." }
        '^Delete folder'              { return "Deleted the folder $t." }
        '^Delete firewall rule'       { return "Removed a firewall exception ($t) the program had created for itself." }
        '^Delete printer'             { return "Removed a virtual printer or driver ($t) the program had added." }
        '^Delete leftover uninstall'  { return "Removed '$t' from the list of installed programs." }
        '^Delete registry key'        { return "Removed leftover settings ($t)." }
        '^Remove sign-in hook'        { return "Removed the remote-control program's hook into the Windows sign-in process ($t)." }
        '^Remove IFEO'                { return 'Removed a hidden backdoor that could open an administrator window at the Windows login screen.' }
        '^SFC repair'                 { return "Repaired a Windows system file that had been swapped out ($t)." }
        '^Remove WMI'                 { return "Removed a hidden automatic trigger ($t) that could run commands without anyone noticing." }
        '^Remove Defender exclusion'  { return "Removed an antivirus exception ($t) that could let malware hide." }
        '^Remove$'                    { return "Removed $t, Microsoft's built-in remote help app, which scammers often use." }
        '^Disable$'                   { return "Turned off $t so nobody can log in remotely that way." }
        '^Update$'                    { return "Updated Microsoft Defender's virus definitions." }
        '^Run$'                       { return "Ran a Microsoft Defender virus scan ($t)." }
        default                       { return "$($a.Action): $t" }
    }
}

function New-Report {
    Write-Section 'Building report'
    $order  = @{ Critical = 0; High = 1; Medium = 2; Low = 3; Info = 4 }
    $sorted = @($script:Findings | Sort-Object { $order[$_.Severity] }, Category)
    $cnt = @{}; foreach ($s in 'Critical','High','Medium','Low','Info') { $cnt[$s] = @($sorted | Where-Object { $_.Severity -eq $s }).Count }
    $script:Counts = $cnt
    $tools     = @(Get-PrimaryTools)
    $remote    = @($script:Detected | Where-Object { $_.Tool -in $tools -and $_.Category -ne 'Malware' } | Select-Object -ExpandProperty Tool -Unique)
    $malware   = @($script:Detected | Where-Object { $_.Category -eq 'Malware' -and $_.Type -in @('Folder','File') })
    $okCount   = @($script:Actions | Where-Object { $_.Result -eq 'Success' }).Count
    $failCount = @($script:Actions | Where-Object { $_.Result -eq 'Failed' }).Count
    $blockedOk = @($script:Blocked | Where-Object { $_.Status -eq 'Blocked' })
    $timeline  = @($script:Timeline | Sort-Object Time)
    $firstBad  = $timeline | Where-Object { $_.Severity -in @('Critical','High') } | Select-Object -First 1

    if ($cnt.Critical -gt 0 -or $script:Remaining.Count) { $vClass = 'v-crit'; $verdict = 'This computer was compromised - action is required' }
    elseif ($cnt.High -gt 0 -and -not $tools.Count) { $vClass = 'v-warn'; $verdict = 'Clean now - records of an earlier intrusion were found' }
    elseif ($cnt.High -gt 0) { $vClass = 'v-warn'; $verdict = 'Serious problems were found that need attention' }
    else { $vClass = 'v-ok'; $verdict = 'No signs of an intrusion were found' }
    $script:Verdict = $verdict

    # ---------- Plain-English summary
    $sum = New-Object System.Collections.Generic.List[string]
    if ($remote.Count) {
        $sum.Add("We found <b>$($remote.Count) remote-control program$(if ($remote.Count -gt 1) {'s'})</b> on this computer that GC Computers did not install: <b>$(Enc ($remote -join ', '))</b>. Programs like these let someone see the screen and control the mouse and keyboard from anywhere in the world.")
    }
    if ($malware.Count) {
        $sum.Add("Microsoft Defender had already caught malicious software, but its files were <b>still on the computer</b>: $(Enc (($malware | ForEach-Object { $_.Path }) -join ', ')).")
    }
    if ($firstBad) {
        $sum.Add("The earliest sign of trouble we found was on <b>$($firstBad.Time.ToString('dddd, MMMM d, yyyy \a\t h:mm tt'))</b>: $(Enc $firstBad.Event).")
    }
    $blockedOk = @($blockedOk | Where-Object { $tools.Count -or $script:Relays.Count -or $_.Why -notmatch '^Known attacker server' })
    if ($script:IsRemediate -and ($tools.Count -or $script:Relays.Count)) {
        $c = "Before doing anything else, the tool <b>cut the intruder off</b>: it stopped their programs"
        if ($blockedOk.Count) { $c += " and blocked this computer from talking to <b>$($blockedOk.Count) server address$(if ($blockedOk.Count -gt 1) {'es'}) the intruder used</b>" }
        $sum.Add("$c. It then saved a copy of the evidence and removed everything it found ($okCount step$(if ($okCount -ne 1) {'s'}) completed$(if ($failCount) { ", <b>$failCount could not be completed</b>" }))." )
    } elseif (-not $script:IsRemediate -and $tools.Count) {
        $sum.Add('This was a <b>check-only</b> run. Nothing was changed. Run it again in normal mode to remove what was found.')
    }
    if ($script:Remaining.Count -or $script:RebootNeeded) { $sum.Add('<b>A restart is needed</b> to finish removing a few pieces. After the restart the tool should be run once more to confirm the computer is clean.') }
    elseif ($script:IsRemediate -and $tools.Count) { $sum.Add('A final re-check found <b>nothing left behind</b>.') }
    if ($tools.Count -or $cnt.Critical) {
        $since = if ($firstBad) { $firstBad.Time.ToString('MMMM d') } else { 'the date of the intrusion' }
        $sum.Add("Because an outsider may have been able to see everything on this computer, <b>any password typed or saved on it since $since should be treated as known to them</b>. Those passwords need to be changed from a different, safe device.")
    }
    $cleanNow = (-not $tools.Count -and -not $script:Remaining.Count)
    if ($cleanNow -and ($cnt.Critical -or $cnt.High)) {
        $sum.Insert(0, '<b>This scan found no intruder software on the computer now.</b> The items below are records of the earlier intrusion (Windows and antivirus logs), kept so you have a full picture of what happened and when.')
    }
    if (-not $sum.Count) { $sum.Add('We checked for remote-control programs, malicious software, suspicious logins, hidden startup items and other common signs of an intrusion, and did not find anything that needs action.') }

    # ---------- Finding cards
    $sevLabel = @{ Critical = 'Critical'; High = 'High risk'; Medium = 'Worth checking'; Low = 'Low'; Info = 'For information' }
    $card = {
        param($f)
        $h = "<div class='finding f-$($f.Severity)'><div class='fhead'><span class='sev $($f.Severity)'>$($sevLabel[$f.Severity])</span> <b>$(Enc $f.Title)</b></div>"
        if ($f.Plain) { $h += "<p>$(Enc $f.Plain)</p>" }
        if ($f.Recommendation) { $h += "<p class='next'><b>What happens next:</b> $(Enc $f.Recommendation)</p>" }
        if ($f.Detail) { $h += "<p class='tech'>Technical detail: $(Enc $f.Detail)</p>" }
        return $h + '</div>'
    }
    $mainCards  = ($sorted | Where-Object { $_.Severity -in @('Critical','High','Medium') } | ForEach-Object { & $card $_ }) -join ''
    $minorCards = ($sorted | Where-Object { $_.Severity -in @('Low','Info') } | ForEach-Object { & $card $_ }) -join ''
    if (-not $mainCards) { $mainCards = "<p class='muted'>Nothing serious was found.</p>" }

    # ---------- Timeline
    $tlRows = $timeline | Select-Object -Last 200 | ForEach-Object {
        "<tr class='tl-$($_.Severity)'><td class='nowrap'>$($_.Time.ToString('ddd MMM d, yyyy h:mm tt'))</td><td><span class='dot $($_.Severity)'></span>$(Enc $_.Event)</td><td class='muted nowrap'>$(Enc $_.Source)</td></tr>"
    }
    $tlHtml = if ($tlRows) { "<div class='tbl'><table><thead><tr><th>When</th><th>What happened</th><th>Source</th></tr></thead><tbody>$($tlRows -join '')</tbody></table></div>" } else { "<p class='muted'>No notable events in the last $DaysBack days.</p>" }

    # ---------- Actions in plain English
    $actRows = $script:Actions | ForEach-Object {
        $res = switch ($_.Result) { 'Success' { 'Done' } 'Failed' { 'Could not complete' } default { 'Not needed' } }
        "<tr><td class='nowrap'>$($_.Time)</td><td>$(Enc (Get-PlainAction $_))$(if ($_.Result -eq 'Failed' -and $_.Detail) { "<div class='tech'>$(Enc $_.Detail)</div>" })</td><td class='res-$($_.Result) nowrap'>$res</td></tr>"
    }
    $actHtml = if ($actRows) { "<div class='tbl'><table><thead><tr><th>Time</th><th>What we did</th><th>Result</th></tr></thead><tbody>$($actRows -join '')</tbody></table></div>" } else { "<p class='muted'>$(if ($script:IsRemediate) { 'Nothing needed to be removed.' } else { 'Check-only run: no changes were made.' })</p>" }

    $blkHtml = if ($script:Blocked.Count) { ConvertTo-HtmlTable $script:Blocked } else { "<p class='muted'>No intruder servers were identified.</p>" }

    # ---------- Next steps
    $client = New-Object System.Collections.Generic.List[string]
    if ($tools.Count -or $cnt.Critical -or $cnt.High) {
        $client.Add('<b>Change your passwords from a different device</b> (phone or another computer), starting with email, banking and any work systems. Do not use this computer to do it until GC Computers says it is safe.')
        $client.Add('<b>Watch your bank and credit card accounts</b> for charges or transfers you do not recognize, and tell your bank if you see any.')
        $client.Add('If anyone called you claiming to be from Microsoft, your bank, or "tech support" and asked you to install something or visit a website, <b>tell GC Computers</b>. That is usually how this starts.')
        $client.Add('Going forward: <b>never let anyone connect to your computer unless you called GC Computers first.</b> Legitimate companies do not call you out of the blue about computer problems.')
    } else { $client.Add('No action needed. If something on the computer seems off, call GC Computers.') }

    $tech = New-Object System.Collections.Generic.List[string]
    if ($cnt.Critical -gt 0) { $tech.Add('Critical indicators: back up user data and <b>reimage</b>. Cleanup cannot prove the attacker is gone, and anything already stolen (passwords, files) stays stolen.') }
    $tech.Add('Microsoft 365: reset password, revoke sessions, review sign-in logs, MFA methods, inbox/forwarding rules and OAuth consents. Check Barracuda for outbound mail from the user.')
    if ($blockedOk.Count) { $tech.Add("Add the blocked addresses ($(Enc (($blockedOk | ForEach-Object { $_.Address }) -join ', '))) to the client's UniFi firewall/DNS block list (HostiFi) so other PCs are covered.") }
    $tech.Add('TeamViewer: confirm every incoming session ID; rotate the unattended password; enforce 2FA; enable the Allowlist (company only).')
    $tech.Add('Datto RMM: review the device Activity Log for Web Remote / jobs / file transfers; confirm 2FA for all Datto users.')
    $tech.Add('Check the other computers on this network with this tool. The same email or download often hits several people.')
    if ($script:RebootNeeded) { $tech.Add('<b>Reboot</b> and run the tool again to confirm clean.') }
    if (Get-NetFirewallRule -Group 'GCC-IR Blocks' -ErrorAction SilentlyContinue) { $tech.Add('Firewall blocks live in Windows Firewall group "GCC-IR Blocks". Remove later with: <code>Get-NetFirewallRule -Group ''GCC-IR Blocks'' | Remove-NetFirewallRule</code>. Hosts-file entries are tagged "# GCC-IR block".') }

    $sysRows = $script:SysInfo.GetEnumerator() | ForEach-Object { "<tr><td>$(Enc $_.Key)</td><td>$(Enc ([string]$_.Value))</td></tr>" }

    $tableHelp = @{
        'Detected remote-access artifacts'        = 'Every piece of unauthorized remote-control software or malware that was found (programs, services, folders, startup entries).'
        'Programs disguised as Windows'           = 'Background programs using Windows-sounding names to hide.'
        'Defender detections'                     = 'Everything Microsoft Defender caught recently.'
        'Remote Desktop logons'                   = 'Logins made with Windows Remote Desktop.'
        'Failed logons by source'                 = 'Failed password attempts, grouped by where they came from.'
        'Services installed'                      = 'Background programs added to Windows recently.'
        'Autostart entries (non-Microsoft)'       = 'Everything set to start automatically that is not part of Windows.'
        'Established TCP connections'             = 'What this computer was connected to over the network when the scan ran.'
        'Files to be deleted (SHA256 fingerprints)' = 'Unique fingerprints of every deleted file, so they can be looked up later.'
    }
    $details = New-Object System.Text.StringBuilder
    foreach ($k in $script:Tables.Keys) {
        $rows = @($script:Tables[$k])
        $help = if ($tableHelp.ContainsKey($k)) { "<p class='muted'>$(Enc $tableHelp[$k])</p>" } else { '' }
        [void]$details.Append("<details><summary>$(Enc $k) ($($rows.Count))</summary>$help$(ConvertTo-HtmlTable $rows)</details>")
    }

    $glossary = @(
        @('Remote-control program', 'Software that lets someone see and control a computer over the internet (for example ScreenConnect, AnyDesk). Legitimate when your IT company uses it, dangerous when someone else does.'),
        @('Malware', 'Malicious software: programs designed to steal information, spy, or damage a computer.'),
        @('Background service', 'A program Windows runs automatically in the background, even when nobody is logged in.'),
        @('Startup entry / scheduled task', 'Settings that make a program start by itself. Intruders use these so their software comes back after a restart.'),
        @('Firewall block', 'A rule that stops this computer from communicating with a specific internet address.'),
        @('Microsoft Defender', 'The antivirus protection built into Windows.'),
        @('Remote Desktop (RDP)', 'A Windows feature that lets someone log in to the computer over a network.'),
        @('Evidence', 'Copies of logs and records saved before anything was removed, in case they are needed later (insurance, law enforcement).')
    ) | ForEach-Object { "<tr><td><b>$(Enc $_[0])</b></td><td>$(Enc $_[1])</td></tr>" }

    $css = @'
*{box-sizing:border-box}body{font-family:"Segoe UI",Arial,sans-serif;background:#f3f5f8;color:#1f2933;margin:0;line-height:1.45}
.header{background:linear-gradient(90deg,#0b2239,#143a5c);color:#fff;padding:22px 32px}
.header h1{margin:0;font-size:21px;font-weight:600}.header .sub{opacity:.8;font-size:13px;margin-top:4px}
.wrap{padding:22px 32px;max-width:1300px;margin:auto}
.verdict{padding:14px 18px;border-radius:8px;font-size:18px;font-weight:600;margin-bottom:16px}
.v-crit{background:#fde8e8;color:#9b1c1c;border-left:6px solid #c81e1e}.v-warn{background:#fff4e5;color:#9a3412;border-left:6px solid #ea580c}.v-ok{background:#e7f8ee;color:#166534;border-left:6px solid #16a34a}
.cards{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:18px}
.card{background:#fff;border-radius:8px;padding:12px 18px;min-width:120px;box-shadow:0 1px 3px rgba(0,0,0,.08);border-top:4px solid #cbd5e1}
.card .n{font-size:26px;font-weight:700}.card .l{font-size:11px;text-transform:uppercase;color:#64748b;letter-spacing:.06em}
.c-Critical{border-top-color:#b91c1c}.c-High{border-top-color:#ea580c}.c-Medium{border-top-color:#ca8a04}
section{background:#fff;border-radius:8px;padding:18px 22px;margin-bottom:16px;box-shadow:0 1px 3px rgba(0,0,0,.06)}
h2{font-size:16px;margin:0 0 4px;color:#0b2239}.h2sub{color:#64748b;font-size:13px;margin:0 0 12px}
.summary p{font-size:15px;margin:0 0 10px}
.finding{border:1px solid #e5e9f0;border-left:5px solid #94a3b8;border-radius:6px;padding:10px 14px;margin-bottom:10px}
.f-Critical{border-left-color:#b91c1c;background:#fffafa}.f-High{border-left-color:#ea580c}.f-Medium{border-left-color:#ca8a04}.f-Low{border-left-color:#2563eb}.f-Info{border-left-color:#64748b}
.finding p{margin:6px 0;font-size:14px}.fhead{font-size:14.5px}.next{color:#0b2239}
.tech{color:#64748b;font-size:12px;font-family:Consolas,monospace;word-break:break-word}
.tbl{max-height:560px;overflow:auto;border:1px solid #e5e9f0;border-radius:6px}
table{border-collapse:collapse;width:100%;font-size:13px}th{background:#eef2f7;text-align:left;padding:7px 9px;position:sticky;top:0;z-index:1}
td{padding:6px 9px;border-top:1px solid #edf0f4;vertical-align:top;word-break:break-word}.nowrap{white-space:nowrap}
.kv td:first-child{width:200px;color:#64748b;white-space:nowrap}
.sev{display:inline-block;padding:2px 9px;border-radius:10px;font-size:11px;font-weight:700;color:#fff;margin-right:4px}
.Critical{background:#b91c1c}.High{background:#ea580c}.Medium{background:#ca8a04}.Low{background:#2563eb}.Info{background:#64748b}
.dot{display:inline-block;width:9px;height:9px;border-radius:50%;margin-right:8px}
.tl-Critical td{background:#fff5f5}.tl-High td{background:#fffaf3}
.res-Success{color:#15803d;font-weight:600}.res-Failed{color:#b91c1c;font-weight:600}.res-Skipped{color:#64748b}
.bad{color:#b91c1c}.muted{color:#64748b;font-size:13px;margin:4px 0}
details{margin-bottom:8px}details summary{cursor:pointer;font-weight:600;color:#143a5c;padding:6px 0}
ol li{margin-bottom:8px;font-size:14px}code{background:#eef2f7;padding:1px 5px;border-radius:4px;font-size:12px}
.cols{display:flex;gap:16px;flex-wrap:wrap}.cols>section{flex:1;min-width:340px}
.legend span{margin-right:14px;font-size:12.5px;color:#475569}
.footer{color:#64748b;font-size:12px;text-align:center;padding:10px 32px 30px}
@media print{.tbl{max-height:none;overflow:visible}details{display:block}details>*{display:block}body{background:#fff}}
'@
    $cards = ($('Critical','High','Medium') | ForEach-Object { "<div class='card c-$_'><div class='n'>$($cnt[$_])</div><div class='l'>$($sevLabel[$_])</div></div>" }) -join ''
    $cards += "<div class='card'><div class='n'>$($remote.Count)</div><div class='l'>Remote-control programs</div></div>"
    $cards += "<div class='card'><div class='n'>$($malware.Count)</div><div class='l'>Malware leftovers</div></div>"
    $cards += "<div class='card'><div class='n'>$($blockedOk.Count)</div><div class='l'>Addresses blocked</div></div>"
    if ($script:IsRemediate) { $cards += "<div class='card'><div class='n'>$okCount</div><div class='l'>Steps completed</div></div>" }

    $html = @"
<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Security Incident Report - $(Enc $env:COMPUTERNAME)</title><style>$css</style></head><body>
<div class="header"><h1>GC Computers, Inc. &mdash; Computer Security Incident Report</h1>
<div class="sub">Computer: $(Enc $env:COMPUTERNAME) &bull; $(Get-Date -Format 'dddd, MMMM d, yyyy h:mm tt') &bull; $(if ($script:IsRemediate) { 'Cleanup run' } else { 'Check-only run' }) &bull; Looked back $DaysBack days &bull; Tool v$script:ToolVersion</div></div>
<div class="wrap">
<div class="verdict $vClass">$(Enc $verdict)</div>
<div class="cards">$cards</div>

<section class="summary"><h2>Summary</h2><p class="h2sub">What happened and what was done, in plain English.</p>$(($sum | ForEach-Object { "<p>$_</p>" }) -join '')</section>

<div class="cols">
<section><h2>What you should do now</h2><p class="h2sub">For the computer's user / business owner.</p><ol>$(($client | ForEach-Object { "<li>$_</li>" }) -join '')</ol></section>
<section><h2>GC Computers follow-up</h2><p class="h2sub">Technician checklist.</p><ol>$(($tech | ForEach-Object { "<li>$_</li>" }) -join '')</ol></section>
</div>

<section><h2>Timeline</h2><p class="h2sub">Events in the order they happened. Red rows are the most important.</p>
<div class="legend"><span><span class="dot Critical"></span>Critical</span><span><span class="dot High"></span>High risk</span><span><span class="dot Medium"></span>Worth checking</span><span><span class="dot Info"></span>Normal activity</span></div>$tlHtml</section>

<section><h2>What we found</h2><p class="h2sub">Each problem, what it means, and what happens next.</p>$mainCards
$(if ($minorCards) { "<details><summary>Other notes ($(@($sorted | Where-Object { $_.Severity -in @('Low','Info') }).Count))</summary>$minorCards</details>" })</section>

<section><h2>Servers we blocked</h2><p class="h2sub">Internet addresses the intruder's software used. This computer can no longer contact them.</p>$blkHtml</section>

<section><h2>What we did</h2><p class="h2sub">Every change made to this computer, in order.</p>$actHtml</section>

<section><h2>Glossary</h2><table class="kv">$($glossary -join '')</table></section>

<section><h2>Technical details</h2><p class="h2sub">Raw data for the technician. Click a heading to expand.</p>
<details><summary>System information</summary><table class="kv">$($sysRows -join '')</table></details>
$($details.ToString())
<p class="muted">Evidence (event logs, program logs, file fingerprints) was saved before anything was removed: <b>$(Enc $script:EvidenceDir)</b></p></section>
</div>
<div class="footer">Prepared by GC Computers, Inc. &bull; 304-476-2224 &bull; Approved tools left in place: TeamViewer, Datto RMM, Datto AV, Datto EDR, Datto Backup$(if ($AllowList.Count) { ', ' + (Enc ($AllowList -join ', ')) })</div>
</body></html>
"@
    # ================= CLIENT REPORT (plain English, no technical tables) + PDF =================
    try {
        $cSev = @{ Critical = 'Serious'; High = 'Important'; Medium = 'Worth checking' }
        $important = @($sorted | Where-Object { $_.Severity -in @('Critical','High') -and $_.Category -ne 'Containment' })
        $groups = $important | Group-Object Plain | Sort-Object { if ($_.Group | Where-Object { $_.Severity -eq 'Critical' }) { 0 } else { 1 } }
        $foundHtml = ($groups | ForEach-Object {
            $sev = if ($_.Group | Where-Object { $_.Severity -eq 'Critical' }) { 'Critical' } else { 'High' }
            $items = ($_.Group | ForEach-Object { "<li>$(Enc ($_.Title -replace "'", '"'))</li>" } | Select-Object -Unique) -join ''
            "<div class='item i-$sev'><div class='tag t-$sev'>$($cSev[$sev])</div><p>$(Enc $_.Name)</p><ul>$items</ul></div>"
        }) -join ''
        if (-not $foundHtml) { $foundHtml = '<p>We did not find anything that needs action.</p>' }

        $doneRows = ($script:Actions | Where-Object { $_.Result -eq 'Success' } | ForEach-Object { "<li>$(Enc (Get-PlainAction $_))</li>" } | Select-Object -Unique) -join ''
        $failRows = ($script:Actions | Where-Object { $_.Result -eq 'Failed' } | ForEach-Object { "<li>$(Enc (Get-PlainAction $_))</li>" } | Select-Object -Unique) -join ''
        $doneHtml = if ($doneRows) { "<ul class='done'>$doneRows</ul>" } elseif ($script:IsRemediate) { '<p>No changes were needed.</p>' } else { '<p>This was a check only. No changes were made.</p>' }
        if ($failRows) { $doneHtml += "<p><b>Still to finish</b> (GC Computers will complete these):</p><ul>$failRows</ul>" }

        $keyEvents = @($timeline | Where-Object { $_.Severity -in @('Critical','High') } | Select-Object -First 40)
        $tlClient = if ($keyEvents.Count) {
            '<table><thead><tr><th>When</th><th>What happened</th></tr></thead><tbody>' +
            (($keyEvents | ForEach-Object { "<tr><td class='when'>$($_.Time.ToString('ddd, MMM d \a\t h:mm tt'))</td><td>$(Enc $_.Event)</td></tr>" }) -join '') + '</tbody></table>'
        } else { '<p>No significant events were found.</p>' }

        $blkClient = if ($blockedOk.Count) { "<p>This computer is now blocked from contacting <b>$($blockedOk.Count)</b> internet address$(if ($blockedOk.Count -ne 1) {'es'}) used by the intruder:</p><ul>$(($blockedOk | ForEach-Object { "<li>$(Enc $_.Address)</li>" }) -join '')</ul>" } else { '' }

        $statusText = switch ($vClass) {
            'v-crit' { 'Your computer was accessed by an outside party. The intruder has been cut off and the software they used has been removed. Please follow the steps below.' }
            'v-warn' { if ($cleanNow) { 'No intruder software is on the computer now. We found records of an earlier intrusion, which are explained below. Please follow the steps below.' } else { 'We found problems that needed attention. They have been addressed; please review the steps below.' } }
            default  { 'We checked this computer and did not find signs of an intrusion.' }
        }

        $cCss = @'
*{box-sizing:border-box}body{font-family:"Segoe UI",Arial,sans-serif;color:#1f2933;margin:0;background:#fff;line-height:1.5;font-size:14px}
.page{max-width:850px;margin:0 auto;padding:28px 36px}
.brand{display:flex;justify-content:space-between;align-items:flex-end;border-bottom:3px solid #143a5c;padding-bottom:12px;margin-bottom:18px}
.brand h1{margin:0;font-size:22px;color:#0b2239}.brand .co{font-size:13px;color:#475569;text-align:right}
.meta{color:#475569;font-size:13px;margin-bottom:16px}
.status{padding:14px 18px;border-radius:8px;font-size:15px;margin-bottom:20px;border-left:6px solid}
.v-crit{background:#fdecec;border-color:#c81e1e;color:#7f1d1d}.v-warn{background:#fff4e5;border-color:#ea580c;color:#7c2d12}.v-ok{background:#e9f8ef;border-color:#16a34a;color:#14532d}
.status b{display:block;font-size:17px;margin-bottom:4px}
h2{font-size:16px;color:#0b2239;border-bottom:1px solid #e2e8f0;padding-bottom:4px;margin:24px 0 10px;page-break-after:avoid}
p{margin:0 0 9px}ul{margin:4px 0 10px 18px;padding:0}li{margin-bottom:5px}
.item{border:1px solid #e2e8f0;border-left:5px solid #94a3b8;border-radius:6px;padding:10px 14px;margin-bottom:10px;page-break-inside:avoid}
.i-Critical{border-left-color:#c81e1e}.i-High{border-left-color:#ea580c}
.tag{display:inline-block;font-size:11px;font-weight:700;color:#fff;padding:1px 8px;border-radius:9px;margin-bottom:6px}.t-Critical{background:#c81e1e}.t-High{background:#ea580c}
.item ul{color:#475569;font-size:12.5px}
ol.todo li{margin-bottom:9px;font-size:14.5px}
ul.done li{list-style:none;margin-left:-16px;padding-left:22px;position:relative}ul.done li:before{content:"\2714";color:#16a34a;position:absolute;left:0}
table{border-collapse:collapse;width:100%;font-size:13px}th{text-align:left;background:#f1f5f9;padding:6px 8px}td{padding:6px 8px;border-top:1px solid #edf0f4;vertical-align:top}
td.when{white-space:nowrap;color:#475569;width:170px}
.contact{margin-top:26px;padding:14px 18px;background:#f1f5f9;border-radius:8px;font-size:13.5px}
.foot{color:#94a3b8;font-size:11px;margin-top:18px;text-align:center}
@page{margin:14mm}@media print{.page{padding:0}}
'@
        $clientHtml = @"
<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Computer Security Report - $(Enc $env:COMPUTERNAME)</title><style>$cCss</style></head><body><div class="page">
<div class="brand"><h1>Computer Security Report</h1><div class="co"><b>GC Computers, Inc.</b><br>304-476-2224</div></div>
<div class="meta">Computer: <b>$(Enc $env:COMPUTERNAME)</b> &nbsp;&bull;&nbsp; Report date: <b>$(Get-Date -Format 'MMMM d, yyyy h:mm tt')</b></div>
<div class="status $vClass"><b>$(Enc $verdict)</b>$(Enc $statusText)</div>
<h2>Summary</h2>$(($sum | ForEach-Object { "<p>$_</p>" }) -join '')
<h2>What you need to do</h2><ol class="todo">$(($client | ForEach-Object { "<li>$_</li>" }) -join '')</ol>
<h2>What we found</h2>$foundHtml
<h2>What we did to fix it</h2>$doneHtml$blkClient
<h2>Timeline of important events</h2>$tlClient
<div class="contact"><b>Questions?</b> Call GC Computers, Inc. at <b>304-476-2224</b>. Please do not let anyone else connect to your computer unless you called us first.</div>
<div class="foot">Generated $(Get-Date -Format 'yyyy-MM-dd HH:mm') &bull; Reference $(Enc "$($env:COMPUTERNAME)_$stamp")</div>
</div></body></html>
"@
        $script:ClientReportPath = Join-Path $script:OutDir ("ClientReport_{0}_{1}.html" -f $env:COMPUTERNAME, $stamp)
        $clientHtml | Out-File -LiteralPath $script:ClientReportPath -Encoding UTF8
        Write-Log "Client report: $script:ClientReportPath" 'OK'

        # PDF via Microsoft Edge (built into Windows 10/11). Rendered in a temp folder Edge can always read/write,
        # then moved into the (locked-down) results folder. Edge can hand off and exit early, so wait for the file.
        $edge = @("${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe", "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe") | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -First 1
        if ($SiteSweep) { Write-Log 'Site sweep: client PDF skipped' }
        elseif ($edge) {
            $pdf  = [IO.Path]::ChangeExtension($script:ClientReportPath, '.pdf')
            $work = Join-Path $env:SystemRoot ("Temp\gccir-pdf-" + [guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Path $work -Force | Out-Null
            $srcHtml = Join-Path $work 'report.html'
            $tmpPdf  = Join-Path $work 'report.pdf'
            Copy-Item -LiteralPath $script:ClientReportPath -Destination $srcHtml -Force
            $uri = ([Uri]$srcHtml).AbsoluteUri
            foreach ($mode in @('--headless=new', '--headless')) {
                $prof = Join-Path $work ('profile' + $mode.Length)
                $argStr = "$mode --disable-gpu --no-first-run --no-default-browser-check --disable-extensions --no-pdf-header-footer --print-to-pdf-no-header --user-data-dir=`"$prof`" --print-to-pdf=`"$tmpPdf`" `"$uri`""
                try {
                    $ep = Start-Process -FilePath $edge -ArgumentList $argStr -PassThru -WindowStyle Hidden
                    $deadline = (Get-Date).AddSeconds(60); $lastSize = -1
                    while ((Get-Date) -lt $deadline) {
                        Start-Sleep -Milliseconds 750
                        if (Test-Path -LiteralPath $tmpPdf) {
                            $size = (Get-Item -LiteralPath $tmpPdf).Length
                            if ($size -gt 0 -and $size -eq $lastSize) { break }
                            $lastSize = $size
                        }
                    }
                    if ($ep -and -not $ep.HasExited) { try { $ep.Kill() } catch {} }
                } catch {}
                if ((Test-Path -LiteralPath $tmpPdf) -and (Get-Item -LiteralPath $tmpPdf).Length -gt 0) { break }
                Write-Log "Edge $mode did not produce a PDF, trying again..." 'INFO'
            }
            if ((Test-Path -LiteralPath $tmpPdf) -and (Get-Item -LiteralPath $tmpPdf).Length -gt 0) {
                Move-Item -LiteralPath $tmpPdf -Destination $pdf -Force
                $script:ClientPdfPath = $pdf; Write-Log "Client PDF: $pdf" 'OK'
            } else { Write-Log 'PDF could not be created - open the client HTML report and use Print > Save as PDF.' 'WARN' }
            Start-Sleep -Milliseconds 500
            Get-Process msedge -ErrorAction SilentlyContinue | Where-Object { try { $_.Path -eq $edge -and $_.StartTime -ge $script:StartTime -and ((Get-CimInstance Win32_Process -Filter "ProcessId=$($_.Id)").CommandLine -match [regex]::Escape($work)) } catch { $false } } | Stop-Process -Force -ErrorAction SilentlyContinue
            Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
        } else { Write-Log 'Microsoft Edge not found - open the client HTML report and use Print > Save as PDF.' 'WARN' }
        # Readable handout copy (the results folder itself is locked to SYSTEM/Administrators)
        if (-not $SiteSweep) { try {
            $handout = 'C:\GCC\Reports'
            New-Item -ItemType Directory -Path $handout -Force | Out-Null
            Copy-Item -LiteralPath $script:ClientReportPath -Destination $handout -Force
            if ($script:ClientPdfPath) { Copy-Item -LiteralPath $script:ClientPdfPath -Destination $handout -Force }
            $script:HandoutDir = $handout
            Write-Log "Client report copy for handing over: $handout" 'OK'
        } catch { Write-Log "Could not copy the client report to C:\GCC\Reports: $($_.Exception.Message)" 'WARN' } }
    } catch { Write-Log "Client report error: $($_.Exception.Message)" 'WARN' }

    $script:ReportPath = Join-Path $script:OutDir ("TechnicianReport_{0}_{1}.html" -f $env:COMPUTERNAME, $stamp)
    $html | Out-File -LiteralPath $script:ReportPath -Encoding UTF8
    $sorted | Select-Object Severity, Category, Title, Plain, Detail, Recommendation | Export-Csv (Join-Path $script:OutDir 'Findings.csv') -NoTypeInformation
    if ($script:Actions.Count) { $script:Actions | Select-Object Time, Action, Target, Result, Detail, @{ n = 'PlainEnglish'; e = { Get-PlainAction $_ } } | Export-Csv (Join-Path $script:OutDir 'Actions.csv') -NoTypeInformation }
    if ($timeline.Count) { $timeline | Export-Csv (Join-Path $script:OutDir 'Timeline.csv') -NoTypeInformation }
    Write-Log "Report: $script:ReportPath" 'OK'
}
#endregion

#region ---------------------------------------------------------------- Main
try {
    $isAdmin = (New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) { Write-Host 'ERROR: run as Administrator or SYSTEM (Datto RMM).' -ForegroundColor Red; exit 2 }

    New-Item -ItemType Directory -Path $script:EvidenceDir -Force | Out-Null
    # Lock output to SYSTEM + Administrators (evidence contains logs/IDs)
    $null = & icacls.exe "$OutputRoot" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" /q 2>&1

    Write-Host ''
    Write-Host ' ==========================================================================' -ForegroundColor DarkCyan
    Write-Host "   GC COMPUTERS, INC.  |  COMPROMISE RESPONSE TOOLKIT  v$script:ToolVersion" -ForegroundColor White
    Write-Host '   Contain * Block * Evidence * Log review * Persistence * Remove * Report' -ForegroundColor Gray
    Write-Host ' ==========================================================================' -ForegroundColor DarkCyan
    Write-Log ("Host {0} | Mode {1} | Window {2} days | Run as {3}" -f $env:COMPUTERNAME, $Mode, $DaysBack, [Security.Principal.WindowsIdentity]::GetCurrent().Name) 'STEP'
    Write-Log 'Protected: TeamViewer, Datto RMM, Datto AV, Datto EDR, Datto backup agents' 'STEP'
    if ($AllowList.Count) { Write-Log ("Extra allow-list: {0}" -f ($AllowList -join ', ')) 'STEP' }
    if ($TrustedTeamViewerIds.Count) { Write-Log ("Trusted TeamViewer IDs: {0}" -f ($TrustedTeamViewerIds -join ', ')) 'STEP' }

    # System info
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
    $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue
    $bios = Get-CimInstance Win32_BIOS -ErrorAction SilentlyContinue
    $ips = (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notmatch '^(127\.|169\.254\.)' } | Select-Object -ExpandProperty IPAddress) -join ', '
    $script:SysInfo = [ordered]@{
        'Computer'           = $env:COMPUTERNAME
        'Domain / Workgroup' = $(if ($cs.PartOfDomain) { "Domain: $($cs.Domain)" } else { "Workgroup: $($cs.Workgroup)" })
        'Operating system'   = "$($os.Caption) $($os.Version) (build $($os.BuildNumber))"
        'Hardware'           = "$($cs.Manufacturer) $($cs.Model) | S/N $($bios.SerialNumber)"
        'Last boot'          = "$($os.LastBootUpTime)"
        'Logged-on user'     = "$($cs.UserName)"
        'IPv4 addresses'     = $ips
        'Run by'             = [Security.Principal.WindowsIdentity]::GetCurrent().Name
        'Started'            = $script:StartTime.ToString('yyyy-MM-dd HH:mm:ss')
    }

    $script:Profiles = @(Get-UserProfiles)
    Write-Log ("User profiles: {0}" -f (($script:Profiles | ForEach-Object { $_.User }) -join ', '))
    Mount-UserHives

    Write-Section 'Discovery: remote-access software, Defender-flagged malware, disguised services'
    Invoke-Discovery
    Find-QuickAssist
    $tl = Get-PrimaryTools
    if ($tl.Count) { Write-Log ("Found: {0}" -f ($tl -join ', ')) 'FIND' } else { Write-Log 'No unauthorized remote-access software or malware leftovers found.' 'OK' }

    if ($script:ReviewOnly.Count) {
        Add-Table 'Needs a look (site sweep does not delete these)' $script:ReviewOnly
        Add-Finding 'High' 'Malware' "$($script:ReviewOnly.Count) leftover item(s) from old Defender detections still on disk" (($script:ReviewOnly | ForEach-Object { $_.Path }) -join ' ; ') 'Report only. Run the tool on this PC with SiteSweep off to remove them.'
    }
    try { Test-KnownAttacker } catch { Write-Log "Known-attacker check error: $($_.Exception.Message)" 'WARN' }
    try { Test-AgentCoverage } catch { Write-Log "Agent check error: $($_.Exception.Message)" 'WARN' }

    # Contain first: stop the intruder's programs and block their servers before anything else
    Get-BlockTargets
    Invoke-Containment

    Add-ToolFindings
    Save-Evidence

    $phases = @('Test-TeamViewer','Test-AnyDeskTrace','Test-RemoteToolEvents','Test-LogonActivity','Test-LocalAccounts',
                'Test-RemoteDesktopConfig','Test-Defender','Test-Persistence','Test-NetworkActivity')
    if ($script:IsRemediate) { $phases += @('Invoke-Remediation','Invoke-Verification') }
    $phases += 'Invoke-DefenderScan'
    foreach ($ph in $phases) {
        try { & $ph }
        catch {
            Write-Log "Step '$ph' hit an error and was skipped: $($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber))" 'ERROR'
            Add-Finding 'Medium' 'Remediation' "Tool step '$ph' did not finish" "$($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber))" 'Re-run the tool; report the error to the tool author if it repeats.' `
                -Plain 'One part of the automatic check stopped with an error, so its results may be incomplete. The rest of the checks still ran.'
        }
    }

    $script:SysInfo['Finished'] = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    $script:SysInfo['Duration'] = ("{0:N1} minutes" -f ((Get-Date) - $script:StartTime).TotalMinutes)
    New-Report
} catch {
    $script:Fatal = $true
    Write-Log "FATAL: $($_.Exception.Message) at line $($_.InvocationInfo.ScriptLineNumber)" 'ERROR'
    try { New-Report } catch {}
} finally {
    Dismount-UserHives
}

# ZIP for easy pickup
if (-not $script:LowDisk -and -not ($SiteSweep -and -not (Get-PrimaryTools).Count -and -not $script:IocHits.Count)) { try {
    $zip = "$script:OutDir.zip"
    Compress-Archive -Path (Join-Path $script:OutDir '*') -DestinationPath $zip -Force -ErrorAction Stop
    Write-Log "Archive: $zip" 'OK'
} catch { Write-Log "ZIP failed: $($_.Exception.Message)" 'WARN' } }

# Datto RMM UDF summary
$c = $script:Counts
if ($UdfSlot -ge 1 -and $c) {
    $udf = "GCC-IR {0} {1}: C{2} H{3} M{4} | Tools:{5}{6}" -f (Get-Date -Format 'yyyy-MM-dd'), $Mode, $c.Critical, $c.High, $c.Medium, ((Get-PrimaryTools) -join '/'), $(if ($script:RebootNeeded) { ' | REBOOT' } else { '' })
    if ($udf.Length -gt 255) { $udf = $udf.Substring(0, 255) }
    try { New-ItemProperty -Path 'HKLM:\SOFTWARE\CentraStage' -Name "Custom$UdfSlot" -Value $udf -PropertyType String -Force -ErrorAction Stop | Out-Null; Write-Log "Datto UDF $UdfSlot set" 'OK' } catch {}
}

# Console summary (shows in Datto job StdOut)
Write-Host ''
Write-Host ' ==========================================================================' -ForegroundColor DarkCyan
Write-Host "   RESULT: $script:Verdict" -ForegroundColor $(if ($c.Critical) { 'Red' } elseif ($c.High) { 'Yellow' } else { 'Green' })
if ($c) { Write-Host ("   Findings  Critical:{0}  High:{1}  Medium:{2}  Low:{3}  Info:{4}" -f $c.Critical, $c.High, $c.Medium, $c.Low, $c.Info) }
$top = @($script:Findings | Where-Object { $_.Severity -in @('Critical','High') } | Select-Object -First 15)
foreach ($f in $top) { Write-Host ("   [{0}] {1}" -f $f.Severity.ToUpper(), $f.Title) -ForegroundColor $(if ($f.Severity -eq 'Critical') { 'Red' } else { 'Yellow' }) }
$bl = @($script:Blocked | Where-Object { $_.Status -eq 'Blocked' })
if ($bl.Count) { Write-Host ("   Blocked   {0}" -f (($bl | ForEach-Object { $_.Address }) -join ', ')) -ForegroundColor Cyan }
if ($script:IsRemediate) { Write-Host ("   Actions   OK:{0}  Failed:{1}" -f @($script:Actions | Where-Object Result -eq 'Success').Count, @($script:Actions | Where-Object Result -eq 'Failed').Count) }
if ($script:RebootNeeded) { Write-Host '   REBOOT REQUIRED, then run the tool again to verify.' -ForegroundColor Yellow }
if ($script:ClientPdfPath) { Write-Host "   Client  : $script:ClientPdfPath" -ForegroundColor Green } elseif ($script:ClientReportPath) { Write-Host "   Client  : $script:ClientReportPath" -ForegroundColor Green }
Write-Host "   Tech    : $script:ReportPath"
if ($script:HandoutDir) { Write-Host "   Handout : $script:HandoutDir (client report, readable without admin)" -ForegroundColor Green }
Write-Host "   Evidence: $script:EvidenceDir"
Write-Host ' ==========================================================================' -ForegroundColor DarkCyan

# One line per PC for Datto: alert on "GCC-IR-ALERT" in the component's StdOut post-condition
$found = @(Get-PrimaryTools)
$left  = @($script:Remaining).Count + @($script:Actions | Where-Object { $_.Result -eq 'Failed' -and $_.Action -match '^(Delete|Contain|Remove sign-in|Kill)' }).Count
$state = if ($script:Fatal -or -not $c) { 'GCC-IR-ERROR' }
         elseif ($found.Count -and $script:IsRemediate -and -not $left -and -not $script:RebootNeeded) { 'GCC-IR-REMOVED' }
         elseif ($found.Count) { 'GCC-IR-ALERT' }
         elseif ($script:IocHits.Count) { 'GCC-IR-ALERT-TRACES' }   # nothing installed now, but logs show the attacker was here
         elseif ($script:ReviewOnly.Count) { 'GCC-IR-REVIEW' }
         else { 'GCC-IR-CLEAN' }
Write-Host ("{0} | {1} | {2} | Tools: {3} | Attacker traces: {4} | Servers: {5} | ScreenConnect IDs: {6} | Missing agents: {7} | Reboot: {8}" -f $state, $env:COMPUTERNAME, $Mode,
    $(if ($found) { $found -join ', ' } else { 'none' }), $(if ($script:IocHits.Count) { $script:IocHits -join ', ' } else { 'none' }), $(if ($script:Relays) { $script:Relays -join ', ' } else { 'none' }),
    $(if ($script:ScIds) { $script:ScIds -join ', ' } else { 'none' }), $(if ($script:MissingAgents) { $script:MissingAgents -join ', ' } else { 'none' }), $(if ($script:RebootNeeded) { 'YES' } else { 'no' }))
if ($script:Fatal) { exit 1 }
exit 0
#endregion

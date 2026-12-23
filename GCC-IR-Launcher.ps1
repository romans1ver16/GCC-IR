<#
.SYNOPSIS
    GC Computers - launcher for the Compromise Response Toolkit.

.DESCRIPTION
    The toolkit contains the names of the remote-access tools and attack techniques it hunts for,
    so Microsoft Defender's script scanning (AMSI) can block it ("ScriptContainedMaliciousContent").
    Folder exclusions do NOT bypass that scan. This launcher:
      1. Runs GCC-CompromiseResponse.ps1 with whatever parameters you pass
      2. If Defender blocked it, finds the Defender detection(s) that name the toolkit file,
         TEMPORARILY sets those threat IDs to "Allow", and runs it again
      3. Removes the temporary allowance afterwards, even if the toolkit fails
      4. Opens the client report (PDF if created, otherwise HTML)
    Keep both files in the same folder. Run as Administrator, or as SYSTEM from Datto RMM.

    If Datto AV (not Defender) is the active antivirus, allow the toolkit in the Datto AV policy instead.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File C:\GCC\GCC-IR-Launcher.ps1 -TrustedTeamViewerIds "1839597889" -RemoveQuickAssist
#>
$ErrorActionPreference = 'Continue'
$dir  = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
$tool = Join-Path $dir 'GCC-CompromiseResponse.ps1'
if (-not (Test-Path -LiteralPath $tool)) { Write-Host "ERROR: GCC-CompromiseResponse.ps1 not found in $dir" -ForegroundColor Red; exit 3 }
Unblock-File -LiteralPath $tool -ErrorAction SilentlyContinue
$toolArgs = $args

function Invoke-Toolkit {
    # Run as a separate process that writes straight to this console/output (never captured into a variable)
    $quoted = foreach ($a in (@('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $tool) + @($toolArgs))) {
        $t = [string]$a
        if ($t -eq '' -or $t -match '[\s"]') { '"' + ($t -replace '"', '\"') + '"' } else { $t }
    }
    $p = Start-Process -FilePath 'powershell.exe' -ArgumentList ($quoted -join ' ') -NoNewWindow -PassThru
    $null = $p.Handle          # keeps the exit code available after the process ends
    $p.WaitForExit()
    return [int]$p.ExitCode
}

function Get-ToolkitThreatIds {
    $name = [regex]::Escape((Split-Path $tool -Leaf))
    try {
        @(Get-MpThreatDetection -ErrorAction Stop | Where-Object { (@($_.Resources) -join ' ') -match $name } |
          ForEach-Object { [int64]$_.ThreatID } | Select-Object -Unique)
    } catch { @() }
}

$code = Invoke-Toolkit
$added = @()
if ($code -ne 0 -and $code -ne 2) {
    $ids = @(Get-ToolkitThreatIds)
    $sweep = ($env:SiteSweep -match '^(1|true|yes|y|on)$') -or ((@($toolArgs) -join ' ') -match '(?i)-SiteSweep')
    if ($ids.Count -and $sweep) {
        # Never loosen antivirus on a whole site automatically
        Write-Host "GCC-IR-ERROR | $env:COMPUTERNAME | Microsoft Defender blocked the toolkit (detection ID: $($ids -join ', ')). This PC was NOT checked. Run it here with SiteSweep off."
    } elseif ($ids.Count) {
        Write-Host ''
        Write-Host "[launcher] Microsoft Defender blocked the toolkit (detection ID: $($ids -join ', '))." -ForegroundColor Yellow
        $already = @()
        try { $already = @((Get-MpPreference -ErrorAction Stop).ThreatIDDefaultAction_Ids | ForEach-Object { [int64]$_ }) } catch {}
        foreach ($id in $ids) {
            if ($already -contains $id) { continue }
            try { Add-MpPreference -ThreatIDDefaultAction_Ids $id -ThreatIDDefaultAction_Actions Allow -ErrorAction Stop; $added += $id } catch {}
        }
        Write-Host "[launcher] Temporarily allowed for this run. Retrying..." -ForegroundColor Cyan
        Start-Sleep -Seconds 3
        try { $code = Invoke-Toolkit }
        finally {
            foreach ($id in $added) { Remove-MpPreference -ThreatIDDefaultAction_Ids $id -ErrorAction SilentlyContinue }
            if ($added.Count) { Write-Host "[launcher] Temporary Defender allowance removed ($($added -join ', '))." -ForegroundColor Cyan }
        }
        if ($code -ne 0 -and $code -ne 2) {
            $newIds = @(Get-ToolkitThreatIds | Where-Object { $ids -notcontains $_ })
            if ($newIds.Count) { Write-Host "[launcher] Blocked again under a new detection ($($newIds -join ', ')). Run the launcher once more." -ForegroundColor Yellow }
        }
    } else {
        Write-Host "GCC-IR-ERROR | $env:COMPUTERNAME | The toolkit did not finish and no Defender detection names it. If another antivirus (e.g. Datto AV) blocked it, allow the toolkit in that policy." -ForegroundColor Yellow
    }
}

# Open the client report for the person at the keyboard (not when running as SYSTEM)
$isSystem = [Security.Principal.WindowsIdentity]::GetCurrent().IsSystem
if (-not $isSystem -and [Environment]::UserInteractive -and $env:GCCIR_NOOPEN -ne '1') {
    $latest = Get-ChildItem (Join-Path $env:ProgramData 'GCC\IncidentResponse') -Directory -ErrorAction SilentlyContinue | Sort-Object LastWriteTime | Select-Object -Last 1
    if ($latest) {
        $open = Get-ChildItem $latest.FullName -Filter 'ClientReport_*.pdf' -ErrorAction SilentlyContinue | Select-Object -First 1
        if (-not $open) { $open = Get-ChildItem $latest.FullName -Filter 'ClientReport_*.html' -ErrorAction SilentlyContinue | Select-Object -First 1 }
        $tech = Get-ChildItem $latest.FullName -Filter 'TechnicianReport_*.html' -ErrorAction SilentlyContinue | Select-Object -First 1
        $dest = Join-Path $env:TEMP 'GCC-IR-Reports'
        New-Item -ItemType Directory -Path $dest -Force | Out-Null
        foreach ($f in @($open, $tech) | Where-Object { $_ }) {
            $copy = Join-Path $dest $f.Name
            Copy-Item -LiteralPath $f.FullName -Destination $copy -Force
            Start-Process $copy
        }
    }
}
exit $code

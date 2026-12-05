#Requires -Version 5.1
<#
.SYNOPSIS
    GC Computers - Compromise Response Toolkit (GUI).

.DESCRIPTION
    Window front-end for GCC-CompromiseResponse.ps1. Pick the options, click Run, watch the live log,
    then open the client report (PDF) or the technician report. Runs the toolkit through
    GCC-IR-Launcher.ps1, which handles a Microsoft Defender block automatically.
    Keep all three files in the same folder (C:\GCC by default). Relaunches itself as Administrator.
    Settings are remembered in gccir-settings.json next to this file.
#>
$ErrorActionPreference = 'Stop'
$dir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }

# ---- Elevate
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Start-Process powershell.exe -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$PSCommandPath`""
    exit
}

$launcher = Join-Path $dir 'GCC-IR-Launcher.ps1'
$engine   = Join-Path $dir 'GCC-CompromiseResponse.ps1'
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

if (-not (Test-Path -LiteralPath $launcher) -or -not (Test-Path -LiteralPath $engine)) {
    [System.Windows.Forms.MessageBox]::Show("GCC-IR-Launcher.ps1 and GCC-CompromiseResponse.ps1 must be in:`n$dir", 'GC Computers', 'OK', 'Error') | Out-Null
    exit 3
}
Get-ChildItem -LiteralPath $dir -Filter '*.ps1' | Unblock-File -ErrorAction SilentlyContinue

$engineVersion = '?'
$vm = Select-String -LiteralPath $engine -Pattern "ToolVersion\s+=\s+'([\d\.]+)'" | Select-Object -First 1
if ($vm) { $engineVersion = $vm.Matches[0].Groups[1].Value }

# ---- Settings
$settingsPath = Join-Path $dir 'gccir-settings.json'
$cfg = [ordered]@{ Mode = 'Remediate'; TrustedTVIds = '1839597889'; DaysBack = 30; RemoveQuickAssist = $true; DisableRDP = $false; KeepTunnels = $false; DefenderScan = 'Quick'; AllowList = '' }
if (Test-Path -LiteralPath $settingsPath) {
    try { $saved = Get-Content -LiteralPath $settingsPath -Raw | ConvertFrom-Json; foreach ($p in $saved.PSObject.Properties) { if ($cfg.Contains($p.Name)) { $cfg[$p.Name] = $p.Value } } } catch {}
}

# ---- Look
$navy  = [System.Drawing.Color]::FromArgb(11, 34, 57)
$blue  = [System.Drawing.Color]::FromArgb(20, 58, 92)
$green = [System.Drawing.Color]::FromArgb(22, 128, 61)
$grey  = [System.Drawing.Color]::FromArgb(100, 116, 139)
$font  = New-Object System.Drawing.Font('Segoe UI', 9)
$bold  = New-Object System.Drawing.Font('Segoe UI', 9, [System.Drawing.FontStyle]::Bold)

function New-Label([string]$Text, [int]$X, [int]$Y, [int]$W = 220) {
    $l = New-Object System.Windows.Forms.Label
    $l.Text = $Text; $l.Location = New-Object System.Drawing.Point($X, $Y); $l.Size = New-Object System.Drawing.Size($W, 20); $l.Font = $font
    return $l
}

$form = New-Object System.Windows.Forms.Form
$form.Text = 'GC Computers - Compromise Response Toolkit'
$form.Size = New-Object System.Drawing.Size(960, 760)
$form.MinimumSize = New-Object System.Drawing.Size(860, 640)
$form.StartPosition = 'CenterScreen'
$form.Font = $font
$form.AutoScaleMode = 'Dpi'
$form.BackColor = [System.Drawing.Color]::White

# Header
$header = New-Object System.Windows.Forms.Panel
$header.Dock = 'Top'; $header.Height = 66; $header.BackColor = $navy
$title = New-Object System.Windows.Forms.Label
$title.Text = 'Compromise Response Toolkit'; $title.ForeColor = [System.Drawing.Color]::White
$title.Font = New-Object System.Drawing.Font('Segoe UI', 15, [System.Drawing.FontStyle]::Bold)
$title.Location = New-Object System.Drawing.Point(16, 8); $title.AutoSize = $true
$sub = New-Object System.Windows.Forms.Label
$sub.Text = "GC Computers, Inc.  |  Computer: $env:COMPUTERNAME  |  Toolkit v$engineVersion"
$sub.ForeColor = [System.Drawing.Color]::FromArgb(203, 213, 225); $sub.Location = New-Object System.Drawing.Point(18, 40); $sub.AutoSize = $true
$header.Controls.AddRange(@($title, $sub))

# Options
$opts = New-Object System.Windows.Forms.GroupBox
$opts.Text = 'Options'; $opts.Font = $bold
$opts.Location = New-Object System.Drawing.Point(12, 76); $opts.Size = New-Object System.Drawing.Size(920, 196); $opts.Anchor = 'Top, Left, Right'

$rbFix = New-Object System.Windows.Forms.RadioButton
$rbFix.Text = 'Clean up: cut off the intruder, block their servers, remove what is found'; $rbFix.Font = $font
$rbFix.Location = New-Object System.Drawing.Point(16, 24); $rbFix.Size = New-Object System.Drawing.Size(520, 22)
$rbAudit = New-Object System.Windows.Forms.RadioButton
$rbAudit.Text = 'Check only: report, change nothing'; $rbAudit.Font = $font
$rbAudit.Location = New-Object System.Drawing.Point(16, 48); $rbAudit.Size = New-Object System.Drawing.Size(520, 22)
if ($cfg.Mode -eq 'Audit') { $rbAudit.Checked = $true } else { $rbFix.Checked = $true }

$lblTv = New-Label 'Your TeamViewer IDs (comma separated):' 16 82 260
$txtTv = New-Object System.Windows.Forms.TextBox
$txtTv.Location = New-Object System.Drawing.Point(280, 79); $txtTv.Size = New-Object System.Drawing.Size(250, 22); $txtTv.Font = $font; $txtTv.Text = [string]$cfg.TrustedTVIds

$lblDays = New-Label 'Look back (days):' 16 112 260
$numDays = New-Object System.Windows.Forms.NumericUpDown
$numDays.Location = New-Object System.Drawing.Point(280, 109); $numDays.Size = New-Object System.Drawing.Size(70, 22); $numDays.Font = $font
$numDays.Minimum = 1; $numDays.Maximum = 365; $numDays.Value = [int]$cfg.DaysBack

$lblScan = New-Label 'Defender virus scan:' 16 142 260
$cmbScan = New-Object System.Windows.Forms.ComboBox
$cmbScan.Location = New-Object System.Drawing.Point(280, 139); $cmbScan.Size = New-Object System.Drawing.Size(110, 22); $cmbScan.Font = $font
$cmbScan.DropDownStyle = 'DropDownList'; [void]$cmbScan.Items.AddRange(@('None', 'Quick', 'Full')); $cmbScan.SelectedItem = [string]$cfg.DefenderScan
if (-not $cmbScan.SelectedItem) { $cmbScan.SelectedItem = 'Quick' }

$lblAllow = New-Label 'Never touch (extra names, comma separated):' 16 170 260
$txtAllow = New-Object System.Windows.Forms.TextBox
$txtAllow.Location = New-Object System.Drawing.Point(280, 167); $txtAllow.Size = New-Object System.Drawing.Size(250, 22); $txtAllow.Font = $font; $txtAllow.Text = [string]$cfg.AllowList

$chkQa = New-Object System.Windows.Forms.CheckBox
$chkQa.Text = 'Remove Microsoft Quick Assist'; $chkQa.Font = $font; $chkQa.Checked = [bool]$cfg.RemoveQuickAssist
$chkQa.Location = New-Object System.Drawing.Point(580, 80); $chkQa.Size = New-Object System.Drawing.Size(320, 22)
$chkRdp = New-Object System.Windows.Forms.CheckBox
$chkRdp.Text = 'Turn off Remote Desktop (only if client does not use it)'; $chkRdp.Font = $font; $chkRdp.Checked = [bool]$cfg.DisableRDP
$chkRdp.Location = New-Object System.Drawing.Point(580, 108); $chkRdp.Size = New-Object System.Drawing.Size(330, 22)
$chkTun = New-Object System.Windows.Forms.CheckBox
$chkTun.Text = 'Keep VPN / tunnel apps (Tailscale, ZeroTier...)'; $chkTun.Font = $font; $chkTun.Checked = [bool]$cfg.KeepTunnels
$chkTun.Location = New-Object System.Drawing.Point(580, 136); $chkTun.Size = New-Object System.Drawing.Size(330, 22)
$note = New-Label 'Always left alone: TeamViewer, Datto RMM, Datto AV / EDR, Datto Backup' 580 166 330
$note.ForeColor = $grey

$opts.Controls.AddRange(@($rbFix, $rbAudit, $lblTv, $txtTv, $lblDays, $numDays, $lblScan, $cmbScan, $lblAllow, $txtAllow, $chkQa, $chkRdp, $chkTun, $note))

# Buttons
function New-Button([string]$Text, [int]$X, [int]$W, $Back) {
    $b = New-Object System.Windows.Forms.Button
    $b.Text = $Text; $b.Location = New-Object System.Drawing.Point($X, 282); $b.Size = New-Object System.Drawing.Size($W, 34)
    $b.FlatStyle = 'Flat'; $b.Font = $bold
    if ($Back) { $b.BackColor = $Back; $b.ForeColor = [System.Drawing.Color]::White; $b.FlatAppearance.BorderSize = 0 }
    return $b
}
$btnRun    = New-Button 'Run'                    12 120 $green
$btnClient = New-Button 'Open client report'    142 170 $blue
$btnTech   = New-Button 'Open technician report' 322 190 $blue
$btnFolder = New-Button 'Open reports folder'   522 170 $null
foreach ($b in @($btnClient, $btnTech, $btnFolder)) { $b.Enabled = $false }

$status = New-Object System.Windows.Forms.Label
$status.Location = New-Object System.Drawing.Point(12, 326); $status.Size = New-Object System.Drawing.Size(700, 20); $status.Font = $bold
$status.Text = 'Ready. Choose options and click Run.'; $status.Anchor = 'Top, Left, Right'
$progress = New-Object System.Windows.Forms.ProgressBar
$progress.Location = New-Object System.Drawing.Point(720, 326); $progress.Size = New-Object System.Drawing.Size(212, 18); $progress.Anchor = 'Top, Right'
$progress.Style = 'Marquee'; $progress.MarqueeAnimationSpeed = 0

$log = New-Object System.Windows.Forms.TextBox
$log.Multiline = $true; $log.ReadOnly = $true; $log.ScrollBars = 'Vertical'; $log.WordWrap = $false
$log.Font = New-Object System.Drawing.Font('Consolas', 9)
$log.BackColor = [System.Drawing.Color]::FromArgb(15, 23, 42); $log.ForeColor = [System.Drawing.Color]::FromArgb(226, 232, 240)
$log.Location = New-Object System.Drawing.Point(12, 352); $log.Size = New-Object System.Drawing.Size(920, 352); $log.Anchor = 'Top, Bottom, Left, Right'

$form.Controls.AddRange(@($header, $opts, $btnRun, $btnClient, $btnTech, $btnFolder, $status, $progress, $log))

# ---- State
$script:proc = $null; $script:outFile = $null; $script:errFile = $null; $script:readPos = 0; $script:resultDir = $null; $script:runStart = $null
$timer = New-Object System.Windows.Forms.Timer
$timer.Interval = 400

function Read-NewOutput {
    if (-not $script:outFile -or -not (Test-Path -LiteralPath $script:outFile)) { return }
    try {
        $fs = [IO.File]::Open($script:outFile, 'Open', 'Read', 'ReadWrite')
        [void]$fs.Seek($script:readPos, 'Begin')
        $sr = New-Object IO.StreamReader($fs)
        $txt = $sr.ReadToEnd()
        $script:readPos = $fs.Position
        $sr.Close()
        if ($txt) {
            $log.AppendText(($txt -replace "(?<!`r)`n", "`r`n"))
            $sec = [regex]::Matches($txt, '(?m)^\s{2}([A-Z][A-Z0-9 :&,/\-\(\)]{6,})\s*$')
            if ($sec.Count) { $status.Text = 'Running: ' + $sec[$sec.Count - 1].Groups[1].Value.ToLower() }
        }
    } catch {}
}

function Set-Running([bool]$On) {
    foreach ($c in @($rbFix, $rbAudit, $txtTv, $numDays, $cmbScan, $txtAllow, $chkQa, $chkRdp, $chkTun, $btnRun)) { $c.Enabled = -not $On }
    $progress.MarqueeAnimationSpeed = if ($On) { 30 } else { 0 }
}

function Find-ResultDir {
    $root = Join-Path $env:ProgramData 'GCC\IncidentResponse'
    Get-ChildItem -LiteralPath $root -Directory -ErrorAction SilentlyContinue |
        Where-Object { $_.CreationTime -ge $script:runStart.AddMinutes(-1) } | Sort-Object CreationTime | Select-Object -Last 1
}

$timer.Add_Tick({
    Read-NewOutput
    if ($script:proc -and $script:proc.HasExited) {
        $timer.Stop()
        Start-Sleep -Milliseconds 300
        Read-NewOutput
        if ($script:errFile -and (Test-Path -LiteralPath $script:errFile)) {
            $err = Get-Content -LiteralPath $script:errFile -Raw -ErrorAction SilentlyContinue
            if ($err -and $err.Trim()) { $log.AppendText("`r`n[errors]`r`n" + ($err -replace "(?<!`r)`n", "`r`n")) }
        }
        Set-Running $false
        $script:resultDir = Find-ResultDir
        $verdict = [regex]::Match($log.Text, 'RESULT:\s*(.+)')
        if ($script:resultDir) {
            $status.Text = 'Finished: ' + $(if ($verdict.Success) { $verdict.Groups[1].Value.Trim() } else { 'see log' })
            foreach ($b in @($btnClient, $btnTech, $btnFolder)) { $b.Enabled = $true }
        } else {
            $status.Text = 'The toolkit did not finish - see the log (Defender may have blocked it; click Run again).'
        }
    }
})

$btnRun.Add_Click({
    $mode = if ($rbAudit.Checked) { 'Audit' } else { 'Remediate' }
    $tv = ($txtTv.Text -replace '\s', '').Trim(',')
    $allow = $txtAllow.Text.Trim()
    $cfg.Mode = $mode; $cfg.TrustedTVIds = $tv; $cfg.DaysBack = [int]$numDays.Value; $cfg.DefenderScan = [string]$cmbScan.SelectedItem
    $cfg.AllowList = $allow; $cfg.RemoveQuickAssist = $chkQa.Checked; $cfg.DisableRDP = $chkRdp.Checked; $cfg.KeepTunnels = $chkTun.Checked
    try { $cfg | ConvertTo-Json | Set-Content -LiteralPath $settingsPath -Encoding ASCII } catch {}

    if ($mode -eq 'Remediate') {
        $ok = [System.Windows.Forms.MessageBox]::Show("Clean-up mode will stop, block and remove unauthorized remote-access software and malware on $env:COMPUTERNAME.`n`nTeamViewer and Datto are never touched. Continue?", 'GC Computers', 'YesNo', 'Question')
        if ($ok -ne 'Yes') { return }
    }

    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$launcher`"", '-Mode', $mode, '-DaysBack', [string][int]$numDays.Value, '-DefenderScan', [string]$cmbScan.SelectedItem)
    if ($tv)              { $argList += @('-TrustedTeamViewerIds', "`"$tv`"") }
    if ($allow)           { $argList += @('-AllowList', "`"$allow`"") }
    if ($chkQa.Checked)   { $argList += '-RemoveQuickAssist' }
    if ($chkRdp.Checked)  { $argList += '-DisableRDP' }
    if ($chkTun.Checked)  { $argList += '-KeepTunnels' }

    $stampNow = Get-Date -Format 'yyyyMMdd_HHmmss'
    $script:outFile = Join-Path $env:TEMP "gccir-gui-$stampNow.out.txt"
    $script:errFile = Join-Path $env:TEMP "gccir-gui-$stampNow.err.txt"
    $script:readPos = 0; $script:resultDir = $null; $script:runStart = Get-Date
    foreach ($b in @($btnClient, $btnTech, $btnFolder)) { $b.Enabled = $false }
    $log.Clear()
    $log.AppendText("Starting toolkit ($mode mode) at $(Get-Date -Format 'h:mm:ss tt')...`r`n")
    $env:GCCIR_NOOPEN = '1'   # the GUI opens the reports itself
    $script:proc = Start-Process -FilePath 'powershell.exe' -ArgumentList $argList -RedirectStandardOutput $script:outFile -RedirectStandardError $script:errFile -WindowStyle Hidden -PassThru
    $status.Text = 'Running...'
    Set-Running $true
    $timer.Start()
})

function Open-Report([string]$Pattern) {
    if (-not $script:resultDir) { return }
    $f = Get-ChildItem -LiteralPath $script:resultDir.FullName -Filter $Pattern -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $f) { return $false }
    # The results folder is locked to Administrators; the browser runs without admin rights, so open a copy in this user's temp folder
    $dest = Join-Path $env:TEMP 'GCC-IR-Reports'
    New-Item -ItemType Directory -Path $dest -Force | Out-Null
    $copy = Join-Path $dest $f.Name
    Copy-Item -LiteralPath $f.FullName -Destination $copy -Force
    Start-Process $copy
    return $true
}
$btnClient.Add_Click({ if (-not (Open-Report 'ClientReport_*.pdf')) { if (-not (Open-Report 'ClientReport_*.html')) { [System.Windows.Forms.MessageBox]::Show('No client report was found for this run.', 'GC Computers') | Out-Null } } })
$btnTech.Add_Click({ if (-not (Open-Report 'TechnicianReport_*.html')) { [System.Windows.Forms.MessageBox]::Show('No technician report was found for this run.', 'GC Computers') | Out-Null } })
$btnFolder.Add_Click({ $rep = 'C:\GCC\Reports'; if (Test-Path -LiteralPath $rep) { Start-Process explorer.exe -ArgumentList "`"$rep`"" } elseif ($script:resultDir) { Start-Process explorer.exe -ArgumentList "`"$($script:resultDir.FullName)`"" } })

$form.Add_FormClosing({
    param($s, $e)
    if ($script:proc -and -not $script:proc.HasExited) {
        $r = [System.Windows.Forms.MessageBox]::Show("The toolkit is still running. Closing this window will NOT stop it; it will finish in the background and save its reports to C:\ProgramData\GCC\IncidentResponse.`n`nClose anyway?", 'GC Computers', 'YesNo', 'Warning')
        if ($r -ne 'Yes') { $e.Cancel = $true }
    }
})

[void]$form.ShowDialog()

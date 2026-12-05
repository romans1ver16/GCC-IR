# GCC Compromise Response Toolkit

GC Computers, Inc. tool for checking and cleaning a Windows workstation that may have been compromised.

It cuts off the intruder first (stops unauthorized remote-access software, blocks their servers), saves evidence,
reviews logs and persistence, removes what it finds, re-checks, and writes two reports:

- **Client report** (PDF + HTML): plain English, safe to hand to the client
- **Technician report** (HTML): every finding and table

**Never touched:** TeamViewer, Datto RMM, Kaseya One, Datto AV, Datto EDR, Datto Backup.

## Files

| File | Purpose |
| --- | --- |
| `GCC-CompromiseResponse.ps1` | The engine. Can be run on its own (command line / Datto). |
| `GCC-IR-Launcher.ps1` | Runs the engine; if Microsoft Defender blocks it, temporarily allows that detection, retries, then removes the allowance. |
| `GCC-IR-GUI.ps1` | Window with options, Run button, live log and buttons to open the reports. |

## Run it on any PC (no file copying)

Open **PowerShell as Administrator** on the workstation and paste:

```powershell
[Net.ServicePointManager]::SecurityProtocol = 'Tls12'; $d = 'C:\GCC'; New-Item $d -ItemType Directory -Force | Out-Null; 'GCC-CompromiseResponse.ps1','GCC-IR-Launcher.ps1','GCC-IR-GUI.ps1' | ForEach-Object { Invoke-WebRequest "https://raw.githubusercontent.com/romans1ver16/GCC-IR/main/$_" -OutFile "$d\$_" -UseBasicParsing }; Unblock-File "$d\*.ps1"; powershell -NoProfile -ExecutionPolicy Bypass -File "$d\GCC-IR-GUI.ps1"
```

It downloads the three files to `C:\GCC` (always the latest version) and opens the GUI.

Command line instead of the GUI:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File C:\GCC\GCC-IR-Launcher.ps1 -TrustedTeamViewerIds "1839597889" -RemoveQuickAssist
```

Add `-Mode Audit` for a check-only run, `-DisableRDP` to turn off Remote Desktop.

## Datto RMM component

1. New component, category **Scripts**, script type **PowerShell**.
2. Script body: paste the contents of `GCC-IR-Launcher.ps1`.
3. Attach file: `GCC-CompromiseResponse.ps1`.
4. Variables (all optional):

| Variable | Type | Example |
| --- | --- | --- |
| `Mode` | Selection | `Remediate` or `Audit` |
| `TrustedTVIds` | String | `1839597889` |
| `RemoveQuickAssist` | Boolean | `true` |
| `DisableRDP` | Boolean | `false` |
| `DefenderScan` | Selection | `None`, `Quick`, `Full` |
| `DaysBack` | String | `30` |
| `AllowList` | String | `Splashtop` |
| `UdfSlot` | String | `10` (writes a one-line summary to that UDF) |

Results land on the PC in `C:\ProgramData\GCC\IncidentResponse\<COMPUTER>_<date>\` (locked to SYSTEM and Administrators).
The job's StdOut shows the summary.

## Notes

- If Datto AV (not Defender) is the active antivirus and blocks the engine, add it to the Datto AV policy exclusions.
- Firewall blocks are in Windows Firewall group **GCC-IR Blocks**; hosts-file entries are tagged `# GCC-IR block`.
  Remove later with `Get-NetFirewallRule -Group 'GCC-IR Blocks' | Remove-NetFirewallRule`.
- This repository is public. Never commit passwords, API keys or client data to it.

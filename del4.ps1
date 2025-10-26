param(
#root folder
  [Parameter(Mandatory = $false)]
  [string]$RootPath = ".\network_configs",
  [datetime]$Now = (Get-Date "2024-10-14")
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# Helpers
function Get-RelativePath {
  param([string]$FullPath, [string]$Root)
  $full = (Resolve-Path $FullPath).Path
  $root = (Resolve-Path $Root).Path
  if ($full.StartsWith($root)) { return $full.Substring($root.Length).TrimStart('\', '/') }
  return $full
}

# Filsystem-inventering

$weekAgo = $Now.AddDays(-7)

# 1) Lista alla .conf, .rules och .log (namn, storlek, senast ändrad)
$allFiles = Get-ChildItem -Path $RootPath -Recurse -File        
$configAndLogs = $allFiles | Where-Object { $_.Extension -in ".conf", ".rules", ".log" }  

# Split logs out explicitly (used for top-5 + issue counts)
$logFiles = $allFiles | Where-Object { $_.Extension -eq ".log" }

# Nyligen ändrade filer (senaste 7 dagar från basdatumet)
$recentFiles = $allFiles |
Where-Object {
  $_.LastWriteTime -gt $weekAgo -and
  $_.Extension -in ".conf", ".rules", ".log" -and
  $_.FullName -notmatch "\\baseline\\" -and
  $_.FullName -notmatch "\\backups\\"
} |
Sort-Object LastWriteTime -Descending


# Gruppera filer efter typ + total storlek
$fileTypeStats = $configAndLogs |
Group-Object Extension |
Select-Object Name, Count,
@{n = 'TotalSizeMB'; e = { "{0:N4}" -f ( ($_.Group | Measure-Object Length -Sum).Sum / 1MB ) } }

# Top 5 largest log files — size in MB (4 decimals)
$top5LogFiles = $logFiles |
Sort-Object Length -Descending |
Select-Object -First 5 Name,
@{n = "RelativePath"; e = { Get-RelativePath -FullPath $_.FullName -Root $RootPath } },
@{n = "SizeMB"; e = { "{0:N4}" -f ($_.Length / 1MB) } }


# Säkerhetsgranskning

# Sök efter IP-adresser i .conf OCH .rules (unika)
$ipRegex = '\b(?:\d{1,3}\.){3}\d{1,3}\b'

# Search *.conf and *.rules files
$ipSearchFiles = Get-ChildItem -Path $RootPath -Recurse -File |
Where-Object { $_.Extension -in ".conf", ".rules" } |
Select-Object -ExpandProperty FullName

$uniqueIPs = @()
if ($ipSearchFiles) {
  $uniqueIPs = Select-String -Path $ipSearchFiles -Pattern $ipRegex -AllMatches -Encoding UTF8 -ErrorAction SilentlyContinue |
  ForEach-Object { $_.Matches.Value } |
  Sort-Object -Unique
}

# Format for report output
$uniqueIPsSorted = $uniqueIPs | Sort-Object
$uniqueIPsBlock = if ($uniqueIPsSorted -and $uniqueIPsSorted.Count -gt 0) {
  ($uniqueIPsSorted | ForEach-Object { "  - $_" }) -join "`n"
}
else {
  "  - None found"
}
# Keep a plain text artifact of the IP list
$uniqueIPsSorted | Out-File ".\unique_ips.txt" -Encoding UTF8

# Hitta säkerhetsproblem i loggar: räkna ERROR / FAILED / DENIED per fil
$logIssueCounts = foreach ($lf in $logFiles) {
  $text = Get-Content -Path $lf.FullName -Raw -Encoding UTF8
  [pscustomobject]@{
    LogFile      = $lf.Name
    RelativePath = Get-RelativePath -FullPath $lf.FullName -Root $RootPath
    ERROR        = ([regex]::Matches($text, 'ERROR')).Count
    FAILED       = ([regex]::Matches($text, 'FAILED')).Count
    DENIED       = ([regex]::Matches($text, 'DENIED')).Count
    LastModified = $lf.LastWriteTime
  }
}
$logIssueCounts | Export-Csv -Path ".\log_issue_counts.csv" -NoTypeInformation -Encoding UTF8

# Exportera fil-inventering för konfigurationsfiler
# (namn, fullständig sökväg INUTI network_configs, storlek, senast ändrad)
# ignorera baseline template och backupmappen
$configFilesOnly = $allFiles | Where-Object {
  $_.Extension -in ".conf", ".rules" -and
  $_.FullName -notmatch "\\baseline\\" -and
  $_.FullName -notmatch "\\backups\\"
}

$configInventory = $configFilesOnly | Select-Object `
@{n = "FileName"; e = { $_.Name } },
@{n = "PathInsideNetworkConfigs"; e = { Get-RelativePath -FullPath $_.FullName -Root $RootPath } },
@{n = "SizeKB"; e = { [math]::Round($_.Length / 1KB, 2) } },
@{n = "LastModified"; e = { $_.LastWriteTime } }

$configInventory | Export-Csv -Path ".\config_inventory.csv" -NoTypeInformation -Encoding UTF8

# Avancerad analys
# Funktion: Find-SecurityIssues (password|secret, public|private, 'enable password')
function Find-SecurityIssues {
  param([Parameter(Mandatory = $true)][string]$Root)

  $targets = Get-ChildItem -Path $Root -Recurse -File |
  Where-Object { $_.Extension -in ".conf", ".rules" } |
  Select-Object -ExpandProperty FullName

  $rules = @(
    @{ Name = "PlaintextCredential"; Pattern = '\b(password|secret)\s+\S+' },
    @{ Name = "DefaultSNMP"; Pattern = '\b(snmp[- ]?server\s+community\s+(public|private))\b' }, 
    @{ Name = "EnablePassword"; Pattern = '\benable\s+password\b' }
  )

  $findings = @()
  foreach ($path in $targets) {
    $text = Get-Content -Path $path -Raw -Encoding UTF8
    foreach ($rule in $rules) {
      $matches = [regex]::Matches($text, $rule.Pattern, 'IgnoreCase')
      foreach ($m in $matches) {
        $findings += [pscustomobject]@{
          File         = Split-Path $path -Leaf
          RelativePath = Get-RelativePath -FullPath $path -Root $Root
          Issue        = $rule.Name
          Match        = $m.Value.Trim()
        }
      }
    }
  }
  return $findings
}
$securityFindings = Find-SecurityIssues -Root $RootPath
$securityFindings | Export-Csv -Path ".\security_findings.csv" -NoTypeInformation -Encoding UTF8

# Logganalys-rapport: samla ERROR-sammanfattning + FAILED-lista, DENIED för helhetsbilden
$errorsTotal = ($logIssueCounts | Measure-Object ERROR -Sum).Sum
$failedTotal = ($logIssueCounts | Measure-Object FAILED -Sum).Sum
$deniedTotal = ($logIssueCounts | Measure-Object DENIED -Sum).Sum

# Hämta själva FAILED-raderna som lista
$failedLoginLines = Select-String -Path (Join-Path $RootPath "logs\*.log") -Pattern 'FAILED' -AllMatches -Encoding UTF8 -ErrorAction SilentlyContinue |
Select-Object Path, Line

# Backup detection: supports .conf.bak and .rules.bak

# Get all .bak files anywhere under backups
$backupFiles = Get-ChildItem -Path (Join-Path $RootPath "backups") -Recurse -File -Filter "*.bak" -ErrorAction SilentlyContinue

# Remove extensions
function Get-RootName($filename) {
  $name = [System.IO.Path]::GetFileNameWithoutExtension($filename)
  $name = [System.IO.Path]::GetFileNameWithoutExtension($name) 
  return $name
}

# Build map of backup root name
$backupMap = @{}
foreach ($bf in $backupFiles) {
  $root = Get-RootName $bf.Name
  $backupMap[$root] = $bf.LastWriteTime
}

# Compare config files (also using root names)
$missingBackups = foreach ($f in $configFilesOnly) {
  $configRoot = Get-RootName $f.Name

  if (-not $backupMap.ContainsKey($configRoot)) {
    [pscustomobject]@{
      File         = $f.Name
      RelativePath = Get-RelativePath -FullPath $f.FullName -Root $RootPath
      HasBackup    = $false
      Note         = "No .bak backup found"
    }
  }
  elseif ($backupMap[$configRoot] -lt $weekAgo) {
    [pscustomobject]@{
      File         = $f.Name
      RelativePath = Get-RelativePath -FullPath $f.FullName -Root $RootPath
      HasBackup    = $true
      Note         = ".bak backup older than 7 days"
    }
  }
}
# Export missing/old backup info
$missingBackups | Export-Csv -Path ".\missing_backups.csv" -NoTypeInformation -Encoding UTF8 -Force

# Jämför mot baseline-router.conf (Compare-Object) och rapportera avvikelser
$baselinePath = Join-Path $RootPath "baseline\baseline-router.conf"
$baselineText = if (Test-Path $baselinePath) { Get-Content -Path $baselinePath -Raw -Encoding UTF8 } else { "" }

# routers\*.conf via -Filter (explicit per kravlistan)
$routersPath = Join-Path $RootPath "routers"
$routerConfs = if (Test-Path $routersPath) {
  Get-ChildItem -Path $routersPath -File -Filter "*.conf" -ErrorAction SilentlyContinue
} else { @() }

$baselineDiffs = foreach ($rc in $routerConfs) {
  $current = Get-Content -Path $rc.FullName -Raw -Encoding UTF8

  $diff = Compare-Object `
    -ReferenceObject ($baselineText -split '\r?\n') `
    -DifferenceObject ($current      -split '\r?\n') `
    -IncludeEqual:$false

  foreach ($d in $diff) {
    [pscustomobject]@{
      Router             = $rc.Name
      RelativePath       = Get-RelativePath -FullPath $rc.FullName -Root $RootPath
      Side               = $d.SideIndicator
      Line               = $d.InputObject
      MissingFromCurrent = ($d.SideIndicator -eq "<=")
    }
  }
}

$baselineDiffs | Export-Csv -Path ".\baseline_diffs.csv" -NoTypeInformation -Encoding UTF8


# security_audit.txt
# sammanfattning av ERROR, lista FAILED, varningar om svaga configs, saknade backups,
# och baseline-avvikelser inkl. "saknade säkerhetsinställningar"

$topErrorFilesText = ($logIssueCounts |
  Sort-Object ERROR -Descending |
  Select-Object -First 5 |
  ForEach-Object { "  - $($_.RelativePath): $($_.ERROR) errors" }) -join "`n"


$failedListText = ($failedLoginLines |
  Select-Object -First 10 |
  ForEach-Object { "  - $((Get-RelativePath -FullPath $_.Path -Root $RootPath)): $($_.Line)" }) -join "`n"

$weakConfigsText = ($securityFindings |
  Group-Object Issue |
  ForEach-Object { "  - $($_.Name): $($_.Count)" }) -join "`n"

$missingBackupsText = if ($missingBackups) {
  ($missingBackups | ForEach-Object { "  - $($_.File) ($($_.Note))" }) -join "`n"
}
else { "  - None" }

$baselineMissingText = if ($baselineDiffs) {
  ($baselineDiffs |
  Where-Object { $_.MissingFromCurrent -eq $true } |
  Select-Object -First 10 |
  ForEach-Object { "  - $($_.Router): missing => $($_.Line)" }) -join "`n"
}
else { "  - No deviations" }

# Recently changed files (last 7 days) – path + date, newest first
$recentFilesSorted = $recentFiles | Sort-Object LastWriteTime -Descending
$recentFilesBlock = if ($recentFilesSorted) {
  ( $recentFilesSorted |
  ForEach-Object {
    "  - {0} ({1})" -f (Get-RelativePath -FullPath $_.FullName -Root $RootPath), $_.LastWriteTime.ToString("yyyy-MM-dd HH:mm")
  }
    ) -join "`n"
}
else {
  "  - None"
}


$report = @"
================================================================================
                        SECURITY AUDIT REPORT
================================================================================
Audit base date: $($Now.ToString("yyyy-MM-dd"))
Audit path     : $(Resolve-Path $RootPath)

DEL A - FILESYSTEM INVENTORY
----------------------------
Files changed last 7 days: $(@($recentFiles).Count)
$recentFilesBlock

By type (extension / count / total MB):
$(
    ( $fileTypeStats |
      ForEach-Object {
        "  - {0,-8} {1,4} files / {2} MB" -f $_.Name, $_.Count, $_.TotalSizeMB
      }
    ) -join "`n"
)

Top 5 largest log files:
$(
 ($top5LogFiles | ForEach-Object { "  - {0} ({1} MB)" -f $_.RelativePath, $_.SizeMB }) -join "`n"
)

DEL B - SECURITY CHECK (LOGS & IPS)
-----------------------------------
ERROR total:  $errorsTotal
FAILED total: $failedTotal
DENIED total: $deniedTotal

Top files by ERROR count:
$topErrorFilesText

Failed login lines:
$failedListText

Unique IPs found in configs ($(@($uniqueIPsSorted).Count)):
$uniqueIPsBlock


DEL C - ADVANCED ANALYSIS
-------------------------
Weak / risky configuration findings:
$weakConfigsText

Missing / old backups (>7 days):
$missingBackupsText

Baseline deviations (missing security settings from baseline):
$baselineMissingText

NOTES
-----
- Base date is fixed to 2024-10-14 per assignment to make "last 7 days" consistent.
- See CSV outputs for full details:
  * config_inventory.csv
  * log_issue_counts.csv
  * security_findings.csv
  * missing_backups.csv
  * baseline_diffs.csv
"@

$report | Out-File -FilePath ".\security_audit.txt" -Encoding UTF8

Write-Host "Done. Created:"
" - security_audit.txt"
" - config_inventory.csv"
" - log_issue_counts.csv"
" - unique_ips.txt"
" - security_findings.csv"
" - missing_backups.csv"
" - baseline_diffs.csv"

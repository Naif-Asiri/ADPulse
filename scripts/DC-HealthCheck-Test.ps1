#Requires -Modules ActiveDirectory
# DC Health Check - Test Script
# Run as Administrator on any Domain Controller
# Usage: PowerShell -ExecutionPolicy Bypass -File ".\DC-HealthCheck-Test.ps1"

$ReportPath = "$env:USERPROFILE\Desktop\DC-HealthCheck-$(Get-Date -Format 'yyyy-MM-dd_HH-mm').html"
$CriticalServices = @("Netlogon", "ADWS", "DNS", "Kdc", "Dfsr", "W32Time")

function Get-StatusBadge {
    param($Status)
    switch ($Status) {
        "OK"   { return '<span class="badge ok">OK</span>' }
        "WARN" { return '<span class="badge warn">WARN</span>' }
        "FAIL" { return '<span class="badge fail">FAIL</span>' }
        default{ return '<span class="badge unknown">UNKNOWN</span>' }
    }
}

function Invoke-RemoteCommand {
    param($ComputerName, [scriptblock]$ScriptBlock, $ArgumentList)
    try {
        if ($ArgumentList) {
            return Invoke-Command -ComputerName $ComputerName -ScriptBlock $ScriptBlock -ArgumentList $ArgumentList -ErrorAction Stop
        } else {
            return Invoke-Command -ComputerName $ComputerName -ScriptBlock $ScriptBlock -ErrorAction Stop
        }
    } catch {
        return $null
    }
}

# STEP 1 - DISCOVER DCs
Write-Host ""
Write-Host "[1/4] Discovering Domain Controllers..." -ForegroundColor Cyan
try {
    $Domain     = Get-ADDomain -ErrorAction Stop
    $DomainName = $Domain.DNSRoot
    $DCs        = Get-ADDomainController -Filter * -ErrorAction Stop | Select-Object -ExpandProperty HostName
    Write-Host "      Domain : $DomainName" -ForegroundColor Gray
    Write-Host "      Found  : $($DCs.Count) DC(s) - $($DCs -join ', ')" -ForegroundColor Gray
} catch {
    Write-Host "      ERROR: Could not query AD. Run this as Domain Admin on a DC." -ForegroundColor Red
    exit 1
}

# STEP 2 - FSMO ROLES
Write-Host "[2/4] Querying FSMO Role Holders..." -ForegroundColor Cyan
$Forest = Get-ADForest
$FSMORoles = [ordered]@{
    "Schema Master"         = $Forest.SchemaMaster
    "Domain Naming Master"  = $Forest.DomainNamingMaster
    "PDC Emulator"          = $Domain.PDCEmulator
    "RID Master"            = $Domain.RIDMaster
    "Infrastructure Master" = $Domain.InfrastructureMaster
}

$FSMORows = ""
foreach ($role in $FSMORoles.GetEnumerator()) {
    $holder = $role.Value
    $online  = Test-Connection -ComputerName $holder -Count 1 -Quiet -ErrorAction SilentlyContinue
    $status  = if ($online) { "OK" } else { "FAIL" }
    $badge   = Get-StatusBadge $status
    $FSMORows += "<tr><td>" + $role.Key + "</td><td class='mono'>" + $holder + "</td><td>" + $badge + "</td></tr>"
    Write-Host "      $($role.Key): $holder [$status]" -ForegroundColor Gray
}

# STEP 3 - REPLICATION
Write-Host "[3/4] Checking AD Replication..." -ForegroundColor Cyan
$ReplRaw    = repadmin /replsummary 2>&1
$ReplLines  = $ReplRaw | Where-Object { $_ -match '\S' }
$ReplErrors = $ReplRaw | Where-Object { $_ -match 'error|fail' -and $_ -notmatch '^Source|^Destination' }
$ReplStatus = if ($ReplErrors.Count -gt 0) { "FAIL" } else { "OK" }
$ReplBadge  = Get-StatusBadge $ReplStatus
$ReplText   = ($ReplLines | Out-String).Trim() -replace '<','&lt;' -replace '>','&gt;'
Write-Host "      Replication Status: $ReplStatus" -ForegroundColor Gray

# STEP 4 - SERVICES PER DC
Write-Host "[4/4] Checking Critical Services on each DC..." -ForegroundColor Cyan
$ServiceData = @{}

foreach ($dc in $DCs) {
    Write-Host "      Checking $dc ..." -ForegroundColor Gray

    $svcBlock = {
        param($svcList)
        $svcList | ForEach-Object {
            $svc = Get-Service -Name $_ -ErrorAction SilentlyContinue
            [PSCustomObject]@{
                Name   = $_
                Status = if ($svc) { $svc.Status.ToString() } else { "NotFound" }
            }
        }
    }

    $uptimeBlock = {
        $os   = Get-CimInstance Win32_OperatingSystem
        $span = (Get-Date) - $os.LastBootUpTime
        "$([int]$span.TotalDays)d $($span.Hours)h $($span.Minutes)m"
    }

    $services = Invoke-RemoteCommand -ComputerName $dc -ScriptBlock $svcBlock -ArgumentList (,$CriticalServices)
    $uptime   = Invoke-RemoteCommand -ComputerName $dc -ScriptBlock $uptimeBlock

    $ServiceData[$dc] = @{
        Services = $services
        Uptime   = if ($uptime) { $uptime } else { "N/A" }
    }
}

# BUILD DC CARDS
$DCCards = ""
foreach ($dc in $DCs) {
    $data    = $ServiceData[$dc]
    $svcRows = ""
    $dcFail  = $false

    if ($data.Services) {
        foreach ($svc in $data.Services) {
            $running = $svc.Status -eq "Running"
            if (-not $running) { $dcFail = $true }
            if ($running) {
                $badge = '<span class="badge ok">Running</span>'
            } else {
                $badge = '<span class="badge fail">' + $svc.Status + '</span>'
            }
            $svcRows += "<tr><td>" + $svc.Name + "</td><td>" + $badge + "</td></tr>"
        }
    } else {
        $svcRows = "<tr><td colspan='2' class='unreachable'>Could not reach this DC remotely</td></tr>"
        $dcFail  = $true
    }

    $cardClass = if ($dcFail) { "card-fail" } else { "card-ok" }
    $upStr     = $data.Uptime

    $DCCards += "<div class='dc-card " + $cardClass + "'>"
    $DCCards += "<div class='dc-header'>"
    $DCCards += "<span class='dc-name'>" + $dc + "</span>"
    $DCCards += "<span class='dc-uptime'>Uptime: " + $upStr + "</span>"
    $DCCards += "</div>"
    $DCCards += "<table class='svc-table'><thead><tr><th>Service</th><th>Status</th></tr></thead>"
    $DCCards += "<tbody>" + $svcRows + "</tbody></table>"
    $DCCards += "</div>"
}

# OVERALL STATUS
$OverallStatus = if ($ReplStatus -eq "FAIL" -or $DCCards -match "card-fail") { "DEGRADED" } else { "HEALTHY" }
$OverallClass  = if ($OverallStatus -eq "HEALTHY") { "summary-ok" } else { "summary-fail" }
$OverallIcon   = if ($OverallStatus -eq "HEALTHY") { "&#10003;" } else { "&#9888;" }
$GeneratedAt   = Get-Date -Format "dddd, MMMM dd yyyy  -  HH:mm:ss"

# BUILD CSS
$css  = "body { background:#0d0f14; color:#cdd6f4; font-family:'Segoe UI',sans-serif; font-size:14px; padding:40px 32px; max-width:1100px; margin:0 auto; }"
$css += "* { box-sizing:border-box; margin:0; padding:0; }"
$css += ".report-header { border-left:3px solid #cba6f7; padding-left:20px; margin-bottom:36px; }"
$css += ".report-header h1 { font-size:22px; font-weight:700; color:#fff; margin-bottom:4px; }"
$css += ".report-header .meta { font-family:monospace; font-size:11px; color:#6c7494; }"
$css += ".domain-tag { display:inline-block; background:#1a1e28; border:1px solid #252a38; border-radius:4px; padding:2px 10px; font-family:monospace; font-size:12px; color:#89b4fa; margin-top:8px; }"
$css += ".summary-bar { display:flex; align-items:center; gap:16px; padding:16px 20px; border-radius:8px; margin-bottom:32px; border:1px solid #252a38; }"
$css += ".summary-ok { background:#1e2d1f; border-color:#a6e3a1 !important; }"
$css += ".summary-fail { background:#2d1219; border-color:#f38ba8 !important; }"
$css += ".summary-icon { font-size:28px; }"
$css += ".summary-label { font-size:18px; font-weight:700; }"
$css += ".summary-ok .summary-label { color:#a6e3a1; }"
$css += ".summary-fail .summary-label { color:#f38ba8; }"
$css += ".summary-detail { font-size:12px; color:#6c7494; font-family:monospace; }"
$css += ".section-title { font-size:11px; font-weight:600; letter-spacing:0.12em; text-transform:uppercase; color:#6c7494; margin-bottom:14px; margin-top:36px; }"
$css += ".badge { display:inline-block; padding:2px 10px; border-radius:4px; font-family:monospace; font-size:11px; font-weight:600; }"
$css += ".badge.ok { background:#1e2d1f; color:#a6e3a1; border:1px solid #a6e3a1; }"
$css += ".badge.warn { background:#2d2710; color:#f9e2af; border:1px solid #f9e2af; }"
$css += ".badge.fail { background:#2d1219; color:#f38ba8; border:1px solid #f38ba8; }"
$css += ".badge.unknown { background:#1a1e28; color:#6c7494; border:1px solid #252a38; }"
$css += "table { width:100%; border-collapse:collapse; font-size:13px; }"
$css += "th { text-align:left; padding:8px 12px; font-size:10px; font-weight:600; letter-spacing:0.08em; text-transform:uppercase; color:#6c7494; border-bottom:1px solid #252a38; background:#13161d; }"
$css += "td { padding:9px 12px; border-bottom:1px solid #252a38; vertical-align:middle; }"
$css += "tr:last-child td { border-bottom:none; }"
$css += "tr:hover td { background:#1a1e28; }"
$css += ".mono { font-family:monospace; font-size:12px; }"
$css += ".fsmo-wrap { background:#13161d; border:1px solid #252a38; border-radius:8px; overflow:hidden; }"
$css += ".repl-block { background:#13161d; border:1px solid #252a38; border-radius:8px; overflow:hidden; }"
$css += ".repl-header { display:flex; align-items:center; justify-content:space-between; padding:12px 16px; border-bottom:1px solid #252a38; }"
$css += ".repl-header span { font-weight:600; font-size:13px; }"
$css += ".repl-raw { padding:14px 16px; font-family:monospace; font-size:11px; color:#6c7494; white-space:pre-wrap; word-break:break-all; max-height:260px; overflow-y:auto; line-height:1.7; }"
$css += ".dc-grid { display:grid; grid-template-columns:repeat(auto-fill,minmax(320px,1fr)); gap:16px; }"
$css += ".dc-card { background:#13161d; border:1px solid #252a38; border-radius:8px; overflow:hidden; }"
$css += ".dc-card.card-ok { border-top:3px solid #a6e3a1; }"
$css += ".dc-card.card-fail { border-top:3px solid #f38ba8; }"
$css += ".dc-header { display:flex; justify-content:space-between; align-items:center; padding:12px 14px; border-bottom:1px solid #252a38; background:#1a1e28; }"
$css += ".dc-name { font-family:monospace; font-weight:600; font-size:13px; color:#89b4fa; }"
$css += ".dc-uptime { font-size:11px; color:#6c7494; font-family:monospace; }"
$css += ".svc-table td { padding:7px 14px; font-size:12px; }"
$css += ".unreachable { color:#f9e2af; font-family:monospace; font-size:12px; }"
$css += ".report-footer { margin-top:48px; padding-top:16px; border-top:1px solid #252a38; font-family:monospace; font-size:11px; color:#6c7494; text-align:center; }"

# BUILD HTML
$html  = "<!DOCTYPE html><html lang='en'><head><meta charset='UTF-8'>"
$html += "<title>DC Health Report - " + $DomainName + "</title>"
$html += "<style>" + $css + "</style></head><body>"

$html += "<div class='report-header'>"
$html += "<h1>Domain Controller Health Report</h1>"
$html += "<div class='meta'>Generated: " + $GeneratedAt + "</div>"
$html += "<div class='domain-tag'>" + $DomainName + "</div>"
$html += "</div>"

$html += "<div class='summary-bar " + $OverallClass + "'>"
$html += "<div class='summary-icon'>" + $OverallIcon + "</div>"
$html += "<div><div class='summary-label'>" + $OverallStatus + "</div>"
$html += "<div class='summary-detail'>" + $DCs.Count + " DC(s) checked &nbsp;&middot;&nbsp; 3 check categories</div></div>"
$html += "</div>"

$html += "<div class='section-title'>FSMO Role Holders</div>"
$html += "<div class='fsmo-wrap'><table><thead><tr><th>Role</th><th>Holder</th><th>Status</th></tr></thead>"
$html += "<tbody>" + $FSMORows + "</tbody></table></div>"

$html += "<div class='section-title'>AD Replication Summary</div>"
$html += "<div class='repl-block'>"
$html += "<div class='repl-header'><span>repadmin /replsummary</span>" + $ReplBadge + "</div>"
$html += "<div class='repl-raw'>" + $ReplText + "</div>"
$html += "</div>"

$html += "<div class='section-title'>Critical Services - Per DC</div>"
$html += "<div class='dc-grid'>" + $DCCards + "</div>"

$html += "<div class='report-footer'>DC-HealthCheck-Test.ps1 &nbsp;&middot;&nbsp; " + $DCs.Count + " Domain Controller(s) &nbsp;&middot;&nbsp; " + $DomainName + "</div>"
$html += "</body></html>"

# SAVE AND OPEN
$html | Out-File -FilePath $ReportPath -Encoding UTF8
Write-Host ""
Write-Host "Done! Report saved to: $ReportPath" -ForegroundColor Green
Write-Host "Opening in browser..." -ForegroundColor Gray
Start-Process $ReportPath

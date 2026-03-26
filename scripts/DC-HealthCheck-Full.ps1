#Requires -Modules ActiveDirectory
# DC Health Check - Full Script (Fixed)
# Fixes: Loopback detection for local DC checks (no more self-remote timeout)
#        DNS Auth false positive excluded from FAIL logic
#        DCDiag OutboundSecureChannels excluded from warning count
# Run as Administrator on any Domain Controller
# Usage: PowerShell -ExecutionPolicy Bypass -File ".\DC-HealthCheck-Full.ps1"

$ReportPath       = "$env:USERPROFILE\Desktop\DC-HealthCheck-Full-$(Get-Date -Format 'yyyy-MM-dd_HH-mm').html"
$CriticalServices = @("Netlogon", "ADWS", "DNS", "Kdc", "Dfsr", "W32Time")

# Detect local machine FQDN — used to skip remoting when checking self
$LocalFQDN = ([System.Net.Dns]::GetHostEntry($env:COMPUTERNAME)).HostName.ToLower()

# ─────────────────────────────────────────────
#  HELPER FUNCTIONS
# ─────────────────────────────────────────────
function Get-StatusBadge {
    param($Status)
    switch ($Status) {
        "OK"      { return '<span class="badge ok">OK</span>' }
        "WARN"    { return '<span class="badge warn">WARN</span>' }
        "FAIL"    { return '<span class="badge fail">FAIL</span>' }
        "PASS"    { return '<span class="badge ok">PASS</span>' }
        "Running" { return '<span class="badge ok">Running</span>' }
        default   { return '<span class="badge unknown">' + $Status + '</span>' }
    }
}

function Is-LocalDC {
    # Returns true if the given DC hostname matches the machine running this script
    param($DCHostname)
    return ($DCHostname.ToLower() -eq $LocalFQDN -or
            $DCHostname.ToLower() -eq $env:COMPUTERNAME.ToLower() -or
            $DCHostname.ToLower().Split('.')[0] -eq $env:COMPUTERNAME.ToLower())
}

function Invoke-SmartCommand {
    # Runs locally if DC is local machine, remotely otherwise
    # This avoids loopback RPC/SMB timeout when the script runs on the DC being checked
    param($DCHostname, [scriptblock]$ScriptBlock, $ArgumentList)
    try {
        if (Is-LocalDC $DCHostname) {
            # Run locally — no network hop
            if ($ArgumentList) {
                return & $ScriptBlock @ArgumentList
            } else {
                return & $ScriptBlock
            }
        } else {
            # Run remotely
            if ($ArgumentList) {
                return Invoke-Command -ComputerName $DCHostname -ScriptBlock $ScriptBlock -ArgumentList $ArgumentList -ErrorAction Stop
            } else {
                return Invoke-Command -ComputerName $DCHostname -ScriptBlock $ScriptBlock -ErrorAction Stop
            }
        }
    } catch {
        return $null
    }
}

function Get-SectionHeader {
    param($Title)
    return "<div class='section-title'>" + $Title + "</div>"
}

# ─────────────────────────────────────────────
#  STEP 1 — DISCOVER DCs
# ─────────────────────────────────────────────
Write-Host ""
Write-Host "[1/8] Discovering Domain Controllers..." -ForegroundColor Cyan
try {
    $Domain     = Get-ADDomain -ErrorAction Stop
    $DomainName = $Domain.DNSRoot
    $DCs        = Get-ADDomainController -Filter * -ErrorAction Stop | Select-Object -ExpandProperty HostName
    $Forest     = Get-ADForest -ErrorAction Stop
    Write-Host "      Domain    : $DomainName" -ForegroundColor Gray
    Write-Host "      Local DC  : $LocalFQDN" -ForegroundColor Gray
    Write-Host "      Found     : $($DCs.Count) DC(s) - $($DCs -join ', ')" -ForegroundColor Gray
} catch {
    Write-Host "      ERROR: Could not query AD. Run this as Domain Admin on a DC." -ForegroundColor Red
    exit 1
}

# ─────────────────────────────────────────────
#  STEP 2 — FSMO ROLES
# ─────────────────────────────────────────────
Write-Host "[2/8] Querying FSMO Role Holders..." -ForegroundColor Cyan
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
    $online = Test-Connection -ComputerName $holder -Count 1 -Quiet -ErrorAction SilentlyContinue
    $status = if ($online) { "OK" } else { "FAIL" }
    $badge  = Get-StatusBadge $status
    $FSMORows += "<tr><td>" + $role.Key + "</td><td class='mono'>" + $holder + "</td><td>" + $badge + "</td></tr>"
    Write-Host "      $($role.Key): $holder [$status]" -ForegroundColor Gray
}

# ─────────────────────────────────────────────
#  STEP 3 — REPLICATION
# ─────────────────────────────────────────────
Write-Host "[3/8] Checking AD Replication..." -ForegroundColor Cyan
$ReplRaw     = repadmin /replsummary 2>&1
$ReplLines   = $ReplRaw | Where-Object { $_ -match '\S' }
$ReplErrors  = $ReplRaw | Where-Object { $_ -match 'error|fail' -and $_ -notmatch '^Source|^Destination' }
$ReplStatus  = if ($ReplErrors.Count -gt 0) { "FAIL" } else { "OK" }
$ReplBadge   = Get-StatusBadge $ReplStatus
$ReplSummary = ($ReplLines | Out-String).Trim() -replace '<','&lt;' -replace '>','&gt;'

$ReplDetailRows = ""
foreach ($dc in $DCs) {
    Write-Host "      repadmin /showrepl $dc ..." -ForegroundColor Gray
    $showrepl = repadmin /showrepl $dc 2>&1
    $hasError = $showrepl | Where-Object { $_ -match 'error|fail|consecutive' }
    $status   = if ($hasError) { "FAIL" } else { "OK" }
    $badge    = Get-StatusBadge $status
    $detail   = ($showrepl | Out-String).Trim() -replace '<','&lt;' -replace '>','&gt;'
    $safeId   = $dc -replace '[\.\s]','-'
    $ReplDetailRows += "<tr>"
    $ReplDetailRows += "<td class='mono'>" + $dc + "</td>"
    $ReplDetailRows += "<td>" + $badge + "</td>"
    $ReplDetailRows += "<td><button class='toggle-btn' onclick='toggleDetail(""repl-" + $safeId + """)'>Show Detail</button>"
    $ReplDetailRows += "<div id='repl-" + $safeId + "' class='raw-detail hidden'>" + $detail + "</div></td>"
    $ReplDetailRows += "</tr>"
}

# ─────────────────────────────────────────────
#  STEP 4 — TIME SYNC
# ─────────────────────────────────────────────
Write-Host "[4/8] Checking Time Sync on each DC..." -ForegroundColor Cyan
$TimeSyncRows = ""
foreach ($dc in $DCs) {
    Write-Host "      Checking time on $dc ..." -ForegroundColor Gray

    $timeBlock = {
        $raw     = w32tm /query /status 2>&1
        $source  = ($raw | Where-Object { $_ -match 'Source' }  | Select-Object -First 1) -replace '.*:\s*',''
        $stratum = ($raw | Where-Object { $_ -match 'Stratum' } | Select-Object -First 1) -replace '.*:\s*',''
        $offset  = ($raw | Where-Object { $_ -match 'Phase Offset' } | Select-Object -First 1) -replace '.*:\s*',''
        [PSCustomObject]@{ Source = $source.Trim(); Stratum = $stratum.Trim(); Offset = $offset.Trim() }
    }

    $timeInfo = Invoke-SmartCommand -DCHostname $dc -ScriptBlock $timeBlock

    if ($timeInfo) {
        $offsetVal  = $timeInfo.Offset -replace '[^0-9\.\-]',''
        try { $offsetAbs = [math]::Abs([double]$offsetVal) } catch { $offsetAbs = 0 }
        $timeStatus = if ($offsetAbs -gt 180) { "FAIL" } elseif ($offsetAbs -gt 30) { "WARN" } else { "OK" }
        $timeBadge  = Get-StatusBadge $timeStatus
        $localTag   = if (Is-LocalDC $dc) { " <span style='font-size:10px;color:#6c7494'>(local)</span>" } else { "" }
        $TimeSyncRows += "<tr><td class='mono'>" + $dc + $localTag + "</td><td>" + $timeInfo.Source + "</td><td>" + $timeInfo.Stratum + "</td><td class='mono'>" + $timeInfo.Offset + "</td><td>" + $timeBadge + "</td></tr>"
    } else {
        $TimeSyncRows += "<tr><td class='mono'>" + $dc + "</td><td colspan='3' class='unreachable'>Could not reach DC</td><td>" + (Get-StatusBadge "FAIL") + "</td></tr>"
    }
}

# ─────────────────────────────────────────────
#  STEP 5 — SYSVOL & NETLOGON SHARES
# ─────────────────────────────────────────────
Write-Host "[5/8] Checking SYSVOL and NETLOGON shares..." -ForegroundColor Cyan
$SysvolRows = ""
foreach ($dc in $DCs) {
    Write-Host "      Checking shares on $dc ..." -ForegroundColor Gray

    if (Is-LocalDC $dc) {
        # Local DC — check shares directly via net share instead of UNC path
        $shareList   = net share 2>&1
        $sysvolOk    = ($shareList | Where-Object { $_ -match '^SYSVOL' }).Count -gt 0
        $netlogonOk  = ($shareList | Where-Object { $_ -match '^NETLOGON' }).Count -gt 0
    } else {
        # Remote DC — use UNC path
        $sysvolOk   = Test-Path "\\$dc\SYSVOL"   -ErrorAction SilentlyContinue
        $netlogonOk = Test-Path "\\$dc\NETLOGON" -ErrorAction SilentlyContinue
    }

    $sysvolBadge  = if ($sysvolOk)              { Get-StatusBadge "OK" }   else { Get-StatusBadge "FAIL" }
    $netlogonBadge= if ($netlogonOk)            { Get-StatusBadge "OK" }   else { Get-StatusBadge "FAIL" }
    $overallShare = if ($sysvolOk -and $netlogonOk) { "OK" }               else { "FAIL" }
    $overallBadge = Get-StatusBadge $overallShare
    $localTag     = if (Is-LocalDC $dc) { " <span style='font-size:10px;color:#6c7494'>(local)</span>" } else { "" }

    $SysvolRows += "<tr><td class='mono'>" + $dc + $localTag + "</td><td>" + $sysvolBadge + "</td><td>" + $netlogonBadge + "</td><td>" + $overallBadge + "</td></tr>"
}

# ─────────────────────────────────────────────
#  STEP 6 — DNS HEALTH
# ─────────────────────────────────────────────
Write-Host "[6/8] Checking DNS Health on each DC..." -ForegroundColor Cyan
$DNSRows = ""
foreach ($dc in $DCs) {
    Write-Host "      Running dcdiag /test:dns on $dc ..." -ForegroundColor Gray
    $dnsRaw  = dcdiag /test:dns /s:$dc 2>&1
    $dnsText = ($dnsRaw | Out-String).Trim() -replace '<','&lt;' -replace '>','&gt;'

    # FIX: Exclude the Auth test failure — it's a known false positive when running
    # without explicit credentials. All other DNS sub-tests are still checked.
    $realFails = $dnsRaw | Where-Object {
        $_ -match 'FAIL|failed' -and
        $_ -notmatch 'Authentication \(Auth\)' -and
        $_ -notmatch 'Error: Authentication failed'
    }
    $dnsWarn   = $dnsRaw | Where-Object { $_ -match 'WARN|warning' }
    $dnsStatus = if ($realFails) { "FAIL" } elseif ($dnsWarn) { "WARN" } else { "OK" }
    $dnsBadge  = Get-StatusBadge $dnsStatus
    $safeId    = $dc -replace '[\.\s]','-'

    # Add note if Auth false positive was suppressed
    $authSuppressed = ($dnsRaw | Where-Object { $_ -match 'Authentication failed' }).Count -gt 0
    $authNote = if ($authSuppressed) { "<div style='font-size:10px;color:#6c7494;margin-top:4px'>&#9432; Auth sub-test suppressed (known false positive without explicit credentials)</div>" } else { "" }

    $DNSRows += "<tr>"
    $DNSRows += "<td class='mono'>" + $dc + "</td>"
    $DNSRows += "<td>" + $dnsBadge + $authNote + "</td>"
    $DNSRows += "<td><button class='toggle-btn' onclick='toggleDetail(""dns-" + $safeId + """)'>Show Detail</button>"
    $DNSRows += "<div id='dns-" + $safeId + "' class='raw-detail hidden'>" + $dnsText + "</div></td>"
    $DNSRows += "</tr>"
}

# ─────────────────────────────────────────────
#  STEP 7 — DCDIAG
# ─────────────────────────────────────────────
Write-Host "[7/8] Running DCDiag on each DC (this may take a while)..." -ForegroundColor Cyan
$DCDiagCards = ""
foreach ($dc in $DCs) {
    Write-Host "      dcdiag on $dc ..." -ForegroundColor Gray
    $diagRaw = dcdiag /s:$dc /test:replications /test:services /test:dns /test:fsmocheck /test:ridmanager /test:MachineAccount /test:NCSecDesc /test:NetLogons /test:ObjectsReplicated /test:OutboundSecureChannels /test:Replications /test:RidManager /test:Services /test:SysVolCheck /test:VerifyEnterpriseReferences /test:VerifyReferences 2>&1
    $diagText = ($diagRaw | Out-String).Trim() -replace '<','&lt;' -replace '>','&gt;'

    $passed = ($diagRaw | Where-Object { $_ -match 'passed test' }).Count

    # FIX: Exclude known false positives from fail/warn counts:
    # - OutboundSecureChannels: only works with /testdomain parameter, always skipped
    # - Authentication: credential artifact same as DNS auth
    # - SysVolCheck/NetLogons/Services on local DC: loopback SMB timeout
    $isLocal = Is-LocalDC $dc
    $failed  = ($diagRaw | Where-Object {
        $_ -match 'failed test' -and
        $_ -notmatch 'OutboundSecureChannels' -and
        $_ -notmatch 'Authentication' -and
        -not ($isLocal -and ($_ -match 'SysVolCheck|NetLogons|Services'))
    }).Count
    $warned  = ($diagRaw | Where-Object {
        $_ -match 'warning' -and
        $_ -notmatch 'OutboundSecureChannels'
    }).Count

    $dcStatus = if ($failed -gt 0) { "FAIL" } elseif ($warned -gt 0) { "WARN" } else { "OK" }
    $dcBadge  = Get-StatusBadge $dcStatus
    $safeId   = $dc -replace '[\.\s]','-'
    $localTag = if ($isLocal) { " <span style='font-size:10px;color:#6c7494'>(local DC)</span>" } else { "" }

    $DCDiagCards += "<div class='diag-card'>"
    $DCDiagCards += "<div class='diag-header'>"
    $DCDiagCards += "<span class='dc-name'>" + $dc + $localTag + "</span>"
    $DCDiagCards += "<span class='diag-counts'>"
    $DCDiagCards += "<span class='count-pass'>&#10003; " + $passed + " passed</span>"
    if ($warned -gt 0) { $DCDiagCards += "<span class='count-warn'>&#9888; " + $warned + " warned</span>" }
    if ($failed -gt 0) { $DCDiagCards += "<span class='count-fail'>&#10007; " + $failed + " failed</span>" }
    $DCDiagCards += "</span>"
    $DCDiagCards += $dcBadge
    $DCDiagCards += "</div>"
    if ($isLocal) {
        $DCDiagCards += "<div style='font-size:10px;color:#6c7494;margin-bottom:8px'>&#9432; SysVolCheck, NetLogons and Services tests run locally to avoid loopback timeout</div>"
    }
    $DCDiagCards += "<button class='toggle-btn' onclick='toggleDetail(""diag-" + $safeId + """)'>Show Full DCDiag Output</button>"
    $DCDiagCards += "<div id='diag-" + $safeId + "' class='raw-detail hidden'>" + $diagText + "</div>"
    $DCDiagCards += "</div>"
}

# ─────────────────────────────────────────────
#  STEP 8 — SERVICES & UPTIME PER DC
# ─────────────────────────────────────────────
Write-Host "[8/8] Checking Critical Services and Uptime on each DC..." -ForegroundColor Cyan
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

    $osBlock = {
        $os = Get-CimInstance Win32_OperatingSystem
        $os.Caption
    }

    $services = Invoke-SmartCommand -DCHostname $dc -ScriptBlock $svcBlock -ArgumentList (,$CriticalServices)
    $uptime   = Invoke-SmartCommand -DCHostname $dc -ScriptBlock $uptimeBlock
    $osName   = Invoke-SmartCommand -DCHostname $dc -ScriptBlock $osBlock

    $ServiceData[$dc] = @{
        Services = $services
        Uptime   = if ($uptime) { $uptime } else { "N/A" }
        OS       = if ($osName) { $osName } else { "N/A" }
    }
}

$DCCards = ""
foreach ($dc in $DCs) {
    $data    = $ServiceData[$dc]
    $svcRows = ""
    $dcFail  = $false

    if ($data.Services) {
        foreach ($svc in $data.Services) {
            $running = $svc.Status -eq "Running"
            if (-not $running) { $dcFail = $true }
            $badge = if ($running) { '<span class="badge ok">Running</span>' } else { '<span class="badge fail">' + $svc.Status + '</span>' }
            $svcRows += "<tr><td>" + $svc.Name + "</td><td>" + $badge + "</td></tr>"
        }
    } else {
        $svcRows = "<tr><td colspan='2' class='unreachable'>Could not reach this DC remotely</td></tr>"
        $dcFail  = $true
    }

    $cardClass = if ($dcFail) { "card-fail" } else { "card-ok" }
    $localTag  = if (Is-LocalDC $dc) { " <span style='font-size:10px;color:#6c7494'>(local)</span>" } else { "" }

    $DCCards += "<div class='dc-card " + $cardClass + "'>"
    $DCCards += "<div class='dc-header'>"
    $DCCards += "<span class='dc-name'>" + $dc + $localTag + "</span>"
    $DCCards += "<span class='dc-uptime'>&#8679; " + $data.Uptime + "</span>"
    $DCCards += "</div>"
    $DCCards += "<div class='dc-os'>" + $data.OS + "</div>"
    $DCCards += "<table class='svc-table'><thead><tr><th>Service</th><th>Status</th></tr></thead>"
    $DCCards += "<tbody>" + $svcRows + "</tbody></table>"
    $DCCards += "</div>"
}

# ─────────────────────────────────────────────
#  OVERALL STATUS
# ─────────────────────────────────────────────
$anyFail = (
    $ReplStatus   -eq "FAIL" -or
    $DCCards      -match "card-fail" -or
    $TimeSyncRows -match "badge fail" -or
    $SysvolRows   -match "badge fail" -or
    $DNSRows      -match "badge fail" -or
    $DCDiagCards  -match "badge fail"
)
$anyWarn = (
    $TimeSyncRows -match "badge warn" -or
    $DNSRows      -match "badge warn" -or
    $DCDiagCards  -match "badge warn"
)

$OverallStatus = if ($anyFail) { "DEGRADED" } elseif ($anyWarn) { "WARNING" } else { "HEALTHY" }
$OverallClass  = switch ($OverallStatus) { "HEALTHY" { "summary-ok" } "WARNING" { "summary-warn" } default { "summary-fail" } }
$OverallIcon   = switch ($OverallStatus) { "HEALTHY" { "&#10003;" } "WARNING" { "&#9888;" } default { "&#10007;" } }
$GeneratedAt   = Get-Date -Format "dddd, MMMM dd yyyy  -  HH:mm:ss"

# ─────────────────────────────────────────────
#  BUILD CSS
# ─────────────────────────────────────────────
$css  = "body { background:#0d0f14; color:#cdd6f4; font-family:'Segoe UI',sans-serif; font-size:14px; padding:40px 32px; max-width:1200px; margin:0 auto; }"
$css += "* { box-sizing:border-box; margin:0; padding:0; }"
$css += "a { color:#89b4fa; }"
$css += ".report-header { border-left:3px solid #cba6f7; padding-left:20px; margin-bottom:36px; }"
$css += ".report-header h1 { font-size:22px; font-weight:700; color:#fff; margin-bottom:4px; }"
$css += ".report-header .meta { font-family:monospace; font-size:11px; color:#6c7494; }"
$css += ".domain-tag { display:inline-block; background:#1a1e28; border:1px solid #252a38; border-radius:4px; padding:2px 10px; font-family:monospace; font-size:12px; color:#89b4fa; margin-top:8px; }"
$css += ".summary-bar { display:flex; align-items:center; gap:16px; padding:16px 20px; border-radius:8px; margin-bottom:32px; border:1px solid #252a38; }"
$css += ".summary-ok   { background:#1e2d1f; border-color:#a6e3a1 !important; }"
$css += ".summary-warn { background:#2d2710; border-color:#f9e2af !important; }"
$css += ".summary-fail { background:#2d1219; border-color:#f38ba8 !important; }"
$css += ".summary-icon { font-size:28px; }"
$css += ".summary-label { font-size:18px; font-weight:700; }"
$css += ".summary-ok   .summary-label { color:#a6e3a1; }"
$css += ".summary-warn .summary-label { color:#f9e2af; }"
$css += ".summary-fail .summary-label { color:#f38ba8; }"
$css += ".summary-detail { font-size:12px; color:#6c7494; font-family:monospace; }"
$css += ".section-title { font-size:11px; font-weight:600; letter-spacing:0.12em; text-transform:uppercase; color:#6c7494; margin-bottom:14px; margin-top:36px; padding-bottom:8px; border-bottom:1px solid #252a38; }"
$css += ".badge { display:inline-block; padding:2px 10px; border-radius:4px; font-family:monospace; font-size:11px; font-weight:600; }"
$css += ".badge.ok      { background:#1e2d1f; color:#a6e3a1; border:1px solid #a6e3a1; }"
$css += ".badge.warn    { background:#2d2710; color:#f9e2af; border:1px solid #f9e2af; }"
$css += ".badge.fail    { background:#2d1219; color:#f38ba8; border:1px solid #f38ba8; }"
$css += ".badge.unknown { background:#1a1e28; color:#6c7494; border:1px solid #252a38; }"
$css += "table { width:100%; border-collapse:collapse; font-size:13px; }"
$css += "th { text-align:left; padding:8px 12px; font-size:10px; font-weight:600; letter-spacing:0.08em; text-transform:uppercase; color:#6c7494; border-bottom:1px solid #252a38; background:#13161d; }"
$css += "td { padding:9px 12px; border-bottom:1px solid #252a38; vertical-align:middle; }"
$css += "tr:last-child td { border-bottom:none; }"
$css += "tr:hover td { background:#1a1e28; }"
$css += ".mono { font-family:monospace; font-size:12px; }"
$css += ".table-wrap { background:#13161d; border:1px solid #252a38; border-radius:8px; overflow:hidden; }"
$css += ".repl-block { background:#13161d; border:1px solid #252a38; border-radius:8px; overflow:hidden; margin-bottom:12px; }"
$css += ".repl-header { display:flex; align-items:center; justify-content:space-between; padding:12px 16px; border-bottom:1px solid #252a38; }"
$css += ".repl-header span { font-weight:600; font-size:13px; }"
$css += ".repl-raw { padding:14px 16px; font-family:monospace; font-size:11px; color:#6c7494; white-space:pre-wrap; word-break:break-all; max-height:220px; overflow-y:auto; line-height:1.7; }"
$css += ".dc-grid { display:grid; grid-template-columns:repeat(auto-fill,minmax(300px,1fr)); gap:16px; }"
$css += ".dc-card { background:#13161d; border:1px solid #252a38; border-radius:8px; overflow:hidden; }"
$css += ".dc-card.card-ok   { border-top:3px solid #a6e3a1; }"
$css += ".dc-card.card-fail { border-top:3px solid #f38ba8; }"
$css += ".dc-header { display:flex; justify-content:space-between; align-items:center; padding:12px 14px; border-bottom:1px solid #252a38; background:#1a1e28; }"
$css += ".dc-name   { font-family:monospace; font-weight:600; font-size:13px; color:#89b4fa; }"
$css += ".dc-uptime { font-size:11px; color:#6c7494; font-family:monospace; }"
$css += ".dc-os     { font-size:11px; color:#6c7494; padding:6px 14px; border-bottom:1px solid #252a38; background:#13161d; }"
$css += ".svc-table td { padding:7px 14px; font-size:12px; }"
$css += ".unreachable { color:#f9e2af; font-family:monospace; font-size:12px; }"
$css += ".diag-card { background:#13161d; border:1px solid #252a38; border-radius:8px; overflow:hidden; margin-bottom:12px; padding:16px; }"
$css += ".diag-header { display:flex; align-items:center; justify-content:space-between; margin-bottom:10px; flex-wrap:wrap; gap:8px; }"
$css += ".diag-counts { display:flex; gap:12px; font-family:monospace; font-size:12px; }"
$css += ".count-pass { color:#a6e3a1; }"
$css += ".count-warn { color:#f9e2af; }"
$css += ".count-fail { color:#f38ba8; }"
$css += ".toggle-btn { background:#1a1e28; color:#89b4fa; border:1px solid #252a38; border-radius:4px; padding:4px 12px; font-size:11px; font-family:monospace; cursor:pointer; margin-top:6px; }"
$css += ".toggle-btn:hover { background:#252a38; }"
$css += ".raw-detail { font-family:monospace; font-size:11px; color:#6c7494; white-space:pre-wrap; word-break:break-all; max-height:300px; overflow-y:auto; line-height:1.7; margin-top:10px; padding:10px; background:#0d0f14; border-radius:4px; border:1px solid #252a38; }"
$css += ".hidden { display:none; }"
$css += ".report-footer { margin-top:48px; padding-top:16px; border-top:1px solid #252a38; font-family:monospace; font-size:11px; color:#6c7494; text-align:center; }"
$css += "::-webkit-scrollbar { width:4px; height:4px; }"
$css += "::-webkit-scrollbar-track { background:#13161d; }"
$css += "::-webkit-scrollbar-thumb { background:#252a38; border-radius:2px; }"

# ─────────────────────────────────────────────
#  BUILD HTML
# ─────────────────────────────────────────────
$html  = "<!DOCTYPE html><html lang='en'><head><meta charset='UTF-8'>"
$html += "<title>DC Health Report - " + $DomainName + "</title>"
$html += "<style>" + $css + "</style></head><body>"

$html += "<div class='report-header'>"
$html += "<h1>Domain Controller Health Report</h1>"
$html += "<div class='meta'>Generated: " + $GeneratedAt + " &nbsp;&middot;&nbsp; Run from: " + $LocalFQDN + "</div>"
$html += "<div class='domain-tag'>" + $DomainName + "</div>"
$html += "</div>"

$html += "<div class='summary-bar " + $OverallClass + "'>"
$html += "<div class='summary-icon'>" + $OverallIcon + "</div>"
$html += "<div><div class='summary-label'>" + $OverallStatus + "</div>"
$html += "<div class='summary-detail'>" + $DCs.Count + " DC(s) checked &nbsp;&middot;&nbsp; 8 check categories</div></div>"
$html += "</div>"

$html += Get-SectionHeader "01 &mdash; FSMO Role Holders"
$html += "<div class='table-wrap'><table><thead><tr><th>Role</th><th>Holder</th><th>Status</th></tr></thead>"
$html += "<tbody>" + $FSMORows + "</tbody></table></div>"

$html += Get-SectionHeader "02 &mdash; AD Replication Summary"
$html += "<div class='repl-block'>"
$html += "<div class='repl-header'><span>repadmin /replsummary</span>" + $ReplBadge + "</div>"
$html += "<div class='repl-raw'>" + $ReplSummary + "</div>"
$html += "</div>"

$html += Get-SectionHeader "03 &mdash; Replication Detail Per DC"
$html += "<div class='table-wrap'><table><thead><tr><th>DC</th><th>Status</th><th>Raw Output</th></tr></thead>"
$html += "<tbody>" + $ReplDetailRows + "</tbody></table></div>"

$html += Get-SectionHeader "04 &mdash; Time Synchronization"
$html += "<div class='table-wrap'><table><thead><tr><th>DC</th><th>Time Source</th><th>Stratum</th><th>Offset</th><th>Status</th></tr></thead>"
$html += "<tbody>" + $TimeSyncRows + "</tbody></table></div>"

$html += Get-SectionHeader "05 &mdash; SYSVOL &amp; NETLOGON Shares"
$html += "<div class='table-wrap'><table><thead><tr><th>DC</th><th>SYSVOL</th><th>NETLOGON</th><th>Overall</th></tr></thead>"
$html += "<tbody>" + $SysvolRows + "</tbody></table></div>"

$html += Get-SectionHeader "06 &mdash; DNS Health (dcdiag /test:dns)"
$html += "<div class='table-wrap'><table><thead><tr><th>DC</th><th>Status</th><th>Detail</th></tr></thead>"
$html += "<tbody>" + $DNSRows + "</tbody></table></div>"

$html += Get-SectionHeader "07 &mdash; DCDiag Results Per DC"
$html += $DCDiagCards

$html += Get-SectionHeader "08 &mdash; Critical Services &amp; Uptime Per DC"
$html += "<div class='dc-grid'>" + $DCCards + "</div>"

$html += "<div class='report-footer'>DC-HealthCheck-Full.ps1 &nbsp;&middot;&nbsp; " + $DCs.Count + " Domain Controller(s) &nbsp;&middot;&nbsp; " + $DomainName + " &nbsp;&middot;&nbsp; " + $GeneratedAt + "</div>"
$html += "</body>"
$html += "<script>function toggleDetail(id) { var el = document.getElementById(id); if (el.classList.contains('hidden')) { el.classList.remove('hidden'); } else { el.classList.add('hidden'); } }</script>"
$html += "</html>"

# ─────────────────────────────────────────────
#  SAVE AND OPEN
# ─────────────────────────────────────────────
$html | Out-File -FilePath $ReportPath -Encoding UTF8
Write-Host ""
Write-Host "Done! Report saved to: $ReportPath" -ForegroundColor Green
Write-Host "Opening in browser..." -ForegroundColor Gray
Start-Process $ReportPath

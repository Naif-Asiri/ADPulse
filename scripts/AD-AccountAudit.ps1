#Requires -Modules ActiveDirectory
# AD Account & Security Audit Script v5
# Fix: Builtin group lookup now uses SearchBase CN=Builtin directly as primary method
#      with 3 fallback layers to guarantee resolution on any DC version
# Run as Administrator on any Domain Controller
# Usage: PowerShell -ExecutionPolicy Bypass -File ".\AD-AccountAudit.ps1"

$ReportPath        = "$env:USERPROFILE\Desktop\AD-AccountAudit-$(Get-Date -Format 'yyyy-MM-dd_HH-mm').html"
$InactiveDays      = 90
$OldPasswordDays   = 180
$ExpiringInDays    = 14
$Now               = Get-Date
$InactiveCutoff    = $Now.AddDays(-$InactiveDays)
$OldPasswordCutoff = $Now.AddDays(-$OldPasswordDays)

# Domain groups — resolved using domain SID + RID
$DomainGroupRIDs = @{
    "Domain Admins"     = 512
    "Enterprise Admins" = 519
    "Schema Admins"     = 518
}

# Builtin group names — will search CN=Builtin directly
$BuiltinGroupNames = @("Administrators", "Account Operators", "Backup Operators")

# Built-in accounts to exclude from all findings
$BuiltinExclusions = @("Guest", "krbtgt", "DefaultAccount", "WDAGUtilityAccount")

# Keywords that suggest a service account
$ServiceAccountKeywords = @("svc", "service", "app", "sql", "ldap", "adfs", "backup", "scan", "print",
    "monitor", "agent", "sync", "deploy", "mgmt", "task", "batch", "api", "bot",
    "MDM", "ADS", "TM", "CSSolutions", "tarasol", "ADSelfService", "CSEP")

# ─────────────────────────────────────────────
#  HELPERS
# ─────────────────────────────────────────────
function Get-Badge {
    param($Status)
    switch ($Status) {
        "OK"   { return '<span class="badge ok">OK</span>' }
        "WARN" { return '<span class="badge warn">WARN</span>' }
        "FAIL" { return '<span class="badge fail">FAIL</span>' }
        "INFO" { return '<span class="badge info">INFO</span>' }
        default{ return '<span class="badge info">' + $Status + '</span>' }
    }
}

function Format-Date {
    param($Date)
    if ($null -eq $Date -or $Date -eq [DateTime]::MinValue -or $Date.Year -lt 2000) {
        return "<span class='never'>Never</span>"
    }
    return $Date.ToString("yyyy-MM-dd HH:mm")
}

function Get-DaysSince {
    param($Date)
    if ($null -eq $Date -or $Date -eq [DateTime]::MinValue -or $Date.Year -lt 2000) { return $null }
    return [int]($Now - $Date).TotalDays
}

function Get-SectionHeader {
    param($Num, $Title, $Count, $Status)
    $badge = Get-Badge $Status
    $ret  = "<div class='section-title'>"
    $ret += "<span class='section-num'>" + $Num + "</span>"
    $ret += "<span class='section-name'>" + $Title + "</span>"
    $ret += "<span class='section-meta'>" + $Count + " found &nbsp;" + $badge + "</span>"
    $ret += "</div>"
    return $ret
}

function Get-EmptyRow {
    param($Cols)
    return "<tr><td colspan='" + $Cols + "' class='none-found'>&#10003; Nothing found &mdash; all clear</td></tr>"
}

function Is-ServiceAccount {
    param($SamAccountName, $DisplayName)
    foreach ($kw in $ServiceAccountKeywords) {
        if ($SamAccountName -match [regex]::Escape($kw) -or $DisplayName -match [regex]::Escape($kw)) { return $true }
    }
    return $false
}

function Get-MostSpecificOU {
    param($DistinguishedName)
    $parts   = $DistinguishedName -split '(?<!\\),'
    $ouParts = $parts | Where-Object { $_ -match '^OU=' }
    if ($ouParts.Count -gt 0) {
        return ($ouParts[0] -replace '^OU=', '').Trim()
    }
    return "Users (Default)"
}

function Resolve-BuiltinGroup {
    # 3-layer fallback to guarantee builtin group resolution on any DC version
    param($GroupName, $DomainDN)

    $builtinDN = "CN=Builtin," + $DomainDN

    # Layer 1: Search by name inside CN=Builtin (most reliable, no SID needed)
    try {
        $grp = Get-ADGroup -Filter "Name -eq '$GroupName'" -SearchBase $builtinDN -ErrorAction Stop | Select-Object -First 1
        if ($grp) { return $grp }
    } catch { }

    # Layer 2: Direct DN lookup
    try {
        $directDN = "CN=" + $GroupName + "," + $builtinDN
        $grp = Get-ADGroup -Identity $directDN -ErrorAction Stop
        if ($grp) { return $grp }
    } catch { }

    # Layer 3: Broad search across entire domain by name
    try {
        $grp = Get-ADGroup -Filter "Name -eq '$GroupName'" -ErrorAction Stop | Select-Object -First 1
        if ($grp) { return $grp }
    } catch { }

    return $null
}

# ─────────────────────────────────────────────
#  STEP 1 — DOMAIN INFO
# ─────────────────────────────────────────────
Write-Host ""
Write-Host "[1/11] Connecting to Active Directory..." -ForegroundColor Cyan
try {
    $Domain     = Get-ADDomain -ErrorAction Stop
    $DomainName = $Domain.DNSRoot
    $DomainSID  = $Domain.DomainSID.Value
    $DomainDN   = $Domain.DistinguishedName
    $AllUsers   = Get-ADUser -Filter * -Properties Enabled -ErrorAction Stop
    $TotalUsers    = $AllUsers.Count
    $EnabledUsers  = ($AllUsers | Where-Object { $_.Enabled -eq $true }).Count
    $DisabledUsers = ($AllUsers | Where-Object { $_.Enabled -eq $false }).Count
    Write-Host "      Domain     : $DomainName" -ForegroundColor Gray
    Write-Host "      DN         : $DomainDN" -ForegroundColor Gray
    Write-Host "      Total Users: $TotalUsers" -ForegroundColor Gray
} catch {
    Write-Host "      ERROR: Could not connect to AD. Run as Domain Admin on a DC." -ForegroundColor Red
    exit 1
}

# Resolve ALL privileged groups
Write-Host "      Resolving privileged groups..." -ForegroundColor Gray
$ResolvedPrivGroups = [ordered]@{}

# Domain groups via SID (RID-based)
foreach ($entry in $DomainGroupRIDs.GetEnumerator()) {
    $fullSID = $DomainSID + "-" + $entry.Value
    $grp     = $null
    try { $grp = Get-ADGroup -Filter "SID -eq '$fullSID'" -ErrorAction Stop | Select-Object -First 1 } catch { }
    if (-not $grp) {
        try { $grp = Get-ADGroup -Filter "Name -eq '$($entry.Key)'" -ErrorAction SilentlyContinue | Select-Object -First 1 } catch { }
    }
    $ResolvedPrivGroups[$entry.Key] = $grp
    if ($grp) { Write-Host "      [OK] $($entry.Key) -> $($grp.Name)" -ForegroundColor Gray }
    else      { Write-Host "      [NOT FOUND] $($entry.Key)" -ForegroundColor Yellow }
}

# Builtin groups via 3-layer function
foreach ($grpName in $BuiltinGroupNames) {
    $grp = Resolve-BuiltinGroup -GroupName $grpName -DomainDN $DomainDN
    $ResolvedPrivGroups[$grpName] = $grp
    if ($grp) { Write-Host "      [OK] $grpName -> $($grp.Name) ($($grp.DistinguishedName))" -ForegroundColor Gray }
    else      { Write-Host "      [NOT FOUND] $grpName" -ForegroundColor Yellow }
}

# ─────────────────────────────────────────────
#  STEP 2 — LOCKED ACCOUNTS
# ─────────────────────────────────────────────
Write-Host "[2/11] Finding locked accounts..." -ForegroundColor Cyan
$LockedAccounts = Search-ADAccount -LockedOut -UsersOnly -ErrorAction SilentlyContinue |
    Get-ADUser -Properties LockedOut, LastLogonDate, BadLogonCount, PasswordLastSet, Department, Title, Modified |
    Sort-Object Name

$LockedRows = ""
foreach ($user in $LockedAccounts) {
    $LockedRows += "<tr>"
    $LockedRows += "<td>" + $user.Name + "</td>"
    $LockedRows += "<td class='mono'>" + $user.SamAccountName + "</td>"
    $LockedRows += "<td>" + $user.Title + "</td>"
    $LockedRows += "<td>" + $user.Department + "</td>"
    $LockedRows += "<td>" + (Format-Date $user.LastLogonDate) + "</td>"
    $LockedRows += "<td class='center'>" + $user.BadLogonCount + "</td>"
    $LockedRows += "<td>" + (Format-Date $user.Modified) + "</td>"
    $LockedRows += "</tr>"
}
if ($LockedRows -eq "") { $LockedRows = Get-EmptyRow 7 }
$LockedStatus = if ($LockedAccounts.Count -gt 0) { "WARN" } else { "OK" }
Write-Host "      Found: $($LockedAccounts.Count)" -ForegroundColor Gray

# ─────────────────────────────────────────────
#  STEP 3 — INACTIVE USERS
# ─────────────────────────────────────────────
Write-Host "[3/11] Finding inactive users (90+ days)..." -ForegroundColor Cyan
$InactiveUsers = Get-ADUser -Filter { Enabled -eq $true } `
    -Properties LastLogonDate, PasswordLastSet, Department, Title, Modified, SamAccountName |
    Where-Object {
        $_.LastLogonDate -ne $null -and
        $_.LastLogonDate -lt $InactiveCutoff -and
        $BuiltinExclusions -notcontains $_.SamAccountName
    } | Sort-Object LastLogonDate

$InactiveRows = ""
foreach ($user in $InactiveUsers) {
    $days     = Get-DaysSince $user.LastLogonDate
    $isSvc    = Is-ServiceAccount $user.SamAccountName $user.Name
    $svcTag   = if ($isSvc) { "&nbsp;<span class='svc-tag'>SVC</span>" } else { "" }
    $rowClass = if ($days -gt 180) { "row-fail" } elseif ($days -gt 90) { "row-warn" } else { "" }
    $InactiveRows += "<tr class='" + $rowClass + "'>"
    $InactiveRows += "<td>" + $user.Name + $svcTag + "</td>"
    $InactiveRows += "<td class='mono'>" + $user.SamAccountName + "</td>"
    $InactiveRows += "<td>" + $user.Department + "</td>"
    $InactiveRows += "<td>" + (Format-Date $user.LastLogonDate) + "</td>"
    $InactiveRows += "<td class='days-badge'>" + $days + "d ago</td>"
    $InactiveRows += "<td>" + (Format-Date $user.Modified) + "</td>"
    $InactiveRows += "</tr>"
}
if ($InactiveRows -eq "") { $InactiveRows = Get-EmptyRow 6 }
$InactiveStatus = if ($InactiveUsers.Count -gt 10) { "FAIL" } elseif ($InactiveUsers.Count -gt 0) { "WARN" } else { "OK" }
Write-Host "      Found: $($InactiveUsers.Count)" -ForegroundColor Gray

# ─────────────────────────────────────────────
#  STEP 4 — NEVER LOGGED IN
# ─────────────────────────────────────────────
Write-Host "[4/11] Finding accounts that never logged in..." -ForegroundColor Cyan
$NeverLoggedIn = Get-ADUser -Filter { Enabled -eq $true } `
    -Properties LastLogonDate, Created, Department, Title, Modified |
    Where-Object {
        $null -eq $_.LastLogonDate -and
        $BuiltinExclusions -notcontains $_.SamAccountName
    } | Sort-Object Created -Descending

$NeverRows = ""
foreach ($user in $NeverLoggedIn) {
    $isSvc  = Is-ServiceAccount $user.SamAccountName $user.Name
    $svcTag = if ($isSvc) { "&nbsp;<span class='svc-tag'>SVC</span>" } else { "" }
    $NeverRows += "<tr>"
    $NeverRows += "<td>" + $user.Name + $svcTag + "</td>"
    $NeverRows += "<td class='mono'>" + $user.SamAccountName + "</td>"
    $NeverRows += "<td>" + $user.Title + "</td>"
    $NeverRows += "<td>" + $user.Department + "</td>"
    $NeverRows += "<td>" + $user.Created.ToString("yyyy-MM-dd") + "</td>"
    $NeverRows += "<td>" + (Format-Date $user.Modified) + "</td>"
    $NeverRows += "</tr>"
}
if ($NeverRows -eq "") { $NeverRows = Get-EmptyRow 6 }
$NeverStatus = if ($NeverLoggedIn.Count -gt 0) { "WARN" } else { "OK" }
Write-Host "      Found: $($NeverLoggedIn.Count)" -ForegroundColor Gray

# ─────────────────────────────────────────────
#  STEP 5 — PASSWORD NEVER EXPIRES
# ─────────────────────────────────────────────
Write-Host "[5/11] Finding accounts with password never expires..." -ForegroundColor Cyan
$PwdNeverExpires = Get-ADUser -Filter { Enabled -eq $true -and PasswordNeverExpires -eq $true } `
    -Properties PasswordNeverExpires, PasswordLastSet, LastLogonDate, Department, Title, Modified |
    Where-Object { $BuiltinExclusions -notcontains $_.SamAccountName } |
    Sort-Object Name

$PwdNeverRows = ""
foreach ($user in $PwdNeverExpires) {
    $isSvc  = Is-ServiceAccount $user.SamAccountName $user.Name
    $svcTag = if ($isSvc) { "&nbsp;<span class='svc-tag'>SVC</span>" } else { "" }
    $PwdNeverRows += "<tr>"
    $PwdNeverRows += "<td>" + $user.Name + $svcTag + "</td>"
    $PwdNeverRows += "<td class='mono'>" + $user.SamAccountName + "</td>"
    $PwdNeverRows += "<td>" + $user.Title + "</td>"
    $PwdNeverRows += "<td>" + $user.Department + "</td>"
    $PwdNeverRows += "<td>" + (Format-Date $user.PasswordLastSet) + "</td>"
    $PwdNeverRows += "<td>" + (Format-Date $user.LastLogonDate) + "</td>"
    $PwdNeverRows += "<td>" + (Format-Date $user.Modified) + "</td>"
    $PwdNeverRows += "</tr>"
}
if ($PwdNeverRows -eq "") { $PwdNeverRows = Get-EmptyRow 7 }
$PwdNeverStatus = if ($PwdNeverExpires.Count -gt 5) { "FAIL" } elseif ($PwdNeverExpires.Count -gt 0) { "WARN" } else { "OK" }
Write-Host "      Found: $($PwdNeverExpires.Count)" -ForegroundColor Gray

# ─────────────────────────────────────────────
#  STEP 6 — OLD PASSWORDS
# ─────────────────────────────────────────────
Write-Host "[6/11] Finding old passwords (180+ days)..." -ForegroundColor Cyan
$OldPasswords = Get-ADUser -Filter { Enabled -eq $true -and PasswordNeverExpires -eq $false } `
    -Properties PasswordLastSet, LastLogonDate, Department, Title, Modified |
    Where-Object {
        $_.PasswordLastSet -ne $null -and
        $_.PasswordLastSet -lt $OldPasswordCutoff -and
        $BuiltinExclusions -notcontains $_.SamAccountName
    } | Sort-Object PasswordLastSet

$OldPwdRows = ""
foreach ($user in $OldPasswords) {
    $days     = Get-DaysSince $user.PasswordLastSet
    $rowClass = if ($days -gt 365) { "row-fail" } elseif ($days -gt 180) { "row-warn" } else { "" }
    $OldPwdRows += "<tr class='" + $rowClass + "'>"
    $OldPwdRows += "<td>" + $user.Name + "</td>"
    $OldPwdRows += "<td class='mono'>" + $user.SamAccountName + "</td>"
    $OldPwdRows += "<td>" + $user.Department + "</td>"
    $OldPwdRows += "<td>" + (Format-Date $user.PasswordLastSet) + "</td>"
    $OldPwdRows += "<td class='days-badge'>" + $days + "d ago</td>"
    $OldPwdRows += "<td>" + (Format-Date $user.LastLogonDate) + "</td>"
    $OldPwdRows += "<td>" + (Format-Date $user.Modified) + "</td>"
    $OldPwdRows += "</tr>"
}
if ($OldPwdRows -eq "") { $OldPwdRows = Get-EmptyRow 7 }
$OldPwdStatus = if ($OldPasswords.Count -gt 10) { "FAIL" } elseif ($OldPasswords.Count -gt 0) { "WARN" } else { "OK" }
Write-Host "      Found: $($OldPasswords.Count)" -ForegroundColor Gray

# ─────────────────────────────────────────────
#  STEP 7 — DISABLED ACCOUNTS IN GROUPS
# ─────────────────────────────────────────────
Write-Host "[7/11] Finding disabled accounts still in groups..." -ForegroundColor Cyan
$DisabledInGroups = Get-ADUser -Filter { Enabled -eq $false } `
    -Properties MemberOf, Department, Title, LastLogonDate, Modified |
    Where-Object {
        $_.MemberOf.Count -gt 0 -and
        $BuiltinExclusions -notcontains $_.SamAccountName
    } | Sort-Object Name

$DisabledRows = ""
foreach ($user in $DisabledInGroups) {
    $groups = ($user.MemberOf | ForEach-Object { ($_ -split ',')[0] -replace 'CN=','' }) -join ", "
    $DisabledRows += "<tr>"
    $DisabledRows += "<td>" + $user.Name + "</td>"
    $DisabledRows += "<td class='mono'>" + $user.SamAccountName + "</td>"
    $DisabledRows += "<td>" + $user.Department + "</td>"
    $DisabledRows += "<td>" + (Format-Date $user.LastLogonDate) + "</td>"
    $DisabledRows += "<td class='center'>" + $user.MemberOf.Count + "</td>"
    $DisabledRows += "<td class='small-text'>" + $groups + "</td>"
    $DisabledRows += "<td>" + (Format-Date $user.Modified) + "</td>"
    $DisabledRows += "</tr>"
}
if ($DisabledRows -eq "") { $DisabledRows = Get-EmptyRow 7 }
$DisabledStatus = if ($DisabledInGroups.Count -gt 0) { "WARN" } else { "OK" }
Write-Host "      Found: $($DisabledInGroups.Count)" -ForegroundColor Gray

# ─────────────────────────────────────────────
#  STEP 8 — PRIVILEGED GROUPS + STALE ADMINS + ADMINS PWD NEVER EXPIRES
# ─────────────────────────────────────────────
Write-Host "[8/11] Auditing privileged group memberships..." -ForegroundColor Cyan
$PrivRows           = ""
$PrivSummaryRows    = ""
$StaleAdminRows     = ""
$AdminPwdNeverRows  = ""
$totalPriv          = 0
$totalStale         = 0
$totalAdminPwdNever = 0
$seenPrivUsers      = @{}

foreach ($entry in $ResolvedPrivGroups.GetEnumerator()) {
    $grp = $entry.Value
    if (-not $grp) {
        $PrivSummaryRows += "<tr><td>" + $entry.Key + "</td><td colspan='2' class='none-found'>Group not found in this domain</td></tr>"
        continue
    }

    try {
        $members = Get-ADGroupMember -Identity $grp.DistinguishedName -Recursive -ErrorAction Stop |
            Where-Object { $_.objectClass -eq "user" } |
            Get-ADUser -Properties LastLogonDate, PasswordLastSet, Enabled, Title, Department, PasswordNeverExpires, Modified |
            Sort-Object Name

        $totalPriv += $members.Count
        $groupBadge = Get-Badge (if ($members.Count -gt 5) { "WARN" } else { "INFO" })

        $PrivSummaryRows += "<tr>"
        $PrivSummaryRows += "<td><strong>" + $entry.Key + "</strong> <span class='small-text'>(" + $grp.Name + ")</span></td>"
        $PrivSummaryRows += "<td class='center'>" + $members.Count + "</td>"
        $PrivSummaryRows += "<td>" + $groupBadge + "</td>"
        $PrivSummaryRows += "</tr>"

        foreach ($member in $members) {
            $enabledBadge = if ($member.Enabled) { '<span class="badge ok">Enabled</span>' } else { '<span class="badge fail">Disabled</span>' }
            $staleTag     = if ($member.LastLogonDate -ne $null -and $member.LastLogonDate -lt $InactiveCutoff) { '&nbsp;<span class="badge warn">Stale</span>' } else { "" }
            $pwdNeverTag  = if ($member.PasswordNeverExpires) { '&nbsp;<span class="badge fail">Pwd Never Expires</span>' } else { "" }

            $PrivRows += "<tr>"
            $PrivRows += "<td><span class='group-tag'>" + $entry.Key + "</span></td>"
            $PrivRows += "<td>" + $member.Name + "</td>"
            $PrivRows += "<td class='mono'>" + $member.SamAccountName + "</td>"
            $PrivRows += "<td>" + $member.Title + "</td>"
            $PrivRows += "<td>" + $enabledBadge + $staleTag + $pwdNeverTag + "</td>"
            $PrivRows += "<td>" + (Format-Date $member.LastLogonDate) + "</td>"
            $PrivRows += "<td>" + (Format-Date $member.Modified) + "</td>"
            $PrivRows += "</tr>"

            $userKey = $member.SamAccountName + "|" + $entry.Key

            if ($member.LastLogonDate -ne $null -and $member.LastLogonDate -lt $InactiveCutoff -and -not $seenPrivUsers.ContainsKey($userKey + "_stale")) {
                $seenPrivUsers[$userKey + "_stale"] = $true
                $totalStale++
                $days = Get-DaysSince $member.LastLogonDate
                $StaleAdminRows += "<tr class='row-warn'>"
                $StaleAdminRows += "<td>" + $member.Name + "</td>"
                $StaleAdminRows += "<td class='mono'>" + $member.SamAccountName + "</td>"
                $StaleAdminRows += "<td><span class='group-tag'>" + $entry.Key + "</span></td>"
                $StaleAdminRows += "<td>" + (Format-Date $member.LastLogonDate) + "</td>"
                $StaleAdminRows += "<td class='days-badge'>" + $days + "d ago</td>"
                $StaleAdminRows += "<td>" + (Format-Date $member.Modified) + "</td>"
                $StaleAdminRows += "</tr>"
            }

            if ($member.PasswordNeverExpires -and -not $seenPrivUsers.ContainsKey($userKey + "_pwdnever")) {
                $seenPrivUsers[$userKey + "_pwdnever"] = $true
                $totalAdminPwdNever++
                $AdminPwdNeverRows += "<tr class='row-fail'>"
                $AdminPwdNeverRows += "<td>" + $member.Name + "</td>"
                $AdminPwdNeverRows += "<td class='mono'>" + $member.SamAccountName + "</td>"
                $AdminPwdNeverRows += "<td><span class='group-tag'>" + $entry.Key + "</span></td>"
                $AdminPwdNeverRows += "<td>" + (Format-Date $member.PasswordLastSet) + "</td>"
                $AdminPwdNeverRows += "<td>" + (Format-Date $member.LastLogonDate) + "</td>"
                $AdminPwdNeverRows += "<td>" + (Format-Date $member.Modified) + "</td>"
                $AdminPwdNeverRows += "</tr>"
            }
        }
    } catch {
        $PrivSummaryRows += "<tr><td>" + $entry.Key + "</td><td colspan='2' class='none-found'>Error: " + $_.Exception.Message + "</td></tr>"
    }
}

if ($PrivRows -eq "")          { $PrivRows = Get-EmptyRow 7 }
if ($StaleAdminRows -eq "")    { $StaleAdminRows = Get-EmptyRow 6 }
if ($AdminPwdNeverRows -eq "") { $AdminPwdNeverRows = Get-EmptyRow 6 }
$PrivStatus          = if ($totalPriv -gt 10) { "WARN" } else { "INFO" }
$StaleAdminStatus    = if ($totalStale -gt 0) { "FAIL" } else { "OK" }
$AdminPwdNeverStatus = if ($totalAdminPwdNever -gt 0) { "FAIL" } else { "OK" }
Write-Host "      Total privileged: $totalPriv | Stale: $totalStale | Pwd Never Expires: $totalAdminPwdNever" -ForegroundColor Gray

# ─────────────────────────────────────────────
#  STEP 9 — SERVICE ACCOUNTS
# ─────────────────────────────────────────────
Write-Host "[9/11] Detecting service accounts..." -ForegroundColor Cyan
$ServiceAccounts = Get-ADUser -Filter { Enabled -eq $true } `
    -Properties LastLogonDate, PasswordLastSet, PasswordNeverExpires, Department, Title, Modified, Description |
    Where-Object {
        (Is-ServiceAccount $_.SamAccountName $_.Name) -or
        ($_.Description -match "service|svc|application|app account") -or
        ($_.Title -match "service account")
    } | Sort-Object Name

$SvcRows = ""
foreach ($svc in $ServiceAccounts) {
    $pwdNeverBadge = if ($svc.PasswordNeverExpires) { '<span class="badge warn">Pwd Never Expires</span>' } else { '<span class="badge ok">Normal</span>' }
    $days   = Get-DaysSince $svc.PasswordLastSet
    $pwdAge = if ($null -ne $days) { $days.ToString() + "d" } else { "N/A" }
    $SvcRows += "<tr>"
    $SvcRows += "<td>" + $svc.Name + "</td>"
    $SvcRows += "<td class='mono'>" + $svc.SamAccountName + "</td>"
    $SvcRows += "<td class='small-text'>" + $svc.Description + "</td>"
    $SvcRows += "<td>" + $pwdNeverBadge + "</td>"
    $SvcRows += "<td class='days-badge'>" + $pwdAge + "</td>"
    $SvcRows += "<td>" + (Format-Date $svc.LastLogonDate) + "</td>"
    $SvcRows += "<td>" + (Format-Date $svc.Modified) + "</td>"
    $SvcRows += "</tr>"
}
if ($SvcRows -eq "") { $SvcRows = Get-EmptyRow 7 }
$SvcStatus = "INFO"
Write-Host "      Found: $($ServiceAccounts.Count)" -ForegroundColor Gray

# ─────────────────────────────────────────────
#  STEP 10 — OU BREAKDOWN
# ─────────────────────────────────────────────
Write-Host "[10/11] Building OU breakdown..." -ForegroundColor Cyan
$OUBreakdown = Get-ADUser -Filter * -Properties Enabled, DistinguishedName |
    Group-Object { Get-MostSpecificOU $_.DistinguishedName } |
    Sort-Object Count -Descending

$OURows = ""
foreach ($ou in $OUBreakdown) {
    $total    = [int]$ou.Count
    $enabled  = [int]($ou.Group | Where-Object { $_.Enabled -eq $true }  | Measure-Object).Count
    $disabled = [int]($ou.Group | Where-Object { $_.Enabled -eq $false } | Measure-Object).Count
    $pct      = if ($total -gt 0) { [int][math]::Round(($enabled / $total) * 100) } else { 0 }
    $barColor = if ($pct -gt 80) { "#86efac" } elseif ($pct -gt 50) { "#fde047" } else { "#fca5a5" }
    $bar      = "<div style='background:#e2e5ea;border-radius:4px;height:8px;width:120px;display:inline-block;vertical-align:middle'>"
    $bar     += "<div style='background:" + $barColor + ";width:" + $pct + "%;height:100%;border-radius:4px'></div></div>"
    $OURows  += "<tr>"
    $OURows  += "<td>" + $ou.Name + "</td>"
    $OURows  += "<td class='center'>" + $total + "</td>"
    $OURows  += "<td class='center' style='color:#16a34a'>" + $enabled + "</td>"
    $OURows  += "<td class='center' style='color:#dc2626'>" + $disabled + "</td>"
    $OURows  += "<td>" + $bar + "&nbsp;<span class='days-badge'>" + $pct + "% active</span></td>"
    $OURows  += "</tr>"
}
if ($OURows -eq "") { $OURows = Get-EmptyRow 5 }
Write-Host "      OUs found: $($OUBreakdown.Count)" -ForegroundColor Gray

# ─────────────────────────────────────────────
#  STEP 11 — EXPIRING SOON
# ─────────────────────────────────────────────
Write-Host "[11/11] Finding accounts expiring soon..." -ForegroundColor Cyan
$ExpiringSoon = Search-ADAccount -AccountExpiring -TimeSpan (New-TimeSpan -Days $ExpiringInDays) -UsersOnly -ErrorAction SilentlyContinue |
    Get-ADUser -Properties AccountExpirationDate, LastLogonDate, Department, Title |
    Sort-Object AccountExpirationDate

$ExpiringRows = ""
foreach ($user in $ExpiringSoon) {
    $daysLeft = [int]($user.AccountExpirationDate - $Now).TotalDays
    $rowClass = if ($daysLeft -le 3) { "row-fail" } elseif ($daysLeft -le 7) { "row-warn" } else { "" }
    $ExpiringRows += "<tr class='" + $rowClass + "'>"
    $ExpiringRows += "<td>" + $user.Name + "</td>"
    $ExpiringRows += "<td class='mono'>" + $user.SamAccountName + "</td>"
    $ExpiringRows += "<td>" + $user.Title + "</td>"
    $ExpiringRows += "<td>" + $user.Department + "</td>"
    $ExpiringRows += "<td>" + $user.AccountExpirationDate.ToString("yyyy-MM-dd") + "</td>"
    $ExpiringRows += "<td class='days-badge'>" + $daysLeft + "d left</td>"
    $ExpiringRows += "</tr>"
}
if ($ExpiringRows -eq "") { $ExpiringRows = Get-EmptyRow 6 }
$ExpiringStatus = if ($ExpiringSoon.Count -gt 0) { "WARN" } else { "OK" }
Write-Host "      Found: $($ExpiringSoon.Count)" -ForegroundColor Gray

# ─────────────────────────────────────────────
#  OVERALL STATUS & MANAGEMENT SUMMARY
# ─────────────────────────────────────────────
$anyFail = ($StaleAdminStatus -eq "FAIL" -or $AdminPwdNeverStatus -eq "FAIL" -or $InactiveStatus -eq "FAIL" -or $OldPwdStatus -eq "FAIL" -or $PwdNeverStatus -eq "FAIL")
$anyWarn = ($LockedStatus -eq "WARN" -or $InactiveStatus -eq "WARN" -or $NeverStatus -eq "WARN" -or $DisabledStatus -eq "WARN" -or $ExpiringStatus -eq "WARN")
$OverallStatus = if ($anyFail) { "ACTION REQUIRED" } elseif ($anyWarn) { "REVIEW NEEDED" } else { "ALL CLEAR" }
$OverallClass  = if ($anyFail) { "summary-fail" } elseif ($anyWarn) { "summary-warn" } else { "summary-ok" }
$OverallIcon   = if ($anyFail) { "&#10007;" } elseif ($anyWarn) { "&#9888;" } else { "&#10003;" }
$GeneratedAt   = Get-Date -Format "dddd, MMMM dd yyyy  -  HH:mm:ss"

$mgmtLines = @()
if ($LockedAccounts.Count -gt 0)   { $mgmtLines += "- " + $LockedAccounts.Count + " account(s) are currently locked out." }
if ($InactiveUsers.Count -gt 0)    { $mgmtLines += "- " + $InactiveUsers.Count + " enabled account(s) have not logged in for over 90 days." }
if ($NeverLoggedIn.Count -gt 0)    { $mgmtLines += "- " + $NeverLoggedIn.Count + " account(s) have never been used since creation." }
if ($PwdNeverExpires.Count -gt 0)  { $mgmtLines += "- " + $PwdNeverExpires.Count + " account(s) have the Password Never Expires flag set." }
if ($OldPasswords.Count -gt 0)     { $mgmtLines += "- " + $OldPasswords.Count + " account(s) have passwords older than 180 days." }
if ($DisabledInGroups.Count -gt 0) { $mgmtLines += "- " + $DisabledInGroups.Count + " disabled account(s) still have active group memberships." }
if ($totalStale -gt 0)             { $mgmtLines += "- " + $totalStale + " privileged/admin account(s) have not logged in for over 90 days. IMMEDIATE REVIEW RECOMMENDED." }
if ($totalAdminPwdNever -gt 0)     { $mgmtLines += "- " + $totalAdminPwdNever + " admin account(s) have Password Never Expires set. This is a security risk." }
if ($ExpiringSoon.Count -gt 0)     { $mgmtLines += "- " + $ExpiringSoon.Count + " account(s) are expiring within the next 14 days." }
if ($mgmtLines.Count -eq 0)       { $mgmtLines += "No significant issues found. Environment appears healthy." }
$MgmtSummaryText = $mgmtLines -join "<br>"

# ─────────────────────────────────────────────
#  BUILD CSS
# ─────────────────────────────────────────────
$css  = "body { background:#f0f2f5; color:#1a1d23; font-family:'Segoe UI',sans-serif; font-size:14px; padding:40px 32px; max-width:1200px; margin:0 auto; }"
$css += "* { box-sizing:border-box; margin:0; padding:0; }"
$css += ".report-header { border-left:4px solid #4f6bed; padding-left:20px; margin-bottom:32px; }"
$css += ".report-header h1 { font-size:22px; font-weight:700; color:#1a1d23; margin-bottom:4px; }"
$css += ".report-header .meta { font-family:monospace; font-size:11px; color:#6b7280; margin-top:2px; }"
$css += ".domain-tag { display:inline-block; background:#e8eaf6; border:1px solid #c5cae9; border-radius:4px; padding:2px 12px; font-family:monospace; font-size:12px; color:#3949ab; margin-top:8px; }"
$css += ".stat-bar { display:grid; grid-template-columns:repeat(3,1fr); gap:12px; margin-bottom:20px; }"
$css += ".stat-card { background:#fff; border:1px solid #e2e5ea; border-radius:8px; padding:16px 20px; }"
$css += ".stat-num { font-size:28px; font-weight:700; color:#1a1d23; }"
$css += ".stat-label { font-size:12px; color:#6b7280; margin-top:2px; }"
$css += ".stat-enabled .stat-num { color:#16a34a; }"
$css += ".stat-disabled .stat-num { color:#dc2626; }"
$css += ".mgmt-box { background:#fff; border:1px solid #e2e5ea; border-left:4px solid #4f6bed; border-radius:8px; padding:18px 20px; margin-bottom:20px; }"
$css += ".mgmt-box h3 { font-size:13px; font-weight:600; color:#374151; margin-bottom:10px; text-transform:uppercase; letter-spacing:0.06em; }"
$css += ".mgmt-box p { font-size:13px; color:#374151; line-height:1.9; }"
$css += ".summary-bar { display:flex; align-items:center; gap:16px; padding:16px 20px; border-radius:8px; margin-bottom:24px; border:1px solid #e2e5ea; }"
$css += ".summary-ok   { background:#f0fdf4; border-color:#86efac !important; }"
$css += ".summary-warn { background:#fffbeb; border-color:#fcd34d !important; }"
$css += ".summary-fail { background:#fef2f2; border-color:#fca5a5 !important; }"
$css += ".summary-icon { font-size:26px; }"
$css += ".summary-label { font-size:17px; font-weight:700; }"
$css += ".summary-ok   .summary-label { color:#16a34a; }"
$css += ".summary-warn .summary-label { color:#d97706; }"
$css += ".summary-fail .summary-label { color:#dc2626; }"
$css += ".summary-detail { font-size:12px; color:#6b7280; margin-top:2px; }"
$css += ".section-title { display:flex; align-items:center; justify-content:space-between; background:#fff; border:1px solid #e2e5ea; border-radius:8px 8px 0 0; padding:12px 16px; margin-top:24px; border-bottom:2px solid #e2e5ea; }"
$css += ".section-num  { font-size:11px; font-weight:700; color:#9ca3af; font-family:monospace; margin-right:10px; }"
$css += ".section-name { font-size:13px; font-weight:600; color:#1a1d23; flex:1; }"
$css += ".section-meta { font-size:12px; color:#6b7280; display:flex; align-items:center; gap:8px; white-space:nowrap; }"
$css += ".badge { display:inline-block; padding:2px 10px; border-radius:4px; font-size:11px; font-weight:600; font-family:monospace; }"
$css += ".badge.ok   { background:#dcfce7; color:#15803d; border:1px solid #86efac; }"
$css += ".badge.warn { background:#fef9c3; color:#a16207; border:1px solid #fde047; }"
$css += ".badge.fail { background:#fee2e2; color:#b91c1c; border:1px solid #fca5a5; }"
$css += ".badge.info { background:#eff6ff; color:#1d4ed8; border:1px solid #bfdbfe; }"
$css += ".table-wrap { background:#fff; border:1px solid #e2e5ea; border-top:none; border-radius:0 0 8px 8px; overflow:hidden; margin-bottom:4px; }"
$css += "table { width:100%; border-collapse:collapse; font-size:13px; }"
$css += "th { text-align:left; padding:9px 14px; font-size:11px; font-weight:600; letter-spacing:0.06em; text-transform:uppercase; color:#6b7280; border-bottom:1px solid #e2e5ea; background:#f8f9fb; }"
$css += "td { padding:9px 14px; border-bottom:1px solid #f0f2f5; vertical-align:middle; color:#374151; }"
$css += "tr:last-child td { border-bottom:none; }"
$css += "tr:hover td { background:#f8f9fb; }"
$css += ".mono { font-family:monospace; font-size:12px; color:#374151; }"
$css += ".center { text-align:center; }"
$css += ".small-text { font-size:11px; color:#6b7280; }"
$css += ".none-found { color:#16a34a; font-style:italic; text-align:center; padding:16px; background:#f0fdf4; }"
$css += ".never { color:#9ca3af; font-style:italic; }"
$css += ".days-badge { font-family:monospace; font-size:11px; font-weight:600; color:#6b7280; }"
$css += ".row-warn td { background:#fffbeb !important; }"
$css += ".row-fail td { background:#fef2f2 !important; }"
$css += "tr.row-warn:hover td { background:#fef3c7 !important; }"
$css += "tr.row-fail:hover td { background:#fee2e2 !important; }"
$css += ".group-tag { display:inline-block; background:#eff6ff; color:#1d4ed8; border:1px solid #bfdbfe; border-radius:3px; padding:1px 8px; font-size:11px; font-family:monospace; white-space:nowrap; }"
$css += ".svc-tag { display:inline-block; background:#f3e8ff; color:#7c3aed; border:1px solid #ddd6fe; border-radius:3px; padding:1px 6px; font-size:10px; font-family:monospace; }"
$css += ".report-footer { margin-top:40px; padding-top:14px; border-top:1px solid #e2e5ea; font-family:monospace; font-size:11px; color:#9ca3af; text-align:center; }"

# ─────────────────────────────────────────────
#  BUILD HTML
# ─────────────────────────────────────────────
$html  = "<!DOCTYPE html><html lang='en'><head><meta charset='UTF-8'>"
$html += "<title>AD Account Audit v5 - " + $DomainName + "</title>"
$html += "<style>" + $css + "</style></head><body>"

$html += "<div class='report-header'>"
$html += "<h1>AD Account &amp; Security Audit <span style='font-size:13px;font-weight:400;color:#6b7280'>v5</span></h1>"
$html += "<div class='meta'>Generated: " + $GeneratedAt + "</div>"
$html += "<div class='domain-tag'>" + $DomainName + "</div>"
$html += "</div>"

$html += "<div class='stat-bar'>"
$html += "<div class='stat-card'><div class='stat-num'>" + $TotalUsers + "</div><div class='stat-label'>Total User Accounts</div></div>"
$html += "<div class='stat-card stat-enabled'><div class='stat-num'>" + $EnabledUsers + "</div><div class='stat-label'>Enabled Accounts</div></div>"
$html += "<div class='stat-card stat-disabled'><div class='stat-num'>" + $DisabledUsers + "</div><div class='stat-label'>Disabled Accounts</div></div>"
$html += "</div>"

$html += "<div class='mgmt-box'><h3>&#128203; Management Summary</h3><p>" + $MgmtSummaryText + "</p></div>"

$html += "<div class='summary-bar " + $OverallClass + "'>"
$html += "<div class='summary-icon'>" + $OverallIcon + "</div>"
$html += "<div><div class='summary-label'>" + $OverallStatus + "</div>"
$html += "<div class='summary-detail'>Thresholds &mdash; Inactivity: " + $InactiveDays + "d &nbsp;&middot;&nbsp; Old Password: " + $OldPasswordDays + "d &nbsp;&middot;&nbsp; Expiring Soon: " + $ExpiringInDays + "d</div>"
$html += "</div></div>"

$html += Get-SectionHeader "01" "Currently Locked Accounts" $LockedAccounts.Count $LockedStatus
$html += "<div class='table-wrap'><table><thead><tr><th>Name</th><th>Username</th><th>Title</th><th>Department</th><th>Last Logon</th><th>Bad Logons</th><th>Last Modified</th></tr></thead><tbody>" + $LockedRows + "</tbody></table></div>"

$html += Get-SectionHeader "02" "Inactive Accounts (No logon in 90+ days)" $InactiveUsers.Count $InactiveStatus
$html += "<div class='table-wrap'><table><thead><tr><th>Name</th><th>Username</th><th>Department</th><th>Last Logon</th><th>Inactive For</th><th>Last Modified</th></tr></thead><tbody>" + $InactiveRows + "</tbody></table></div>"

$html += Get-SectionHeader "03" "Accounts That Never Logged In" $NeverLoggedIn.Count $NeverStatus
$html += "<div class='table-wrap'><table><thead><tr><th>Name</th><th>Username</th><th>Title</th><th>Department</th><th>Created</th><th>Last Modified</th></tr></thead><tbody>" + $NeverRows + "</tbody></table></div>"

$html += Get-SectionHeader "04" "Password Never Expires" $PwdNeverExpires.Count $PwdNeverStatus
$html += "<div class='table-wrap'><table><thead><tr><th>Name</th><th>Username</th><th>Title</th><th>Department</th><th>Password Set</th><th>Last Logon</th><th>Last Modified</th></tr></thead><tbody>" + $PwdNeverRows + "</tbody></table></div>"

$html += Get-SectionHeader "05" "Old Passwords ($OldPasswordDays+ days unchanged)" $OldPasswords.Count $OldPwdStatus
$html += "<div class='table-wrap'><table><thead><tr><th>Name</th><th>Username</th><th>Department</th><th>Password Set</th><th>Age</th><th>Last Logon</th><th>Last Modified</th></tr></thead><tbody>" + $OldPwdRows + "</tbody></table></div>"

$html += Get-SectionHeader "06" "Disabled Accounts Still in Security Groups" $DisabledInGroups.Count $DisabledStatus
$html += "<div class='table-wrap'><table><thead><tr><th>Name</th><th>Username</th><th>Department</th><th>Last Logon</th><th># Groups</th><th>Group Names</th><th>Last Modified</th></tr></thead><tbody>" + $DisabledRows + "</tbody></table></div>"

$html += Get-SectionHeader "07" "Privileged Group Memberships" $totalPriv $PrivStatus
$html += "<div class='table-wrap'><table><thead><tr><th>Group</th><th>Members</th><th>Status</th></tr></thead><tbody>" + $PrivSummaryRows + "</tbody></table></div>"
$html += "<div style='height:8px'></div>"
$html += "<div class='table-wrap' style='border-top:1px solid #e2e5ea;border-radius:8px'><table><thead><tr><th>Group</th><th>Name</th><th>Username</th><th>Title</th><th>Flags</th><th>Last Logon</th><th>Last Modified</th></tr></thead><tbody>" + $PrivRows + "</tbody></table></div>"

$html += Get-SectionHeader "08" "Stale Admin Accounts (Privileged + No logon 90+ days)" $totalStale $StaleAdminStatus
$html += "<div class='table-wrap'><table><thead><tr><th>Name</th><th>Username</th><th>Group</th><th>Last Logon</th><th>Inactive For</th><th>Last Modified</th></tr></thead><tbody>" + $StaleAdminRows + "</tbody></table></div>"

$html += Get-SectionHeader "09" "Admin Accounts with Password Never Expires" $totalAdminPwdNever $AdminPwdNeverStatus
$html += "<div class='table-wrap'><table><thead><tr><th>Name</th><th>Username</th><th>Group</th><th>Password Set</th><th>Last Logon</th><th>Last Modified</th></tr></thead><tbody>" + $AdminPwdNeverRows + "</tbody></table></div>"

$html += Get-SectionHeader "10" "Detected Service Accounts" $ServiceAccounts.Count $SvcStatus
$html += "<div class='table-wrap'><table><thead><tr><th>Name</th><th>Username</th><th>Description</th><th>Password Policy</th><th>Pwd Age</th><th>Last Logon</th><th>Last Modified</th></tr></thead><tbody>" + $SvcRows + "</tbody></table></div>"

$html += Get-SectionHeader "11" "User Distribution by OU" $OUBreakdown.Count "INFO"
$html += "<div class='table-wrap'><table><thead><tr><th>Organizational Unit</th><th>Total</th><th>Enabled</th><th>Disabled</th><th>Activity</th></tr></thead><tbody>" + $OURows + "</tbody></table></div>"

$html += Get-SectionHeader "12" "Accounts Expiring in Next $ExpiringInDays Days" $ExpiringSoon.Count $ExpiringStatus
$html += "<div class='table-wrap'><table><thead><tr><th>Name</th><th>Username</th><th>Title</th><th>Department</th><th>Expires On</th><th>Time Left</th></tr></thead><tbody>" + $ExpiringRows + "</tbody></table></div>"

$html += "<div class='report-footer'>AD-AccountAudit.ps1 v5 &nbsp;&middot;&nbsp; " + $DomainName + " &nbsp;&middot;&nbsp; " + $TotalUsers + " total accounts &nbsp;&middot;&nbsp; " + $GeneratedAt + "</div>"
$html += "</body></html>"

# ─────────────────────────────────────────────
#  SAVE AND OPEN
# ─────────────────────────────────────────────
$html | Out-File -FilePath $ReportPath -Encoding UTF8
Write-Host ""
Write-Host "Done! Report saved to: $ReportPath" -ForegroundColor Green
Write-Host "Opening in browser..." -ForegroundColor Gray
Start-Process $ReportPath

# Changelog

**Project:** ADPulse | **Author:** Naif Asiri ([@Naif-Asiri](https://github.com/Naif-Asiri))

All notable changes to ADPulse are documented here.

---

## DC-HealthCheck-Full.ps1

### [Fixed] — 2026-03-26
**Loopback timeout fix — SYSVOL, NetLogons, Services false failures**
- Added `Is-LocalDC` function that detects when the script is running on the same DC being checked
- Replaced all `Invoke-Command` calls with `Invoke-SmartCommand` which runs locally when target is local DC
- SYSVOL/NETLOGON check now uses `net share` instead of UNC path when checking local DC
- DCDiag `SysVolCheck`, `NetLogons`, `Services` failures on local DC are now excluded from fail count

**DNS Auth false positive suppression**
- `dcdiag /test:dns` Authentication sub-test excluded from FAIL logic — known artifact of running without explicit credentials
- Report now shows an info note when Auth suppression is active
- All other DNS sub-tests (Basic, Forwarders, Delegation, Dynamic, RReg) still evaluated normally

**DCDiag OutboundSecureChannels exclusion**
- This test is always skipped without `/testdomain:` parameter — excluded from warn/fail counts

**Report improvements**
- Header now shows which DC the script was run from
- Local DC tagged with `(local)` label in all sections
- Info note shown in DCDiag card for local DC explaining loopback handling

---

### [Initial Release] — 2026-03-16
- DC discovery via `Get-ADDomainController`
- FSMO role holders with online check
- AD replication summary via `repadmin /replsummary`
- Replication detail per DC via `repadmin /showrepl` with collapsible output
- Time sync per DC via `w32tm /query /status` — flags offset over 30s (WARN) and 180s (FAIL)
- SYSVOL and NETLOGON share availability per DC
- DNS health via `dcdiag /test:dns` per DC
- DCDiag full suite per DC with pass/warn/fail counts and collapsible raw output
- Critical services check (Netlogon, ADWS, DNS, KDC, DFSR, W32Time) per DC
- Uptime and OS version per DC
- Self-contained dark-themed HTML report saved to Desktop

---

## AD-AccountAudit.ps1

### [v5] — 2026-03-26
**Builtin group lookup — 3-layer fallback**
- Primary: `Get-ADGroup -Filter "Name -eq '...'" -SearchBase "CN=Builtin,..."` — works on all DC versions
- Layer 2: Direct DN lookup `CN=GroupName,CN=Builtin,DC=...`
- Layer 3: Domain-wide name search as last resort
- Covers: Administrators, Account Operators, Backup Operators

---

### [v4] — 2026-03-26
**OU breakdown fixes**
- All counts now use `[int]` casting via `Measure-Object` to prevent blank display
- Percentage calculation guarded against divide-by-zero for single-user OUs
- OUs with 1 disabled user and 0 enabled now correctly show `0` and `0% active`

**Builtin group lookup improvement**
- Switched from `-Identity SID` to `-Filter "SID -eq '...'"` for better DC version compatibility

---

### [v3] — 2026-03-26
**OU name parsing fix**
- OU breakdown now extracts the most specific (deepest) OU name instead of parent container
- Fixes cases where OU names were showing as single letters

**Disabled count display fix**
- Forced integer-to-string conversion to prevent blank disabled count in OU table

**Builtin group lookup**
- Added `CN=Builtin` SearchBase as primary lookup method for Administrators, Account Operators, Backup Operators

---

### [v2] — 2026-03-16
**Privileged group resolution fix**
- Switched from name-based to SID-based group lookup — works regardless of AD language or locale
- Domain groups resolved via `DomainSID-RID` pattern
- Builtin groups resolved via well-known SIDs
- Fallback to name-based lookup if SID resolution fails

**New sections added**
- Section 08: Stale admin accounts — privileged users with no logon in 90+ days
- Section 09: Admin accounts with Password Never Expires
- Section 10: Service account detection — separated from regular user findings
- Section 11: User distribution by OU with enabled/disabled activity bar

**Report improvements**
- Management Summary box at top — plain English findings for reporting to management
- Last Modified column added to every section
- Service accounts tagged with purple SVC badge throughout all sections
- `Guest` and `krbtgt` excluded from all sections (built-in system accounts)

---

### [v1] — 2026-03-16
**Initial release**
- Locked accounts with bad logon count
- Inactive accounts (90+ days) with color coding
- Accounts that never logged in
- Password never expires flag
- Old passwords (180+ days)
- Disabled accounts still in security groups
- Privileged group memberships (Domain Admins, Enterprise Admins, Schema Admins, Administrators)
- Accounts expiring in next 14 days
- Light grey theme HTML report saved to Desktop
- Overall status: ALL CLEAR / REVIEW NEEDED / ACTION REQUIRED

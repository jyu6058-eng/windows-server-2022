# Windows Server 2022 — Audit, Offline README Reader, Hardening & Rollback (`v1.1`)

Dedicated **Windows Server 2022–only** repository (`Member Server`, `Standalone Server`, `Domain Controller`, and `Server Core`).

- **Zero client/workstation bloat:** Removes all Windows 10/11 client branches and consumer Office/Chrome/Firefox/Edge policies, preserves Server Core's `cmd.exe` shell and Windows Server Update non-reboot behavior (`AUOptions = 3`), and refuses `-Apply`/`-Rollback` if accidentally launched on a client workstation (`ProductType = 1`).
- **Zero prerequisites on a brand-new Server 2022 machine:** no Git, no `gh` CLI, no 7-Zip, no PowerShell Gallery modules, no `.psd1` files, and no GitHub sign-in required — uses only built-in `curl.exe` and Windows PowerShell 5.1.

---

## Run on a Brand-New Windows Server 2022 Host

### Option 1: Interactive scorecard + menu (recommended)

Open **PowerShell** (works on Server Core or Desktop Experience) and paste:

```powershell
curl.exe -fsSLo "$env:TEMP\Invoke-WindowsServer2022.ps1" https://raw.githubusercontent.com/jyu6058-eng/windows-server-2022/main/Invoke-WindowsServer2022.ps1; powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$env:TEMP\Invoke-WindowsServer2022.ps1"
```

What happens when run with no flags:
1. Runs a **read-only Server 2022 security & role scorecard** (`AD DS`, `ADCS`, `DNS`, `DHCP`, `IIS`, `WinRM`, `OpenSSH`, `SMB`, `Firewall`, `Defender`, `SCHANNEL`, `IE ESC`) and modifies nothing.
2. Shows a safe interactive menu (`[1]` Dry-Run Preview, `[2]` Apply Safe Real-Environment Baseline, `[3]` Apply Real-Environment + Persistence & OpenSSH Hardening, `[4]` Apply CyberPatriot Competition Mode, `[5]` Rollback Latest Backup, `[Q]` Quit).

---

### Option 2: Direct unattended Server commands

```powershell
# Download once
curl.exe -fsSLo "$env:TEMP\Invoke-WindowsServer2022.ps1" https://raw.githubusercontent.com/jyu6058-eng/windows-server-2022/main/Invoke-WindowsServer2022.ps1

# Parse a local CyberPatriot README only (JSON output, zero system changes)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$env:TEMP\Invoke-WindowsServer2022.ps1" -ParseReadmeOnly -ReadmeJson -ReadmePath C:\path\to\README.html

# Read-only Server 2022 role + security + README scorecard (changes nothing)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$env:TEMP\Invoke-WindowsServer2022.ps1" -VerifyOnly

# Dry-Run preview (changes nothing; also works with -Rollback Latest -DryRun without elevation)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$env:TEMP\Invoke-WindowsServer2022.ps1" -DryRun

# Apply safe RealEnv Server 2022 baseline while keeping critical roles accessible in Firewall
# Add -AllowDomainChanges on a Domain Controller to permit AD/GPO/SYSVOL edits (backed up in ad-rollback.json)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$env:TEMP\Invoke-WindowsServer2022.ps1" -Apply -CriticalServices rdp,dns,ad

# Apply + Persistence/OpenSSH cleanup + optional forest AD Recycle Bin on DCs
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$env:TEMP\Invoke-WindowsServer2022.ps1" -Apply -CriticalServices rdp,dns,ad -RemediatePersistence -EnableAdRecycleBin

# Roll back the most recent Server 2022 run completely
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$env:TEMP\Invoke-WindowsServer2022.ps1" -Rollback Latest
```

---

### Option 3: Offline / USB single-file usage

Save [`Invoke-WindowsServer2022.ps1`](Invoke-WindowsServer2022.ps1) (plus optional [`Run-WindowsServer2022.cmd`](Run-WindowsServer2022.cmd) for double-click UAC elevation or [`server2022.example.psd1`](server2022.example.psd1) for reusable role configs):

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Invoke-WindowsServer2022.ps1 -VerifyOnly
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Invoke-WindowsServer2022.ps1 -DryRun
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Invoke-WindowsServer2022.ps1 -Apply -CriticalServices rdp,smb
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Invoke-WindowsServer2022.ps1 -Rollback Latest
```

---

## Offline CyberPatriot README Reader (`v1.1`)

- **Flags:** `-ReadmePath <path>`, `-NoReadme`, `-ParseReadmeOnly`, `-ReadmeJson` (cannot combine `-ReadmePath` and `-NoReadme`).
- **Auto-discovery & local safety:** Checks Desktop, Public Desktop, `C:\Users\*\Desktop|Documents`, `C:\CyberPatriot`, `C:\aeacus`, `C:\Scoring`, `C:\CCS`, and `%ProgramData%\CyberPatriot`. Reads local `.html`/`.htm`/`.txt`/`.md`/`.markdown`/`.text` files up to **2 MiB** and 1-hop local `.url`/`.lnk` shortcuts (rejects symlinks/reparse points, UNC paths, `http(s)`/`ftp` URLs, and shortcuts with arguments).
- **Parsing & fail-closed statuses:** Returns `README_OK`, `README_PARTIAL`, `README_AMBIGUOUS`, `README_CONFLICT`, `README_MISSING`, `README_SKIPPED`, or `README_ERROR`, plus `AdminsKnown`, `UsersKnown`, and `ConflictedServices`. Handles CCS `<pre><b>` layouts, `<p>`/`<br>` pages, pasted `[admins]`/`[users]` lists, 2-column table headers, singular `Authorized User:`, standalone/multi-line parenthetical comments, domain-qualified (`DOMAIN\user`, UPN) and Unicode identifiers preserved verbatim (escaped as RFC 8259 `\uXXXX` in `-ReadmeJson`), and skips combined `"Authorized Administrators and Users"` titles. Duplicate sections, overlapping admin/user identifiers, and intra-README require+negate service contradictions fail closed.
- **Password redaction & report-only account diffing:** Redacts `password:`/secret/token lines and inline markers across account lists, service entries, and prose (never printed, logged, or echoed in `Notes`). Compares AD/local accounts **report-only** without conflating domain-qualified entries with local SAM accounts — accounts are never auto-deleted or demoted, and absent or incomplete `Authorized Admins`/`Authorized Users` lists (`AdminsKnown`/`UsersKnown = false`) skip unauthorized-user findings instead of condemning unlisted users. Always exempts `magistrate`, `aeacus`, `cyberpatriot`, `ccsclient`, `krbtgt`, built-in RIDs `500–504`, computer accounts (`*$`), and gMSAs, and flags possible renamed accounts sharing a 4+ character token.
- **Affirmative prose, negation & additive critical-service protection:** Recognizes affirmative scenario prose (such as `"must keep FTP running"` -> `FTPSVC` + `ftp` firewall rule guard), excludes explicit negations (`"DNS is not required"`) without marking `README_PARTIAL`, fails closed as `README_CONFLICT` if a service is both required and negated, and keeps required installed services enabled and running while skipping them in disable lists.

## v1.1 Review Fixes

- **Explicit DC domain gate:** Domain-wide AD/GPO/`SYSVOL` edits require `-AllowDomainChanges` (or `-Profile Competition`) and record prior state in `ad-rollback.json` for rollback.
- **Secret redaction in previews:** `Set-Reg` and `Remove-RegValue` mask sensitive names (`password`, `passwd`, `pwd`, `secret`, `token`, `privatekey`) as `<REDACTED>`.
- **Safe dry-run elevation handling:** `-DryRun` (including `-Rollback Latest -DryRun`) never elevates into a live run, and elevation preserves `-DryRun`, `-BackupRoot`, `-ReadmePath`, and `-NoReadme`.
- **Incremental manifests & non-zero exit codes:** `reg-rollback.json`, `pol-rollback.json`, and `ad-rollback.json` flush incrementally inside `try/finally`; backup, `secedit`, or rollback failures exit `1`.

## Windows Server 2022 Roles & Safeguards Covered

| Server Area / Role | Read-Only Audit (`-VerifyOnly`) | Hardening (`-Apply`) |
|---|---|---|
| **Workstation Guard & Server Core** | Flags non-Server OS / non-20348 builds; detects Desktop Experience vs Server Core. | Refuses `-Apply` / `-Rollback` on client workstations (`ProductType=1`); preserves Server Core `cmd.exe` Winlogon shell; `ConsentPromptBehaviorUser = 0`. |
| **Backups & Rollback** | Reports latest backup availability under `C:\ProgramData\WinServer2022Defense\Backups`. | ACL-locked (`SYSTEM` + `Administrators` only) before-snapshot with exact `reg-rollback.json` + `pol-rollback.json` + `secpol`/`auditpol`/`firewall`; `-Rollback Latest`. |
| **AD DS & Default GPOs (`$isDC`)** | Audits `LDAPServerIntegrity`, `LdapEnforceChannelBinding`, `ms-DS-MachineAccountQuota`, `dsHeuristics`, `Pre-Win2k Access`, `krbtgt` password age (`>180d`), redacted `SYSVOL` GPP `cpassword` XML scan, and `SYSVOL`/`NETLOGON` share ACLs. | Clears `dsHeuristics` anonymous LDAP; enforces `ms-DS-MachineAccountQuota = 0`; strips `S-1-1-0`/`S-1-5-7` from `Pre-Win2k Access`; repairs Default Domain & DC Policy links/status/WMI/Security CSE/`S-1-5-11` `GpoApply`/Deny ACEs on PDC Emulator; fixes `Everyone` write access on `SYSVOL`/`NETLOGON`; opt-in `-EnableAdRecycleBin`. |
| **ADCS (`CertSvc`)** | Audits ESC1 (enrollee-supplied SAN templates), ESC2/ESC3 templates, ESC6 (`EDITF_ATTRIBUTESUBJECTALTNAME2`), and ESC8 (`/certsrv` + IIS HTTP Web Enrollment). | Read-only findings (never alters live CA templates automatically). |
| **DNS Server Role** | Audits open `TransferAnyServer` zones, insecure dynamic updates, cache pollution protection, GQBL, SIGRed `0xFF00`, and `ServerLevelPluginDll`. | Restricts primary zone transfers (`TransferToZoneNameServer`), secures AD-integrated dynamic updates, enables Cache Pollution Protection + GQBL (`wpad`/`isatap`), sets SIGRed `TcpReceivePacketSize = 65280`, preserves & warns on `ServerLevelPluginDll`. |
| **DHCP Server Role** | Audits DHCP audit logging & DHCPv4 Name Protection. | Enables `Set-DhcpServerAuditLog` and `Set-DhcpServerv4DnsSetting -NameProtection $true`. |
| **IIS Web Server (`W3SVC`)** | Flags `LocalSystem` AppPools and checks `removeServerHeader`. | Disables directory browsing & detailed errors on HTTP sites, enforces site logging, sets `removeServerHeader = true`, and removes `X-Powered-By`. |
| **SMB, Firewall, Defender, SCHANNEL, IE ESC, Features & Updates** | Scores SMBv1/Signing/Encryption, Firewall 3 profiles, Defender Real-Time, TLS 1.2+, LLMNR/mDNS/WPAD, Server Update `AUOptions`, IE ESC, WinRM, and OpenSSH. | `ServerManager` `Uninstall-WindowsFeature` (`FS-SMB1`, `PowerShell-V2`, `Telnet-Client`, `TFTP-Client`), `AUOptions = 3` (no unexpected server reboots), skips `ClearPageFileAtShutdown` when RAM >= 32 GB (`RealEnv`), IE ESC on Desktop Experience, `AllowBasic=0` / `AllowUnencryptedTraffic=0` WinRM, plus opt-in `-RemediatePersistence` (OpenSSH `sshd_config`/`administrators_authorized_keys` ACL, IFEO, Winlogon, PrintMonitors, NetSh, unquoted paths, `portproxy`). |

### Excluded vs Multi-OS Scripts
- Excluded all Windows 10/11 client logic (`ProductType -eq 1`), Microsoft Office `16.0`, Google Chrome, Mozilla Firefox, desktop consumer Edge policy blocks, and workstation `AUOptions = 4` auto-reboots.

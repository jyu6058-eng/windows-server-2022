<#
.SYNOPSIS
  Windows Server 2022 Hardening, Offline README Reader, Role Audit & Rollback Script (v1.1).

.DESCRIPTION
  Dedicated Windows Server 2022-only edition (Member Server, Standalone Server, Domain Controller, Server Core):
    - Excludes all Windows 10/11 client/workstation code and refuses -Apply/-Rollback on client workstations.
    - Built-in offline CyberPatriot README discovery & parser (-ReadmePath, -NoReadme, -ParseReadmeOnly, -ReadmeJson)
      supporting local .html/.htm/.txt/.md and 1-hop local .url/.lnk shortcuts with 2 MiB cap, symlink/remote rejection,
      password redaction, fail-closed README_CONFLICT/README_AMBIGUOUS handling, report-only account comparison,
      and additive critical-service protection.
    - Safe defaults: -DryRun (including -Rollback -DryRun) never elevates or modifies settings; DC domain-wide
      AD/GPO mutations require explicit -AllowDomainChanges (or -Profile Competition) and write ad-rollback.json;
      sensitive registry values are redacted in logs/previews; rollback manifests flush incrementally; backup/restore
      failures return non-zero exit codes.
    - Zero external dependencies: uses built-in Windows PowerShell 5.1 and explicit System32 binary paths.

.USAGE
  # 0. Brand-new Windows Server 2022 host (interactive scorecard + menu, zero extra downloads):
  curl.exe -fsSLo "$env:TEMP\Invoke-WindowsServer2022.ps1" https://raw.githubusercontent.com/jyu6058-eng/windows-server-2022/main/Invoke-WindowsServer2022.ps1
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$env:TEMP\Invoke-WindowsServer2022.ps1"

  # 1. Inspect parsed README only (zero system changes)
  .\Invoke-WindowsServer2022.ps1 -ParseReadmeOnly -ReadmeJson -ReadmePath C:\path\to\README.html

  # 2. Read-only Server 2022 security, role & README comparison scorecard
  .\Invoke-WindowsServer2022.ps1 -VerifyOnly

  # 3. Preview Server 2022 changes (including safe rollback preview)
  .\Invoke-WindowsServer2022.ps1 -DryRun
  .\Invoke-WindowsServer2022.ps1 -Rollback Latest -DryRun

  # 4. Apply safe RealEnv Server 2022 hardening (add -AllowDomainChanges on DCs for AD/GPO edits)
  .\Invoke-WindowsServer2022.ps1 -Apply -CriticalServices rdp,dns,ad

  # 5. Roll back changes completely from the latest backup
  .\Invoke-WindowsServer2022.ps1 -Rollback Latest
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [ValidateSet('RealEnv', 'Competition')]
    [string]$Profile = 'RealEnv',

    [switch]$Apply,
    [string]$Config,
    [string]$ReadmePath,
    [switch]$NoReadme,
    [switch]$ParseReadmeOnly,
    [switch]$ReadmeJson,
    [string[]]$CriticalServices = @(),
    [switch]$DryRun,
    [switch]$VerifyOnly,
    [string]$Rollback,
    [switch]$RemediatePersistence,
    [switch]$StrictSmbEncryption,
    [switch]$BlockWorkgroupRemoteAdmin,
    [switch]$AllowLegacyKerberosRc4,
    [switch]$AllowDomainChanges,
    [switch]$EnableAdRecycleBin,
    [switch]$SkipFeatures,
    [switch]$SkipUserFlags,
    [switch]$KeepServices,
    [switch]$ExploitProtection,
    [switch]$AllDomainGpos,
    [string]$BackupRoot
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Continue'

# ------------------------------------------------------------------ 0. Helpers, Config Load & Host Detection
function Get-SysTool {
    param([string]$Name)
    $p = Join-Path (Join-Path $env:SystemRoot 'System32') $Name
    if (Test-Path -LiteralPath $p) { return $p }
    return $Name
}

$exeSecedit  = Get-SysTool 'secedit.exe'
$exeAuditpol = Get-SysTool 'auditpol.exe'
$exeNetsh    = Get-SysTool 'netsh.exe'
$exeReg      = Get-SysTool 'reg.exe'
$exeSc       = Get-SysTool 'sc.exe'
$exeSfc      = Get-SysTool 'sfc.exe'
$exeBcdedit  = Get-SysTool 'bcdedit.exe'
$exeGpupdate = Get-SysTool 'gpupdate.exe'
$exeWevtutil = Get-SysTool 'wevtutil.exe'
$exeIcacls   = Get-SysTool 'icacls.exe'
$exeNet      = Get-SysTool 'net.exe'

function Read-Psd1Config {
    param([string]$Path)
    if (Get-Command -Name Import-PowerShellDataFile -ErrorAction SilentlyContinue) {
        return Import-PowerShellDataFile -Path $Path
    }
    $t = $null; $e = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$t, [ref]$e)
    if ($e -and $e.Count -gt 0) { throw "Syntax error in config file ${Path}: $($e[0].Message)" }
    if (-not $ast -or -not $ast.EndBlock -or $ast.EndBlock.Statements.Count -ne 1) {
        throw "Config file $Path must contain a single PowerShell hashtable"
    }
    $val = $ast.EndBlock.Statements[0].PipelineElements[0].Expression.SafeGetValue()
    if (-not ($val -is [System.Collections.IDictionary])) {
        throw "Config file $Path did not evaluate to a hashtable"
    }
    return $val
}

if ($ReadmePath -and $NoReadme) {
    [Console]::Error.WriteLine('Cannot specify both -ReadmePath and -NoReadme.')
    $global:LASTEXITCODE = 1
    if ($PSCommandPath) { exit 1 }
    return
}

# Safely load declarative .psd1 config (CLI flags always override .psd1 values)
if ($Config) {
    if (-not (Test-Path -LiteralPath $Config)) {
        Write-Host "Config file not found: $Config" -ForegroundColor Red
        $global:LASTEXITCODE = 1
        if ($PSCommandPath) { exit 1 }
        return
    }
    $cfg = Read-Psd1Config -Path $Config
    if (-not $PSBoundParameters.ContainsKey('Profile') -and $cfg.ContainsKey('Profile')) { $Profile = [string]$cfg['Profile'] }
    if (-not $PSBoundParameters.ContainsKey('ReadmePath') -and $cfg.ContainsKey('ReadmePath') -and $cfg['ReadmePath']) { $ReadmePath = [string]$cfg['ReadmePath'] }
    if (-not $PSBoundParameters.ContainsKey('CriticalServices') -and $cfg.ContainsKey('CriticalServices')) {
        $CriticalServices = @($cfg['CriticalServices'] | ForEach-Object { [string]$_ } | Where-Object { $_ })
    }
    foreach ($sw in 'NoReadme', 'RemediatePersistence', 'StrictSmbEncryption', 'BlockWorkgroupRemoteAdmin', 'AllowLegacyKerberosRc4', 'AllowDomainChanges', 'EnableAdRecycleBin', 'SkipFeatures', 'SkipUserFlags', 'KeepServices', 'ExploitProtection', 'AllDomainGpos') {
        if (-not $PSBoundParameters.ContainsKey($sw) -and $cfg.ContainsKey($sw)) {
            Set-Variable -Name $sw -Value ([switch]([bool]$cfg[$sw]))
        }
    }
}
if ($ReadmePath -and $NoReadme) {
    [Console]::Error.WriteLine('Cannot specify both -ReadmePath and -NoReadme (check config file).')
    $global:LASTEXITCODE = 1
    if ($PSCommandPath) { exit 1 }
    return
}
$CriticalServices = @($CriticalServices | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.ToLower().Trim() } | Where-Object { $_ })

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

$isDryRun = [bool]($DryRun -or $WhatIfPreference)
$isComp   = ($Profile -eq 'Competition')

$osInfo       = Get-CimInstance -ClassName Win32_OperatingSystem
$csInfo       = Get-CimInstance -ClassName Win32_ComputerSystem
$productType  = [int]$osInfo.ProductType   # 1 = Client Workstation (blocked for -Apply), 2 = Domain Controller, 3 = Member/Standalone Server
$isDC         = ($productType -eq 2)
$isServerOs   = ($productType -in 2, 3)
$partOfDomain = [bool]$csInfo.PartOfDomain
$buildNum     = [int]$osInfo.BuildNumber
$isServer2022 = ($isServerOs -and $buildNum -ge 20348 -and $buildNum -lt 26000)
$isServerCore = (-not (Test-Path -LiteralPath (Join-Path $env:SystemRoot 'explorer.exe')))
$ramGb        = [Math]::Round(($osInfo.TotalVisibleMemorySize / 1MB), 1)

$meSid  = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$meName = $env:USERNAME

# Gate CyberPatriot scoring-engine exemptions strictly to Competition mode so real hosts cannot be bypassed
if ($isComp) {
    $engineRx     = '(?i)\\(aeacus|CyberPatriot|CCS)\\|\\(phocus|CCSClient)\.exe|\\Scoring\\Magistrate\\|\\Magistrate(\.Windows|HUD)\.exe'
    $engineUserRx = '^(?i)(magistrate|aeacus|cyberpatriot|ccsclient)$'
} else {
    $engineRx     = '^(?!x)x$'
    $engineUserRx = '^(?!x)x$'
}

$stamp    = Get-Date -Format 'yyyyMMdd-HHmmss'
$progData = if ($env:ProgramData) { $env:ProgramData } else { Join-Path $env:SystemRoot 'Temp' }
$backup   = if ($BackupRoot) { $BackupRoot } else { Join-Path $progData "WinServer2022Defense\Backups\$stamp" }

function Get-FileSha256 {
    param([string]$Path)
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return $null }
    $sha = $null; $fs = $null
    try {
        $sha = [System.Security.Cryptography.SHA256]::Create()
        $fs  = [IO.File]::OpenRead($Path)
        return ([BitConverter]::ToString($sha.ComputeHash($fs)) -replace '-', '')
    } catch { return $null }
    finally {
        if ($fs)  { $fs.Dispose() }
        if ($sha) { $sha.Dispose() }
    }
}

function Get-SigStatusSafe {
    param([string]$Path)
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return 'Missing' }
    try { return [string](Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop).Status } catch { return 'Unknown' }
}

$log                 = New-Object System.Collections.Generic.List[string]
$script:logFile      = $null
$script:evFile       = $null
$script:BackupReady  = $false
$script:StepFailures = 0
$script:Desired      = @{}
$script:Undesired    = @{}
$script:RegRecorded  = @{}
$script:RegRollback  = New-Object System.Collections.Generic.List[object]
$script:PolBackups   = New-Object System.Collections.Generic.List[object]
$script:AdRollback   = New-Object System.Collections.Generic.List[object]

# ------------------------------------------------------------------ 0b. Offline CyberPatriot README Reader
function Test-ReadmeServiceKeepAlive {
    param([string]$Text)
    if (-not $Text) { return $false }
    return ($Text -match "(?i)\b(do\s+not|don't|never|must\s+not|should\s+not|cannot|can't)\s+(disable|stop|remove|uninstall|block|turn\s+off|shut\s+down|break|disrupt|kill|terminate)\b")
}

function Test-ReadmeServiceNegation {
    param([string]$Text)
    if (-not $Text) { return $false }
    if (Test-ReadmeServiceKeepAlive -Text $Text) { return $false }
    return ($Text -match "(?i)(\bnot\s+(be\s+)?(required|needed|allowed|permitted|authorized|authorised|enabled|running|used|necessary|critical)\b|\bno\s+longer\s+(required|needed|used|in\s+use)\b|\b(isn't|aren't)\s+(required|needed|allowed|used|necessary)\b|\b(do\s+not|don't)\s+(need|require|enable|allow|use|run|keep|start|install)\b|\b(must|should)\s+not\s+(run|be\s+(enabled|running|allowed|active|installed))\b|\b(to\s+be|be|remain|stay)\s+(disabled|stopped|removed|uninstalled|blocked|turned\s+off|shut\s+down|closed)\b|^\s*(disable|stop|remove|uninstall|block|turn\s+off)\b|\b(disable|stop|remove|uninstall|block|turn\s+off)\s+(the\s+|all\s+|any\s+)?(ftp|ftps|iis|web|rdp|remote\s+desktop|terminal\s+services|smb|file\s+sharing|shared\s+folders|dns|dhcp|print|spooler|winrm|ssh|openssh|snmp|smtp|mail|sql|mssql|hyper-v|webdav|webclient)\b|\b(prohibit(ed)?|unauthori[sz]ed|forbid(den)?|unnecessary|unwanted|rogue|malicious|backdoor|decommission(ed)?)\b)")
}

function Get-Server2022ServiceMatches {
    param([string]$Text, [bool]$ProseMode = $false)
    if (-not $Text) { return @() }
    $t = $Text.Trim()
    if (-not $t) { return @() }
    if ($ProseMode) {
        $t = [regex]::Replace($t, '(?i)https?://\S+', ' ')
    }
    $found = New-Object System.Collections.Generic.List[object]
    $seen  = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($sqlM in [regex]::Matches($t, '(?i)\b(mssql\$[a-z0-9_]+)\b')) {
        $inst = $sqlM.Groups[1].Value.ToUpper()
        $lbl  = "SQL Server ($inst)"
        if ($seen.Add($lbl)) {
            [void]$found.Add([pscustomobject]@{ Label = $lbl; Services = @($inst); FirewallKeys = @() })
        }
    }
    $norm = ($t -replace '[^A-Za-z0-9.\-_+ /]', ' ') -replace '\s+', ' '
    $norm = " $($norm.Trim().ToLower()) "
    $iisRx = if ($ProseMode) {
        ' (iis|web server|web service|internet information services|world wide web|world wide web publishing|world wide web publishing service|w3svc|http server|https server|website|web portal|web application) '
    } else {
        ' (iis|web server|internet information services|world wide web|world wide web publishing|world wide web publishing service|w3svc|http server|https server|http|https) '
    }
    $adRx = if ($ProseMode) {
        ' (active directory|ad ds|adds|domain controller|ntds) '
    } else {
        ' (active directory|ad ds|adds|domain controller|ldap|kerberos|ntds) '
    }
    $rules = @(
        @{ Rx = ' (rdp|remote desktop|remote desktop services|terminal services|termservice) '; Label = 'Remote Desktop (RDP)'; Services = @('TermService'); FirewallKeys = @('rdp') },
        @{ Rx = $iisRx; Label = 'IIS Web Server'; Services = @('W3SVC'); FirewallKeys = @('iis') },
        @{ Rx = ' (ftp|ftps|ftp server|ftpsvc) '; Label = 'FTP Server'; Services = @('FTPSVC'); FirewallKeys = @('ftp') },
        @{ Rx = ' (dns|dns server|domain name system) '; Label = 'DNS Server'; Services = @('DNS'); FirewallKeys = @('dns') },
        @{ Rx = ' (dhcp|dhcp server|dhcpserver) '; Label = 'DHCP Server'; Services = @('DHCPServer'); FirewallKeys = @('dhcp') },
        @{ Rx = $adRx; Label = 'Active Directory Domain Services'; Services = @('NTDS', 'Netlogon', 'Kdc', 'ADWS', 'DFSR'); FirewallKeys = @('ad') },
        @{ Rx = ' (smb|file server|file sharing|shared folders|file and printer sharing|lanmanserver|cifs|samba) '; Label = 'SMB / File Server'; Services = @('LanmanServer'); FirewallKeys = @('smb') },
        @{ Rx = ' (print|printing|print server|print spooler|spooler) '; Label = 'Print Spooler'; Services = @('Spooler'); FirewallKeys = @('print') },
        @{ Rx = ' (winrm|windows remote management|powershell remoting) '; Label = 'WinRM'; Services = @('WinRM'); FirewallKeys = @('winrm') },
        @{ Rx = ' (openssh|openssh server|ssh|sshd|sftp|secure shell) '; Label = 'OpenSSH Server'; Services = @('sshd'); FirewallKeys = @('ssh') },
        @{ Rx = ' (snmp|snmp service|simple network management protocol) '; Label = 'SNMP Service'; Services = @('SNMP'); FirewallKeys = @('snmp') },
        @{ Rx = ' (smtp|smtpsvc|mail|mail server|email|email server) '; Label = 'SMTP / Mail Server'; Services = @('SMTPSVC'); FirewallKeys = @('smtp') },
        @{ Rx = ' (sql|sql server|mssql|mssqlserver) '; Label = 'SQL Server'; Services = @('MSSQLSERVER'); FirewallKeys = @() },
        @{ Rx = ' (certificate services|ad cs|adcs|certsvc) '; Label = 'AD Certificate Services'; Services = @('CertSvc'); FirewallKeys = @() },
        @{ Rx = ' (hyper-v|hyperv|vmms) '; Label = 'Hyper-V'; Services = @('vmms'); FirewallKeys = @() },
        @{ Rx = ' (webdav|webclient) '; Label = 'WebClient (WebDAV)'; Services = @('WebClient'); FirewallKeys = @('webdav') }
    )
    foreach ($r in $rules) {
        if ($norm -match $r.Rx -and $seen.Add($r.Label)) {
            [void]$found.Add([pscustomobject]@{
                Label        = $r.Label
                Services     = @($r.Services)
                FirewallKeys = @($r.FirewallKeys)
            })
        }
    }
    if (-not $ProseMode -and $found.Count -eq 0) {
        $single = ($t -replace '\s*\([^)]*\)\s*$', '').Trim()
        if ($single -match '^[A-Za-z][A-Za-z0-9_-]{1,48}$' -and (Get-Service -Name $single -ErrorAction SilentlyContinue)) {
            [void]$found.Add([pscustomobject]@{
                Label        = $single
                Services     = @($single)
                FirewallKeys = @($single.ToLower())
            })
        }
    }
    return $found.ToArray()
}

function Resolve-Server2022ServiceMap {
    param([string]$RawItem)
    if (-not $RawItem -or (Test-ReadmeServiceNegation -Text $RawItem)) { return $null }
    $matches = @(Get-Server2022ServiceMatches -Text $RawItem -ProseMode $false)
    if ($matches.Count -gt 0) { return $matches[0] }
    return $null
}

function Test-NoReparseChain {
    param([string]$FullPath)
    $cur = $FullPath
    while ($cur) {
        try {
            $item = Get-Item -LiteralPath $cur -Force -ErrorAction Stop
            if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { return $false }
        } catch { return $false }
        $parent = Split-Path -Parent $cur
        if (-not $parent -or $parent -eq $cur) { break }
        $cur = $parent
    }
    return $true
}

function Resolve-LocalReadmeTarget {
    param([string]$CandidatePath, [bool]$AllowShortcut = $true)
    if (-not $CandidatePath) { return $null }
    $raw = $CandidatePath.Trim().Trim('"').Trim("'")
    if (-not $raw) { return $null }
    if ($raw -match '(?i)^(https?|ftp|javascript|data|mailto):' -or $raw -match '^\\\\') { return $null }
    $full = try { [IO.Path]::GetFullPath($raw) } catch { return $null }
    if ($full -notmatch '^[A-Za-z]:\\') { return $null }
    if (-not (Test-Path -LiteralPath $full -PathType Leaf)) { return $null }
    if (-not (Test-NoReparseChain -FullPath $full)) { return $null }
    $fi = try { Get-Item -LiteralPath $full -Force -ErrorAction Stop } catch { return $null }
    if (-not $fi -or $fi.Length -le 0) { return $null }
    $ext = $fi.Extension.ToLower()

    if ($ext -eq '.url') {
        if (-not $AllowShortcut -or $fi.Length -gt 32768) { return $null }
        $txt = try { [IO.File]::ReadAllText($full) } catch { return $null }
        $m = [regex]::Match($txt, '(?im)^\s*URL\s*=\s*(.+?)\s*$')
        if (-not $m.Success) { return $null }
        $u = $m.Groups[1].Value.Trim().Trim('"').Trim("'")
        if ($u -match '(?i)^(https?|ftp|javascript|data|mailto):' -or $u -match '^\\\\' -or $u -match '[`$;&<>|]') { return $null }
        if ($u -match '(?i)^file:///(?:localhost/)?([A-Za-z]:/.+)$') {
            $u = [Uri]::UnescapeDataString(($Matches[1] -replace '/', '\'))
        } elseif ($u -notmatch '^[A-Za-z]:\\') {
            return $null
        }
        $u = ($u -split '[#?]', 2)[0]
        if ($u -notmatch '(?i)\.(html?|txt|md|markdown|text)$') { return $null }
        return Resolve-LocalReadmeTarget -CandidatePath $u -AllowShortcut $false
    }

    if ($ext -eq '.lnk') {
        if (-not $AllowShortcut) { return $null }
        $sh = $null
        try {
            $sh = New-Object -ComObject WScript.Shell
            $sc = $sh.CreateShortcut($full)
            if ($sc.Arguments -and $sc.Arguments.Trim()) { return $null }
            $tp = [string]$sc.TargetPath
            if ($tp -notmatch '^[A-Za-z]:\\.*\.(html?|txt|md|markdown|text)$') { return $null }
            return Resolve-LocalReadmeTarget -CandidatePath $tp -AllowShortcut $false
        } catch {
            return $null
        } finally {
            if ($sh) { try { [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($sh) } catch {} }
        }
    }

    if ($fi.Length -gt 2097152) { return $null }
    if ($ext -notin '.html', '.htm', '.txt', '.md', '.markdown', '.text') { return $null }
    return $full
}

function Find-CyberPatriotReadme {
    param([string]$ExplicitPath, [bool]$Skip)
    $notes = New-Object System.Collections.Generic.List[string]
    if ($Skip) {
        return [pscustomobject]@{ Status = 'README_SKIPPED'; Path = $null; Candidates = @(); Notes = @('README discovery disabled via -NoReadme.') }
    }
    if ($ExplicitPath) {
        $resolved = Resolve-LocalReadmeTarget -CandidatePath $ExplicitPath -AllowShortcut $true
        if (-not $resolved) {
            return [pscustomobject]@{ Status = 'README_ERROR'; Path = $null; Candidates = @($ExplicitPath); Notes = @("Explicit README rejected (missing, symlink, remote/UNC, unsupported extension, or >2 MiB): $ExplicitPath") }
        }
        return [pscustomobject]@{ Status = 'README_FOUND'; Path = $resolved; Candidates = @($resolved); Notes = @() }
    }

    $dirs = New-Object System.Collections.Generic.List[string]
    foreach ($d in @(
        $(if ($env:USERPROFILE) { Join-Path $env:USERPROFILE 'Desktop' }),
        $(if ($env:USERPROFILE) { Join-Path $env:USERPROFILE 'Documents' }),
        [Environment]::GetFolderPath('Desktop'),
        $(if ($env:PUBLIC) { Join-Path $env:PUBLIC 'Desktop' }),
        'C:\CyberPatriot', 'C:\aeacus', 'C:\Scoring', 'C:\CCS',
        $(if ($env:ProgramData) { Join-Path $env:ProgramData 'CyberPatriot' })
    )) {
        if ($d -and (Test-Path -LiteralPath $d -PathType Container)) { [void]$dirs.Add($d) }
    }
    if (Test-Path -LiteralPath 'C:\Users' -PathType Container) {
        foreach ($ud in Get-ChildItem -LiteralPath 'C:\Users' -Directory -ErrorAction SilentlyContinue) {
            foreach ($sub in 'Desktop', 'Documents') {
                $sp = Join-Path $ud.FullName $sub
                if (Test-Path -LiteralPath $sp -PathType Container) { [void]$dirs.Add($sp) }
            }
        }
    }

    $seenPaths = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $resolvedByHash = @{}
    $candList = New-Object System.Collections.Generic.List[string]
    $rawCount = 0
    foreach ($dir in ($dirs | Select-Object -Unique)) {
        if ($rawCount -ge 64) { break }
        if (-not (Test-NoReparseChain -FullPath $dir)) { continue }
        foreach ($f in Get-ChildItem -LiteralPath $dir -File -Force -ErrorAction SilentlyContinue) {
            if ($rawCount -ge 64) { break }
            if ($f.Name -notmatch '(?i)(^readme|\bread[\s_-]?me\b|cyberpatriot|scenario).*\.(html?|txt|md|markdown|text|url|lnk)$') { continue }
            $rawCount++
            $res = Resolve-LocalReadmeTarget -CandidatePath $f.FullName -AllowShortcut $true
            if (-not $res) {
                [void]$notes.Add("Skipped candidate (remote/symlink/oversized/unsupported): $($f.FullName)")
                continue
            }
            if ($seenPaths.Add($res)) {
                [void]$candList.Add($res)
                $h = Get-FileSha256 $res
                if ($h -and -not $resolvedByHash.ContainsKey($h)) {
                    $resolvedByHash[$h] = $res
                }
            }
        }
    }

    if ($resolvedByHash.Count -eq 0) {
        return [pscustomobject]@{ Status = 'README_MISSING'; Path = $null; Candidates = @(); Notes = @($notes) }
    }
    if ($resolvedByHash.Count -gt 1) {
        [void]$notes.Add("Multiple distinct local README files found ($($resolvedByHash.Count)); pass -ReadmePath to select one.")
        return [pscustomobject]@{ Status = 'README_CONFLICT'; Path = $null; Candidates = @($resolvedByHash.Values | Sort-Object); Notes = @($notes) }
    }
    $winner = @($resolvedByHash.Values)[0]
    return [pscustomobject]@{ Status = 'README_FOUND'; Path = $winner; Candidates = @($candList); Notes = @($notes) }
}

function Convert-ReadmeBytesToText {
    param([byte[]]$Bytes)
    if (-not $Bytes -or $Bytes.Length -eq 0) { return $null }
    if ($Bytes.Length -ge 2 -and $Bytes[0] -eq 0xFF -and $Bytes[1] -eq 0xFE) {
        $s = [Text.Encoding]::Unicode.GetString($Bytes, 2, $Bytes.Length - 2)
    } elseif ($Bytes.Length -ge 2 -and $Bytes[0] -eq 0xFE -and $Bytes[1] -eq 0xFF) {
        $s = [Text.Encoding]::BigEndianUnicode.GetString($Bytes, 2, $Bytes.Length - 2)
    } elseif ($Bytes.Length -ge 3 -and $Bytes[0] -eq 0xEF -and $Bytes[1] -eq 0xBB -and $Bytes[2] -eq 0xBF) {
        $s = [Text.Encoding]::UTF8.GetString($Bytes, 3, $Bytes.Length - 3)
    } else {
        $strictUtf8 = New-Object System.Text.UTF8Encoding($false, $true)
        $s = try { $strictUtf8.GetString($Bytes) } catch { [Text.Encoding]::GetEncoding(1252).GetString($Bytes) }
    }
    if ($s.IndexOf([char]0) -ge 0) { return $null }
    return $s
}

function Test-ValidReadmeAccountToken {
    param([string]$Token, [string[]]$ReservedWords)
    if (-not $Token) { return $false }
    if ($Token -match '\s' -or $Token -match '["/\[\]:;|=,+*?<>]') { return $false }
    $bsCount = ([regex]::Matches($Token, '\\')).Count
    $atCount = ([regex]::Matches($Token, '@')).Count
    if (($bsCount -gt 0 -and $atCount -gt 0) -or $bsCount -gt 1 -or $atCount -gt 1) { return $false }
    if ($bsCount -eq 1) {
        $parts = $Token.Split('\')
        $qual  = $parts[0]
        $acct  = $parts[1]
        if ($qual -notmatch '^(\.|[\p{L}\p{Nd}][\p{L}\p{M}\p{Nd}._\-]{0,62})$') { return $false }
        if ($acct -notmatch '^[\p{L}\p{Nd}][\p{L}\p{M}\p{Nd}._\-]{0,63}$') { return $false }
        if ($ReservedWords -contains $acct.ToLower()) { return $false }
        return $true
    }
    if ($atCount -eq 1) {
        $parts = $Token.Split('@')
        $acct  = $parts[0]
        $dom   = $parts[1]
        if ($acct -notmatch '^[\p{L}\p{Nd}][\p{L}\p{M}\p{Nd}._\-]{0,63}$') { return $false }
        if ($dom -notmatch '^[\p{L}\p{Nd}][\p{L}\p{M}\p{Nd}.\-]{0,252}\.[\p{L}]{2,63}$') { return $false }
        if ($ReservedWords -contains $acct.ToLower()) { return $false }
        return $true
    }
    if ($Token -notmatch '^[\p{L}\p{Nd}][\p{L}\p{M}\p{Nd}._\-]{0,63}$') { return $false }
    if ($ReservedWords -contains $Token.ToLower()) { return $false }
    return $true
}

function Read-CyberPatriotReadme {
    param([string]$ExplicitPath, [bool]$Skip)
    $found = Find-CyberPatriotReadme -ExplicitPath $ExplicitPath -Skip $Skip
    $baseOut = [ordered]@{
        Status                = $found.Status
        Path                  = $found.Path
        Candidates            = @($found.Candidates)
        AuthorizedAdmins      = @()
        AuthorizedUsers       = @()
        AdminsKnown           = $false
        UsersKnown            = $false
        CriticalServices      = @()
        ServiceNames          = @()
        ConflictedServices    = @()
        FirewallKeywords      = @()
        PasswordLinesRedacted = 0
        Notes                 = @($found.Notes)
    }
    if ($found.Status -ne 'README_FOUND') {
        return [pscustomobject]$baseOut
    }

    $bytes = try { [IO.File]::ReadAllBytes($found.Path) } catch { $null }
    if (-not $bytes -or $bytes.Length -gt 2097152) {
        $baseOut.Status = 'README_ERROR'
        $baseOut.Notes  = @($baseOut.Notes) + @('Failed to read README bytes or file exceeded 2 MiB.')
        return [pscustomobject]$baseOut
    }
    $text = Convert-ReadmeBytesToText -Bytes $bytes
    if ($null -eq $text) {
        $baseOut.Status = 'README_ERROR'
        $baseOut.Notes  = @($baseOut.Notes) + @('README appears binary or contains NUL bytes.')
        return [pscustomobject]$baseOut
    }

    $ext = [IO.Path]::GetExtension($found.Path).ToLower()
    $isHtml = ($ext -in '.htm', '.html') -or ($text -match '(?is)<(html|body|div|pre|table|h[1-6]|ul)\b')
    if ($isHtml) {
        $text = [regex]::Replace($text, '(?s)<!--.*?-->', '')
        $text = [regex]::Replace($text, '(?is)<(script|style|head|noscript|svg|template)\b[^>]*>.*?</\1\s*>', '')
        $text = [regex]::Replace($text, '(?is)<h[1-6]\b[^>]*>', "`n##HDR## ")
        $text = [regex]::Replace($text, '(?is)</(pre|ul|ol|table)\s*>', "`n##ENDLIST##`n")
        $text = [regex]::Replace($text, '(?is)</h[1-6]\s*>|<br\s*/?>|</?(p|div|li|ul|ol|pre|tr|table|hr|section|article|dt|dd)\b[^>]*>', "`n")
        $text = [regex]::Replace($text, '(?is)</(td|th)\s*>', ' | ')
        $text = [regex]::Replace($text, '<[^>]+>', '')
        $text = $text -replace '(?i)&nbsp;|&#160;|&#x0*a0;', ' '
        $text = $text -replace '(?i)&bull;|&#8226;', ' '
        $text = $text -replace '(?i)&#58;|&colon;', ':'
        $text = $text -replace '(?i)&ndash;|&mdash;', '-'
        $text = $text -replace '(?i)&quot;', '"'
        $text = $text -replace '(?i)&#39;|&apos;', "'"
        $text = $text -replace '(?i)&lt;', '<'
        $text = $text -replace '(?i)&gt;', '>'
        $text = $text -replace '(?i)&amp;', '&'
    }

    $admins            = New-Object System.Collections.Generic.List[string]
    $users             = New-Object System.Collections.Generic.List[string]
    $critLabels        = New-Object System.Collections.Generic.List[string]
    $svcNames          = New-Object System.Collections.Generic.List[string]
    $negatedSvcNames   = New-Object System.Collections.Generic.List[string]
    $fwKeys            = New-Object System.Collections.Generic.List[string]
    $notes             = New-Object System.Collections.Generic.List[string]
    foreach ($n0 in $found.Notes) { [void]$notes.Add($n0) }

    $seenSec           = @{ admins = 0; users = 0; services = 0 }
    $emptySec          = @{ admins = $false; users = $false; services = $false }
    $sectionIncomplete = @{ admins = $false; users = $false }
    $reserved          = @('password', 'passwords', 'pwd', 'pass', 'passwd', 'username', 'login', 'here', 'and', 'other', 'none', 'readme', 'important', 'instructions', 'services', 'requirements', 'questions', 'unauthorized', 'forensics', 'continued', 'critical', 'authorized', 'security', 'copyright', 'administrators', 'administrator', 'admins', 'admin', 'users', 'user', 'accounts', 'account', 'standard', 'regular')
    $section           = ''
    $pwNext            = $false
    $inParenNote       = $false
    $pwRedacted        = 0
    $ambiguous         = $false
    $partial           = $false

    $credLeadRx   = '^(?i)(pass(word|phrase|wd)?|pwd|credentials?|current\s+password|default\s+password|secret|(?:api|access|private|auth)[\s_-]?key|(?:auth|bearer|api|access)[\s_-]?token|token)\s*[:=\|]'
    $credInlineRx = '(?i)[\s,\-\(\[]*(\b(pass(word|phrase|wd)?|pwd|credentials?|current\s+password|default\s+password|secret|(?:api|access|private|auth)[\s_-]?key|(?:auth|bearer|api|access)[\s_-]?token|token)\s*[:=\|]|--?(pass(word|phrase|wd)?|pwd|secret|token|api-?key)\b)'
    $proseCueRx   = '(?i)(\b(must|should|shall|needs?\s+to|has\s+to|have\s+to|required\s+to|be\s+sure\s+to|make\s+sure|ensure)\b.*\b(keep|remain|stay|leave|maintain|preserve|allow|enable|run|running|active|online|available|accessible|operational|working|up|open|function|serv|host)\w*\b|\b(keep|leave|maintain|ensure)\b.*\b(running|enabled|active|online|available|accessible|operational|open|up)\b|\b(is|are|remains?|stays?)\b.*\b(critical|required|essential|needed|necessary|mandatory|vital)\b|\b(relies\s+on|rely\s+on|depends?\s+on|requires?)\b|\b(this|the)\s+(server|machine|system|host|dc|observatory|company|organization|department|team)\s+(acts\s+as|functions\s+as|serves\s+as|operates\s+as|hosts|provides)\b)'

    $StripInlineCreds = {
        param([string]$InputLine)
        if (-not $InputLine) { return [pscustomobject]@{ Text = ''; HadCred = $false; Trailing = $false } }
        $m = [regex]::Match($InputLine, $credInlineRx)
        if (-not $m.Success) { return [pscustomobject]@{ Text = $InputLine.Trim(); HadCred = $false; Trailing = $false } }
        $prefix = $InputLine.Substring(0, $m.Index).Trim()
        $trail  = ($InputLine -match '[:=]\s*$')
        return [pscustomobject]@{ Text = $prefix; HadCred = $true; Trailing = $trail }
    }

    $AddMappedService = {
        param($Mapped)
        if (-not $Mapped) { return }
        if ($critLabels -notcontains $Mapped.Label) { [void]$critLabels.Add($Mapped.Label) }
        foreach ($sn in $Mapped.Services) { if ($svcNames -notcontains $sn) { [void]$svcNames.Add($sn) } }
        foreach ($fk in $Mapped.FirewallKeys) { if ($fwKeys -notcontains $fk) { [void]$fwKeys.Add($fk) } }
    }

    $ScanProseForServices = {
        param([string]$ProseLine)
        if (-not $ProseLine) { return }
        $sc = & $StripInlineCreds $ProseLine
        if ($sc.HadCred) {
            $script:prosePwHit++
            $pwRedacted++
            if ($sc.Trailing) { $pwNext = $true }
        }
        $clean = $sc.Text
        if (-not $clean -or $clean -match '(?i)\bpassword\b') { return }
        foreach ($clRaw in [regex]::Split($clean, '(?<=[.!?])\s+|;|(?i),\s*(?=(but|however|whereas|while|although|except)\b)|\b(but|however|whereas)\s+')) {
            $cl = $clRaw.Trim()
            if (-not $cl -or $cl -match '^(?i)(but|however|whereas|while|although|except)$') { continue }
            if (Test-ReadmeServiceNegation -Text $cl) {
                foreach ($nm in @(Get-Server2022ServiceMatches -Text $cl -ProseMode $true)) {
                    foreach ($nsn in $nm.Services) { if ($negatedSvcNames -notcontains $nsn) { [void]$negatedSvcNames.Add($nsn) } }
                }
            } elseif ((Test-ReadmeServiceKeepAlive -Text $cl) -or ($cl -match $proseCueRx)) {
                foreach ($pm in @(Get-Server2022ServiceMatches -Text $cl -ProseMode $true)) {
                    & $AddMappedService $pm
                }
            }
        }
    }
    $script:prosePwHit = 0

    $GetHeadingKind = {
        param([string]$RawKey)
        $k = ($RawKey.Trim().ToLower() -replace '\s+', ' ')
        if ($k -match '^\[(.+)\]$') { $k = $Matches[1].Trim() }
        $k = $k -replace '\s*\((only|required|including admins|non-admins|\d+)\)$', ''
        $k = $k -replace '^list of ', ''
        $k = $k -replace '\s+(are|include|are as follows|that must remain running|that must be running)$', ''
        if ($k -match '^((authorized|authorised|approved|allowed|local)\s+)?(system\s+|local\s+|domain\s+)?(administrators?|admins?)(\s+(accounts?|users?))?$') { return 'admins' }
        if ($k -match '^((authorized|authorised|approved|allowed)\s+)?(local\s+|regular\s+|standard\s+|domain\s+|non-admin(istrator)?\s+)?(users?|user\s+accounts?|accounts?)$' -or $k -match '^(users?|regular\s+users?|standard\s+users?)$') { return 'users' }
        if ($k -match '^((business[\s-])?critical|required|essential|mission[\s-]critical)\s+(network\s+|system\s+)?services?(\s+and\s+applications)?$' -or $k -match '^the following services (are|are considered) (critical|required)$') { return 'services' }
        return ''
    }

    foreach ($rawLine in ($text -split "`r?`n")) {
        $line = ($rawLine -replace '[\u00A0\u2022\u00B7]', ' ') -replace '\*\*|`', ''
        $line = $line.Trim()
        if (-not $line) { continue }
        if ($line -eq '##ENDLIST##') {
            $hasItems = ($section -eq 'admins' -and ($admins.Count -gt 0 -or $emptySec.admins)) -or
                        ($section -eq 'users' -and ($users.Count -gt 0 -or $emptySec.users)) -or
                        ($section -eq 'services' -and ($svcNames.Count -gt 0 -or $negatedSvcNames.Count -gt 0 -or $emptySec.services))
            if ($hasItems) { $section = ''; $inParenNote = $false }
            continue
        }
        $isHdr = $false
        if ($line -match '^##HDR##\s*(.*)$') { $isHdr = $true; $line = $Matches[1].Trim() }
        elseif ($line -match '^#{1,6}\s+(.*)$') { $isHdr = $true; $line = $Matches[1].Trim() }
        $line = $line -replace '^([-*+>]|\d+[.)])\s+', ''
        $line = $line.Trim().Trim('|').Trim()
        if (-not $line -or $line -match '^[-: |]+$') { continue }

        $cutMatch = [regex]::Match($line, '[:|]|\s+-\s+')
        $headKey  = if ($cutMatch.Success) { $line.Substring(0, $cutMatch.Index).Trim() } else { $line }
        $headKind = & $GetHeadingKind $headKey
        if (-not $headKind -and $line -match '(?i)^authorized\s+admin') {
            $section = ''; $pwNext = $false; $inParenNote = $false; continue
        }
        if ($headKind) {
            $hasExisting = ($seenSec[$headKind] -gt 0) -and (
                ($headKind -eq 'admins' -and ($admins.Count -gt 0 -or $emptySec.admins)) -or
                ($headKind -eq 'users'  -and ($users.Count  -gt 0 -or $emptySec.users))
            )
            if ($hasExisting) {
                $ambiguous = $true
                [void]$notes.Add("Duplicate '$headKind' section detected; failing closed on account parsing.")
            }
            $seenSec[$headKind]++
            $section     = $headKind
            $pwNext      = $false
            $inParenNote = $false
            if (-not $cutMatch.Success) { continue }
            $line = $line.Substring($cutMatch.Index + $cutMatch.Length).Trim()
            if (-not $line) { continue }
            if ($cutMatch.Value -eq '|' -and $line -match '^(?i)(password|passwords|pwd|role|roles|group|groups|notes?|description|access|privilege|privileges|type|department|status)(\s*\|.*)?$') { continue }
        } elseif ($isHdr) {
            $section = ''; $pwNext = $false; $inParenNote = $false; continue
        }

        if ($inParenNote) {
            if ($line -match '\)') { $inParenNote = $false }
            continue
        }
        if ($pwNext) { $pwNext = $false; continue }

        $low = $line.ToLower()
        if ($low -match $credLeadRx) {
            $pwRedacted++
            if ($low -match '[:=]\s*$') { $pwNext = $true }
            continue
        }
        if (-not $section) {
            & $ScanProseForServices $line
            continue
        }
        if ($low -match '^(note[s]?|important|warning|scenario|instructions?|forensics?|resources?|policies|security policy|prohibited|unauthorized|documentation|additional|software|background|scoring|copyright|disclaimer|reminder|operating system|password policy|user management|please|do not|you (are|may|must)|the (following|only|company|system)|this (is|image|system))([\s:.-]|$)') {
            $section = ''
            & $ScanProseForServices $line
            continue
        }
        if ($low -match '^(none|none required|no services|no critical services|n/a|\(none\))\.?$') {
            $emptySec[$section] = $true; continue
        }

        if ($section -in 'admins', 'users') {
            if ($low -match '^(user\s*name|login|account|name)\s*(\||$)') { continue }
            $val = ($line -split '\|', 2)[0].Trim()
            $val = $val -replace '(?i)\(\s*you\s*\)', ''
            $cRes = & $StripInlineCreds $val
            if ($cRes.HadCred) {
                $pwRedacted++
                if ($cRes.Trailing) { $pwNext = $true }
                $val = $cRes.Text
            }
            $val = $val.Trim()
            if (-not $val) { continue }
            if ($val -match '^[\(\[]') {
                if ($val.StartsWith('(') -and $val -notmatch '\)') { $inParenNote = $true }
                continue
            }
            $val = [regex]::Replace($val, '\([^()]*\)|\[[^\]]*\]', '')
            if ($val -match '\(') {
                $inParenNote = $true
                $val = ($val -split '\(', 2)[0].Trim()
            }
            if ($val -match '\[') {
                $val = ($val -split '\[', 2)[0].Trim()
            }
            $val = [regex]::Replace($val, ',\s*and\s+|;\s*|\s+and\s+', ',', [Text.RegularExpressions.RegexOptions]::IgnoreCase)
            $val = $val.Trim()
            if (-not $val) { continue }
            foreach ($tokRaw in ($val -split '[,;]')) {
                $tok = $tokRaw.Trim()
                if (-not $tok) { continue }
                if ($tok -match '(?i)\bpassword\b') {
                    $pwRedacted++
                    $partial = $true
                    [void]$notes.Add("Redacted credential-bearing entry in '$section' section.")
                    continue
                }
                if ($tok -match '^(\.{2,}|(?i:tbd|todo|unknown|incomplete|etc\.?|pending))$') {
                    $sectionIncomplete[$section] = $true
                    $partial = $true
                    [void]$notes.Add("Incomplete '$section' list marker detected; treating allowlist as unknown.")
                    continue
                }
                if (Test-ValidReadmeAccountToken -Token $tok -ReservedWords $reserved) {
                    if ($section -eq 'admins') {
                        if (-not @($admins | Where-Object { $_ -ieq $tok }).Count) { [void]$admins.Add($tok) }
                    } else {
                        if (-not @($users | Where-Object { $_ -ieq $tok }).Count) { [void]$users.Add($tok) }
                    }
                } else {
                    $ambiguous = $true
                    [void]$notes.Add("Ambiguous account entry in '$section' section (content redacted).")
                    $section = ''
                    break
                }
            }
        } elseif ($section -eq 'services') {
            if ($low -match '^(service|name|role|port)\s*(\||$)') { continue }
            $svcRaw   = ($line -split '\|', 2)[0].Trim()
            $lineCred = & $StripInlineCreds $svcRaw
            $hadPwWord = ($svcRaw -match '(?i)\bpassword\b')
            if ($lineCred.HadCred -or $hadPwWord) {
                $pwRedacted++
                if ($lineCred.Trailing) { $pwNext = $true }
            }
            $svcLine = $lineCred.Text.Trim().TrimEnd('.')
            if (-not $svcLine -or ($hadPwWord -and -not $lineCred.HadCred)) {
                $partial = $true
                [void]$notes.Add('Redacted credential-bearing entry in critical services section.')
                continue
            }
            $svcLine = [regex]::Replace($svcLine, ',\s*and\s+|\s+and\s+', ',', [Text.RegularExpressions.RegexOptions]::IgnoreCase)
            foreach ($spRaw in ($svcLine -split '[,;]')) {
                $sp = $spRaw.Trim()
                if (-not $sp) { continue }
                if (Test-ReadmeServiceNegation -Text $sp) {
                    $negMatches = @(Get-Server2022ServiceMatches -Text $sp -ProseMode $false)
                    if ($negMatches.Count -gt 0) {
                        foreach ($nm in $negMatches) {
                            foreach ($nsn in $nm.Services) { if ($negatedSvcNames -notcontains $nsn) { [void]$negatedSvcNames.Add($nsn) } }
                        }
                        [void]$notes.Add("Excluded non-required/negated service: $((($negMatches | ForEach-Object { $_.Services }) | Select-Object -Unique) -join ', ')")
                        continue
                    }
                }
                $mappedList = @(Get-Server2022ServiceMatches -Text $sp -ProseMode $false)
                if ($mappedList.Count -gt 0) {
                    foreach ($mp in $mappedList) { & $AddMappedService $mp }
                } elseif (($sp -split '\s+').Count -ge 5 -or $sp -match '[.!?]$') {
                    & $ScanProseForServices $sp
                    if ($lineCred.HadCred) {
                        $partial = $true
                        [void]$notes.Add('Redacted credential-bearing entry in critical services section.')
                    }
                } else {
                    $partial = $true
                    if ($lineCred.HadCred) {
                        [void]$notes.Add('Redacted credential-bearing entry in critical services section.')
                    } else {
                        [void]$notes.Add('Unmapped critical service entry encountered (verify README manually).')
                    }
                }
            }
        }
    }

    if (-not $ambiguous) {
        $overlap = @($admins | Where-Object { $aName = $_; @($users | Where-Object { $_ -ieq $aName }).Count -gt 0 })
        if ($overlap.Count -gt 0) {
            $ambiguous = $true
            [void]$notes.Add("Account(s) listed in both admins and users sections: $($overlap -join ', ').")
        }
    }

    $svcConflicts = @($svcNames | Where-Object { $s0 = $_; @($negatedSvcNames | Where-Object { $_ -ieq $s0 }).Count -gt 0 })
    if ($svcConflicts.Count -gt 0) {
        $conflictSet = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        foreach ($sc in $svcConflicts) { [void]$conflictSet.Add($sc) }
        $keepSvc  = New-Object System.Collections.Generic.List[string]
        $keepLbl  = New-Object System.Collections.Generic.List[string]
        $keepFw   = New-Object System.Collections.Generic.List[string]
        foreach ($lbl in @($critLabels)) {
            $probe = @(Get-Server2022ServiceMatches -Text $lbl -ProseMode $false)
            $dropLbl = ($probe.Count -gt 0 -and @($probe[0].Services | Where-Object { $conflictSet.Contains($_) }).Count -gt 0)
            if (-not $dropLbl) {
                [void]$keepLbl.Add($lbl)
                if ($probe.Count -gt 0) {
                    foreach ($ks in $probe[0].Services) { if ($keepSvc -notcontains $ks) { [void]$keepSvc.Add($ks) } }
                    foreach ($kf in $probe[0].FirewallKeys) { if ($keepFw -notcontains $kf) { [void]$keepFw.Add($kf) } }
                }
            }
        }
        $svcNames   = $keepSvc
        $critLabels = $keepLbl
        $fwKeys     = $keepFw
        $baseOut.Status = 'README_CONFLICT'
        $baseOut.AuthorizedAdmins   = @()
        $baseOut.AuthorizedUsers    = @()
        $baseOut.AdminsKnown        = $false
        $baseOut.UsersKnown         = $false
        $baseOut.ConflictedServices = @($svcConflicts | Select-Object -Unique)
        [void]$notes.Add("Conflicting README directives for service(s): $($baseOut.ConflictedServices -join ', ') (both required and negated).")
    } elseif ($ambiguous) {
        $baseOut.Status = 'README_AMBIGUOUS'
        $baseOut.AuthorizedAdmins = @()
        $baseOut.AuthorizedUsers  = @()
        $baseOut.AdminsKnown      = $false
        $baseOut.UsersKnown       = $false
    } else {
        $adminsKnown = ($seenSec.admins -eq 1) -and (-not $sectionIncomplete.admins) -and ($admins.Count -gt 0 -or $emptySec.admins)
        $usersKnown  = ($seenSec.users -eq 1)  -and (-not $sectionIncomplete.users)  -and ($users.Count -gt 0  -or $emptySec.users)
        if (-not $adminsKnown) {
            $partial = $true
            [void]$notes.Add('Authorized Administrators section is absent or incomplete; administrator allowlist treated as unknown.')
        }
        if (-not $usersKnown) {
            $partial = $true
            [void]$notes.Add('Authorized Users section is absent or incomplete; standard user allowlist treated as unknown.')
        }
        $hasAnySection = ($seenSec.admins -gt 0 -or $seenSec.users -gt 0 -or $seenSec.services -gt 0 -or $svcNames.Count -gt 0)
        $baseOut.Status = if (-not $hasAnySection -or $partial) { 'README_PARTIAL' } else { 'README_OK' }
        $baseOut.AuthorizedAdmins = @($admins)
        $baseOut.AuthorizedUsers  = @($users)
        $baseOut.AdminsKnown      = [bool]$adminsKnown
        $baseOut.UsersKnown       = [bool]$usersKnown
    }
    $baseOut.CriticalServices      = @($critLabels)
    $baseOut.ServiceNames          = @($svcNames)
    $baseOut.FirewallKeywords      = @($fwKeys)
    $baseOut.PasswordLinesRedacted = $pwRedacted
    $baseOut.Notes                 = @($notes)
    return [pscustomobject]$baseOut
}

function Compare-Server2022ReadmeState {
    param($ReadmeObj, [scriptblock]$CheckFn)
    if (-not $ReadmeObj) { return }
    $st = [string]$ReadmeObj.Status
    switch ($st) {
        'README_OK'        { & $CheckFn 'CyberPatriot README parsed' $true "$($ReadmeObj.Path) (admins=$($ReadmeObj.AuthorizedAdmins.Count), users=$($ReadmeObj.AuthorizedUsers.Count), services=$($ReadmeObj.ServiceNames.Count), pwRedacted=$($ReadmeObj.PasswordLinesRedacted))" }
        'README_PARTIAL'   { & $CheckFn 'CyberPatriot README parsed (partial)' $false "$($ReadmeObj.Path) - $($ReadmeObj.Notes -join '; ')" $true }
        'README_MISSING'   { & $CheckFn 'CyberPatriot README discovery' $false 'No local README found (use -ReadmePath <file> or -NoReadme)' $true; return }
        'README_SKIPPED'   { & $CheckFn 'CyberPatriot README discovery' $true 'Skipped via -NoReadme' ; return }
        'README_CONFLICT'  { & $CheckFn 'CyberPatriot README conflict' $false "$($ReadmeObj.Notes -join '; ')" $true; return }
        'README_AMBIGUOUS' { & $CheckFn 'CyberPatriot README ambiguous (fail closed)' $false "$($ReadmeObj.Notes -join '; ')" $true; return }
        default            { & $CheckFn 'CyberPatriot README error' $false "$($ReadmeObj.Notes -join '; ')" $true; return }
    }

    foreach ($sn in @($ReadmeObj.ServiceNames)) {
        $svc = Get-Service -Name $sn -ErrorAction SilentlyContinue
        if (-not $svc) {
            & $CheckFn "README critical service '$sn'" $false 'Not installed on this host' $true
        } else {
            & $CheckFn "README critical service '$sn'" ($svc.Status -eq 'Running' -and $svc.StartType -ne 'Disabled') "Status=$($svc.Status), StartType=$($svc.StartType)"
        }
    }

    $adminsKnown = if ($ReadmeObj.PSObject.Properties['AdminsKnown']) { [bool]$ReadmeObj.AdminsKnown } else { $st -eq 'README_OK' }
    $usersKnown  = if ($ReadmeObj.PSObject.Properties['UsersKnown'])  { [bool]$ReadmeObj.UsersKnown }  else { $st -eq 'README_OK' }
    if (-not $adminsKnown -and -not $usersKnown) {
        & $CheckFn 'README unauthorized users check' $false 'Skipped (Authorized Admins and Users lists absent or incomplete - unknown allowlist)' $true
        return
    }

    $splitPrincipal = {
        param([string]$Id)
        if ($Id -match '^([^\\@]+)\\([^\\@]+)$') {
            return [pscustomobject]@{ Raw = $Id; Qualifier = $Matches[1]; Account = $Matches[2]; Kind = 'DomainSlash' }
        }
        if ($Id -match '^([^\\@]+)@([^\\@]+)$') {
            return [pscustomobject]@{ Raw = $Id; Qualifier = $Matches[2]; Account = $Matches[1]; Kind = 'Upn' }
        }
        return [pscustomobject]@{ Raw = $Id; Qualifier = ''; Account = $Id; Kind = 'Unqualified' }
    }

    $dcMode   = [bool](Get-Variable -Name isDC -ValueOnly -ErrorAction SilentlyContinue)
    $compName = [string]$env:COMPUTERNAME
    $allAdmins = @($ReadmeObj.AuthorizedAdmins)
    $allUsers  = @($ReadmeObj.AuthorizedUsers)
    $allAuth   = @($allAdmins) + @($allUsers)
    $readmeExemptRx = '^(?i)(magistrate|aeacus|cyberpatriot|ccsclient|krbtgt)$'
    $GetRenameHints = {
        param([string[]]$UnauthList, [string[]]$MissingList)
        $hints = New-Object System.Collections.Generic.List[string]
        foreach ($u in @($UnauthList)) {
            $uParts = @($u.ToLower() -split '[._\- ]' | Where-Object { $_.Length -ge 4 })
            if (-not $uParts.Count) { continue }
            foreach ($m in @($MissingList)) {
                $mParts = @($m.ToLower() -split '[._\- ]' | Where-Object { $_.Length -ge 4 })
                if (@($uParts | Where-Object { $mParts -contains $_ }).Count -gt 0) {
                    [void]$hints.Add("$m <-> $u")
                }
            }
        }
        return @($hints | Select-Object -Unique)
    }

    $unauth  = @()
    $missing = @()
    try {
        if ($dcMode) {
            Import-Module ActiveDirectory -ErrorAction Stop
            $adDom   = Get-ADDomain -ErrorAction Stop
            $domSid  = $adDom.DomainSID.Value
            $domNb   = [string]$adDom.NetBIOSName
            $domDns  = [string]$adDom.DNSRoot
            $isDomPrincipal = {
                param($p)
                return ($p.Kind -eq 'Unqualified') -or
                       ($p.Kind -eq 'DomainSlash' -and ($p.Qualifier -ieq $domNb -or $p.Qualifier -ieq $domDns)) -or
                       ($p.Kind -eq 'Upn' -and $p.Qualifier -ieq $domDns)
            }
            $domAuthSet  = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
            $domAdminSet = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
            $foreignAuth = New-Object System.Collections.Generic.List[string]
            foreach ($entry in $allAdmins) {
                $p = & $splitPrincipal ([string]$entry)
                if (& $isDomPrincipal $p) { [void]$domAuthSet.Add($p.Account); [void]$domAdminSet.Add($p.Account) } else { [void]$foreignAuth.Add($p.Raw) }
            }
            foreach ($entry in $allUsers) {
                $p = & $splitPrincipal ([string]$entry)
                if (& $isDomPrincipal $p) { [void]$domAuthSet.Add($p.Account) } else { [void]$foreignAuth.Add($p.Raw) }
            }

            $daMembers = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
            foreach ($gid in @("$domSid-512", "$domSid-519", "$domSid-518", 'S-1-5-32-544')) {
                try { foreach ($m in (Get-ADGroupMember -Identity $gid -Recursive -ErrorAction SilentlyContinue)) { if ($m.objectClass -eq 'user') { [void]$daMembers.Add($m.SamAccountName) } } } catch {}
            }
            $liveAccts = @(Get-ADUser -Filter * -Properties Enabled, SID, ObjectClass | Where-Object {
                $sidVal = if ($_.PSObject.Properties['SID'] -and $_.SID) { [string]$_.SID.Value } else { '' }
                $ocVal  = if ($_.PSObject.Properties['ObjectClass']) { [string]$_.ObjectClass } else { '' }
                $sidVal -notmatch '-(500|501|502|503|504)$' -and $_.SamAccountName -notlike '*$' -and $ocVal -notmatch 'ManagedServiceAccount' -and $_.SamAccountName -notmatch $readmeExemptRx
            })
            if ($adminsKnown -and $usersKnown) {
                $unauth  = @($liveAccts | Where-Object { $_.Enabled -and -not $domAuthSet.Contains($_.SamAccountName) } | ForEach-Object { $_.SamAccountName })
                $missing = @($domAuthSet | Where-Object { $n = $_; -not @($liveAccts | Where-Object { $_.SamAccountName -ieq $n -and $_.Enabled }).Count })
                $renames = @(& $GetRenameHints $unauth $missing)
                $renNote = if ($renames.Count) { " [Possible rename - verify manually: $($renames -join '; ')]" } else { '' }
                & $CheckFn 'README AD unauthorized enabled users' ($unauth.Count -eq 0) ($(if ($unauth.Count) { "Report-only: $($unauth -join ', ')$renNote" } else { 'None' }))
                & $CheckFn 'README AD missing/disabled authorized' ($missing.Count -eq 0) ($(if ($missing.Count) { "Review: $($missing -join ', ')$renNote" } else { 'All enabled' })) $true
            } else {
                & $CheckFn 'README AD unauthorized enabled users' $false 'Skipped (Authorized Users/Admins list incomplete or unknown)' $true
            }
            if ($adminsKnown) {
                $badAdmins = @($daMembers | Where-Object { $_ -ne 'Administrator' -and $_ -notmatch $readmeExemptRx -and -not $domAdminSet.Contains($_) })
                & $CheckFn 'README AD unexpected privileged accounts' ($badAdmins.Count -eq 0) ($(if ($badAdmins.Count) { "Report-only: $($badAdmins -join ', ')" } else { 'None' }))
            } else {
                & $CheckFn 'README AD unexpected privileged accounts' $false 'Skipped (Authorized Admins list incomplete or unknown)' $true
            }
            if ($foreignAuth.Count -gt 0) {
                & $CheckFn 'README foreign-domain accounts' $false "Not matched against local AD domain: $($foreignAuth -join ', ')" $true
            }
        } else {
            $admGroup = Get-LocalGroup -SID 'S-1-5-32-544' -ErrorAction Stop
            $admMembers = New-Object System.Collections.Generic.List[string]
            try { foreach ($m in (Get-LocalGroupMember -Group $admGroup -ErrorAction Stop)) { if ($m.PSObject.Properties['Name'] -and $m.Name) { [void]$admMembers.Add([string]$m.Name) } } } catch {}
            $isLocalPrincipal = {
                param($p)
                return ($p.Kind -eq 'Unqualified') -or
                       ($p.Kind -eq 'DomainSlash' -and ($p.Qualifier -eq '.' -or ($compName -and $p.Qualifier -ieq $compName)))
            }
            $localAuthSet  = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
            $localAdminSet = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
            $qualAdminSet  = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
            $domainEntries = New-Object System.Collections.Generic.List[string]
            foreach ($entry in $allAdmins) {
                $p = & $splitPrincipal ([string]$entry)
                if (& $isLocalPrincipal $p) {
                    [void]$localAuthSet.Add($p.Account)
                    [void]$localAdminSet.Add($p.Account)
                } else {
                    [void]$qualAdminSet.Add($p.Raw)
                    [void]$domainEntries.Add($p.Raw)
                }
            }
            foreach ($entry in $allUsers) {
                $p = & $splitPrincipal ([string]$entry)
                if (& $isLocalPrincipal $p) {
                    [void]$localAuthSet.Add($p.Account)
                } else {
                    [void]$domainEntries.Add($p.Raw)
                }
            }
            $liveLocal = @(Get-LocalUser -ErrorAction Stop | Where-Object {
                $sidVal = if ($_.PSObject.Properties['SID'] -and $_.SID) { [string]$_.SID.Value } else { '' }
                $sidVal -notmatch '-(500|501|502|503|504)$' -and $_.Name -notlike '*$' -and $_.Name -notmatch $readmeExemptRx
            })
            if ($adminsKnown -and $usersKnown) {
                $unauth  = @($liveLocal | Where-Object { $_.Enabled -and -not $localAuthSet.Contains($_.Name) } | ForEach-Object { $_.Name })
                $missing = @($localAuthSet | Where-Object { $n = $_; -not @($liveLocal | Where-Object { $_.Name -ieq $n -and $_.Enabled }).Count })
                $renames = @(& $GetRenameHints $unauth $missing)
                $renNote = if ($renames.Count) { " [Possible rename - verify manually: $($renames -join '; ')]" } else { '' }
                & $CheckFn 'README local unauthorized enabled users' ($unauth.Count -eq 0) ($(if ($unauth.Count) { "Report-only: $($unauth -join ', ')$renNote" } else { 'None' }))
                & $CheckFn 'README local missing/disabled authorized' ($missing.Count -eq 0) ($(if ($missing.Count) { "Review: $($missing -join ', ')$renNote" } else { 'All enabled' })) $true
            } else {
                & $CheckFn 'README local unauthorized enabled users' $false 'Skipped (Authorized Users/Admins list incomplete or unknown)' $true
            }
            if ($adminsKnown) {
                $badAdmins = New-Object System.Collections.Generic.List[string]
                foreach ($memRaw in $admMembers) {
                    $mp = & $splitPrincipal $memRaw
                    if ($mp.Account -ieq 'Administrator' -or $mp.Account -match $readmeExemptRx) { continue }
                    if (& $isLocalPrincipal $mp) {
                        $isLiveEnabled = @($liveLocal | Where-Object { $_.Name -ieq $mp.Account -and $_.Enabled }).Count -gt 0
                        if ($isLiveEnabled -and -not $localAdminSet.Contains($mp.Account)) { [void]$badAdmins.Add($memRaw) }
                    } else {
                        if (-not $qualAdminSet.Contains($mp.Raw)) { [void]$badAdmins.Add($memRaw) }
                    }
                }
                & $CheckFn 'README local unexpected administrators' ($badAdmins.Count -eq 0) ($(if ($badAdmins.Count) { "Report-only: $($badAdmins -join ', ')" } else { 'None' }))
            } else {
                & $CheckFn 'README local unexpected administrators' $false 'Skipped (Authorized Admins list incomplete or unknown)' $true
            }
            if ($domainEntries.Count -gt 0) {
                & $CheckFn 'README domain-qualified accounts' $false "Preserved without conflating with local accounts: $($domainEntries -join ', ')" $true
            }
        }
    } catch {
        & $CheckFn 'README live account comparison' $false "Report-only check unavailable: $($_.Exception.Message)" $true
    }
}

$script:ReadmeState = Read-CyberPatriotReadme -ExplicitPath $ReadmePath -Skip ([bool]$NoReadme)
if ($ParseReadmeOnly) {
    if ($ReadmeJson) {
        $jsonOut = $script:ReadmeState | ConvertTo-Json -Depth 5
        [regex]::Replace($jsonOut, '[\u0080-\uFFFF]', { param($m) '\u' + ([int][char]$m.Value[0]).ToString('x4') })
    } else {
        $script:ReadmeState
    }
    if ($script:ReadmeState.Status -eq 'README_ERROR') {
        $global:LASTEXITCODE = 1
        if ($PSCommandPath) { exit 1 }
    }
    return
}
if ($script:ReadmeState.Status -in 'README_OK', 'README_PARTIAL' -and @($script:ReadmeState.FirewallKeywords).Count -gt 0) {
    $CriticalServices = @((@($CriticalServices) + @($script:ReadmeState.FirewallKeywords)) | ForEach-Object { $_.ToLower().Trim() } | Where-Object { $_ } | Select-Object -Unique)
}

function Say {
    param([string]$Text, [string]$Color = 'Gray')
    Write-Host $Text -ForegroundColor $Color
    [void]$log.Add($Text)
    if ($script:logFile) {
        try { Add-Content -LiteralPath $script:logFile -Value $Text -Encoding UTF8 } catch {}
    }
}

function Step {
    param([string]$Title)
    Say ''
    Say "== $Title" 'Cyan'
}

function Save-Evidence {
    param([string]$Entry)
    if (-not $script:evFile -or $isDryRun) { return }
    try { Add-Content -LiteralPath $script:evFile -Value ("[{0}] {1}" -f (Get-Date -Format 's'), $Entry) -Encoding UTF8 } catch {}
}

function Test-CriticalService {
    param([string[]]$Keywords)
    foreach ($kw in $Keywords) {
        if ($CriticalServices -contains $kw.ToLower()) { return $true }
    }
    return $false
}

function Set-LockedDirectoryAcl {
    param([string]$DirPath)
    $acl = Get-Acl -LiteralPath $DirPath
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($rule in @($acl.Access)) { [void]$acl.RemoveAccessRule($rule) }
    $inherit = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    $prop    = [System.Security.AccessControl.PropagationFlags]::None
    $allow   = [System.Security.AccessControl.AccessControlType]::Allow
    foreach ($sidStr in 'S-1-5-18', 'S-1-5-32-544') {
        $sid = New-Object System.Security.Principal.SecurityIdentifier($sidStr)
        $ar  = New-Object System.Security.AccessControl.FileSystemAccessRule($sid, 'FullControl', $inherit, $prop, $allow)
        $acl.AddAccessRule($ar)
    }
    Set-Acl -LiteralPath $DirPath -AclObject $acl
}

function Test-SensitiveRegName {
    param([string]$Name)
    return ($Name -match '(?i)(password|passwd|pwd|secret|token|privatekey)')
}

function Save-RollbackManifests {
    if ($isDryRun -or -not $script:BackupReady) { return }
    try {
        ConvertTo-Json -InputObject @($script:RegRollback) -Depth 5 | Set-Content -LiteralPath (Join-Path $backup 'reg-rollback.json') -Encoding UTF8
        ConvertTo-Json -InputObject @($script:PolBackups)  -Depth 4 | Set-Content -LiteralPath (Join-Path $backup 'pol-rollback.json') -Encoding UTF8
        ConvertTo-Json -InputObject @($script:AdRollback)  -Depth 6 | Set-Content -LiteralPath (Join-Path $backup 'ad-rollback.json')  -Encoding UTF8
    } catch {
        $script:StepFailures++
        Say "  FAILED flushing rollback manifests: $($_.Exception.Message)" 'Red'
    }
}

function Record-AdBefore {
    param([pscustomobject]$Entry)
    if ($isDryRun) { return }
    $script:AdRollback.Add($Entry)
    Save-RollbackManifests
}

function Record-RegBefore {
    param([string]$Path, [string]$Name, [bool]$Existed, [string]$Kind, $Value)
    $rkKey = "$Path\$Name".ToLower()
    if ($script:RegRecorded.ContainsKey($rkKey)) { return }
    $script:RegRecorded[$rkKey] = $true
    $script:RegRollback.Add([pscustomobject]@{
        Path    = $Path
        Name    = $Name
        Existed = $Existed
        Kind    = $Kind
        Value   = $Value
    })
    Save-RollbackManifests
}

function Set-Reg {
    param(
        [string]$Path,
        [string]$Name,
        $Value,
        [string]$Type = 'DWord'
    )
    if ($Path -like 'HKLM:\*') {
        $polKey = (($Path -replace '^HKLM:\\', 'MACHINE\') + '\' + $Name).ToLower()
        $script:Desired[$polKey] = @($Value, $Type, "$Path\$Name")
    }

    $old = $null; $oldKind = $null; $existed = $false
    $k = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    if ($k -and ($k.GetValueNames() -contains $Name)) {
        $existed = $true
        $old     = $k.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        $oldKind = [string]$k.GetValueKind($Name)
    }

    $sameVal = $false
    if ($existed -and $oldKind -eq $Type) {
        if ($Value -is [array] -and $old -is [array]) {
            $sameVal = (($old -join "`0") -eq ($Value -join "`0"))
        } elseif (-not ($Value -is [array]) -and -not ($old -is [array])) {
            $sameVal = ([string]$old -eq [string]$Value)
        }
    }
    if ($sameVal) { return }

    $isSecret = Test-SensitiveRegName $Name
    $show = {
        param($x)
        if ($null -eq $x) { '(not set)' }
        elseif ($isSecret) { '<REDACTED>' }
        elseif ($x -is [array]) { if ($x.Count) { '(' + ($x -join ', ') + ')' } else { '(empty)' } }
        else { $x }
    }
    $kindNote = if ($existed -and $oldKind -ne $Type) { " [$oldKind -> $Type]" } else { '' }
    $msg = "{0}\{1}: {2} -> {3}{4}" -f $Path, $Name, (& $show $old), (& $show $Value), $kindNote
    if ($isDryRun) { Say "  would set $msg" 'Yellow'; return }

    Record-RegBefore -Path $Path -Name $Name -Existed $existed -Kind $oldKind -Value $old
    if (-not $k) { New-Item -Path $Path -Force | Out-Null }
    New-ItemProperty -LiteralPath $Path -Name $Name -Value $Value -PropertyType $Type -Force | Out-Null
    Say "  set $msg" 'Green'
}

function Remove-RegValue {
    param([string]$Path, [string]$Name)
    if ($Path -like 'HKLM:\*') {
        $polKey = (($Path -replace '^HKLM:\\', 'MACHINE\') + '\' + $Name).ToLower()
        $script:Undesired[$polKey] = "$Path\$Name"
    }
    $k = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    if (-not $k -or ($k.GetValueNames() -notcontains $Name)) { return }
    $old     = $k.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    $oldKind = [string]$k.GetValueKind($Name)
    $dispOld = if (Test-SensitiveRegName $Name) { '<REDACTED>' } else { $old }
    if ($isDryRun) { Say "  would remove $Path\$Name (currently $dispOld)" 'Yellow'; return }

    Record-RegBefore -Path $Path -Name $Name -Existed $true -Kind $oldKind -Value $old
    Remove-ItemProperty -LiteralPath $Path -Name $Name -Force
    Say "  removed $Path\$Name" 'Green'
}

function Invoke-StepAction {
    param([string]$Description, [scriptblock]$Action)
    if ($isDryRun) { Say "  would $Description" 'Yellow'; return }
    try {
        & $Action
        Say "  $Description" 'Green'
    } catch {
        $script:StepFailures++
        Say "  FAILED: $Description - $($_.Exception.Message)" 'Red'
    }
}

# Bounds-checked binary Registry.pol ('PReg' v1) parser/writer handling **del. / **delvals. directives
function Read-PolEntries {
    param([string]$PolPath)
    $b = try { [IO.File]::ReadAllBytes($PolPath) } catch { return $null }
    if ($b.Length -lt 8 -or [Text.Encoding]::ASCII.GetString($b, 0, 4) -ne 'PReg') { return $null }
    $u = [Text.Encoding]::Unicode
    $readStr = {
        param([ref]$pos)
        $s0 = $pos.Value
        while ($pos.Value + 1 -lt $b.Length -and ($b[$pos.Value] -ne 0 -or $b[$pos.Value + 1] -ne 0)) { $pos.Value += 2 }
        $t = $u.GetString($b, $s0, $pos.Value - $s0)
        $pos.Value += 2
        $t
    }
    $p   = 8
    $out = New-Object System.Collections.Generic.List[object]
    while ($p + 2 -le $b.Length -and $b[$p] -eq 0x5B) {
        $p += 2
        $key  = & $readStr ([ref]$p); if ($p + 2 -gt $b.Length) { return $null }; $p += 2
        $name = & $readStr ([ref]$p); if ($p + 2 -gt $b.Length) { return $null }; $p += 2
        if ($p + 12 -gt $b.Length) { return $null }
        $type = [BitConverter]::ToUInt32($b, $p); $p += 6
        $size = [BitConverter]::ToUInt32($b, $p); $p += 6
        if ([int64]$size -gt [int64]($b.Length - $p - 2)) { return $null }
        $data = New-Object byte[] $size
        if ($size -gt 0) { [Array]::Copy($b, $p, $data, 0, $size) }
        $p += $size + 2
        $out.Add([pscustomobject]@{ Key = $key; Name = $name; Type = $type; Data = $data })
    }
    return ,$out
}

function Write-PolEntries {
    param([string]$PolPath, $Entries)
    $u  = [Text.Encoding]::Unicode
    $ms = New-Object IO.MemoryStream
    $w  = { param([byte[]]$x) $ms.Write($x, 0, $x.Length) }
    & $w ([Text.Encoding]::ASCII.GetBytes('PReg'))
    & $w ([BitConverter]::GetBytes([uint32]1))
    foreach ($e in $Entries) {
        & $w $u.GetBytes('[')
        & $w $u.GetBytes($e.Key + [char]0);  & $w $u.GetBytes(';')
        & $w $u.GetBytes($e.Name + [char]0); & $w $u.GetBytes(';')
        & $w ([BitConverter]::GetBytes([uint32]$e.Type));        & $w $u.GetBytes(';')
        & $w ([BitConverter]::GetBytes([uint32]$e.Data.Length)); & $w $u.GetBytes(';')
        & $w ([byte[]]$e.Data)
        & $w $u.GetBytes(']')
    }
    [IO.File]::WriteAllBytes($PolPath, $ms.ToArray())
}

function Repair-PolFile {
    param([string]$PolPath)
    $entries = Read-PolEntries -PolPath $PolPath
    if ($null -eq $entries) { return @() }
    $u       = [Text.Encoding]::Unicode
    $changes = @()
    $keep    = New-Object System.Collections.Generic.List[object]
    foreach ($e in $entries) {
        $mk = ('machine\' + $e.Key + '\' + $e.Name).ToLower()
        if ($e.Name -and $e.Name -like '**del.*') {
            $delMk = ('machine\' + $e.Key + '\' + $e.Name.Substring(6)).ToLower()
            if ($script:Desired.ContainsKey($delMk)) { $changes += "removed delete directive $($e.Key)\$($e.Name)"; continue }
        }
        if ($e.Name -and $e.Name -eq '**delvals.') {
            $keyPrefix = ('machine\' + $e.Key + '\').ToLower()
            if (@($script:Desired.Keys | Where-Object { $_.StartsWith($keyPrefix) }).Count -gt 0) {
                $changes += "removed key-wipe directive $($e.Key)\**delvals."
                continue
            }
        }
        if ($e.Name -and -not $e.Name.StartsWith('**') -and $script:Undesired.ContainsKey($mk)) {
            $changes += "removed $($e.Key)\$($e.Name)"
            continue
        }
        if ($e.Name -and $script:Desired.ContainsKey($mk)) {
            $want = $script:Desired[$mk]; $wv = $want[0]; $code = $null; $bytes = $null
            switch ([string]$want[1]) {
                'DWord'        { $code = 4; $bytes = [BitConverter]::GetBytes([uint32]$wv) }
                'String'       { $code = 1; $bytes = $u.GetBytes([string]$wv + [char]0) }
                'ExpandString' { $code = 2; $bytes = $u.GetBytes([string]$wv + [char]0) }
                'MultiString'  { $code = 7; $bytes = $u.GetBytes((@($wv | ForEach-Object { [string]$_ + [char]0 }) -join '') + [char]0) }
            }
            if ($null -ne $code -and ($e.Type -ne $code -or [Convert]::ToBase64String($e.Data) -ne [Convert]::ToBase64String($bytes))) {
                $changes += "$($e.Key)\$($e.Name) -> $(if ($wv -is [array]) { '(' + ($wv -join ', ') + ')' } else { $wv })"
                $e = [pscustomobject]@{ Key = $e.Key; Name = $e.Name; Type = $code; Data = $bytes }
            }
        }
        $keep.Add($e)
    }
    if ($changes.Count -and -not $isDryRun) {
        $bakName = 'Registry.pol-' + ($PolPath -replace '[:\\{}]', '_')
        $bakFull = Join-Path $backup $bakName
        Copy-Item -LiteralPath $PolPath -Destination $bakFull -Force
        $script:PolBackups.Add([pscustomobject]@{ Backup = $bakName; Original = $PolPath })
        Save-RollbackManifests
        Write-PolEntries -PolPath $PolPath -Entries $keep
    }
    return $changes
}

function Invoke-RollbackFromBackup {
    param([string]$Dir)
    if ($Dir.Trim() -ieq 'Latest') {
        $bRoot = if ($BackupRoot) { Split-Path -Parent $BackupRoot } else { Join-Path $progData 'WinServer2022Defense\Backups' }
        $latest = if (Test-Path -LiteralPath $bRoot) {
            Get-ChildItem -LiteralPath $bRoot -Directory -ErrorAction SilentlyContinue |
                Where-Object {
                    (Test-Path -LiteralPath (Join-Path $_.FullName 'reg-rollback.json')) -or
                    (Test-Path -LiteralPath (Join-Path $_.FullName 'secpol-before.inf')) -or
                    (Test-Path -LiteralPath (Join-Path $_.FullName 'firewall-before.wfw'))
                } |
                Sort-Object LastWriteTime, Name -Descending |
                Select-Object -First 1
        } else { $null }
        if (-not $latest) {
            Write-Host "No backups found under $bRoot" -ForegroundColor Red
            return $false
        }
        $Dir = $latest.FullName
        Say "Resolved 'Latest' backup to: $Dir" 'Cyan'
    }
    if (-not (Test-Path -LiteralPath $Dir)) {
        Write-Host "Backup directory not found: $Dir" -ForegroundColor Red
        return $false
    }
    Step "$(if ($isDryRun) { '[DRY RUN] Preview rollback' } else { 'Rolling back changes' }) from $Dir"
    $beforeFails = $script:StepFailures
    $secInf = Join-Path $Dir 'secpol-before.inf'
    if (Test-Path -LiteralPath $secInf) {
        Invoke-StepAction 'restore Security Policy (secpol-before.inf)' {
            $tmpDb = Join-Path $Dir "rollback-$stamp.sdb"
            & $exeSecedit /configure /db $tmpDb /cfg $secInf /quiet | Out-Null
            $ec = $LASTEXITCODE
            Remove-Item -LiteralPath $tmpDb -Force -ErrorAction SilentlyContinue
            if ($ec -ne 0) { throw "secedit exited with $ec" }
        }
    }
    $audCsv = Join-Path $Dir 'auditpol-before.csv'
    if (Test-Path -LiteralPath $audCsv) {
        Invoke-StepAction 'restore Audit Policy (auditpol-before.csv)' {
            & $exeAuditpol /restore /file:$audCsv | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "auditpol exited with $LASTEXITCODE" }
        }
    }
    $fwFile = Join-Path $Dir 'firewall-before.wfw'
    if (Test-Path -LiteralPath $fwFile) {
        Invoke-StepAction 'restore Windows Firewall policy (firewall-before.wfw)' {
            & $exeNetsh advfirewall import $fwFile | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "netsh advfirewall import exited with $LASTEXITCODE" }
        }
    }
    $polMapPath = Join-Path $Dir 'pol-rollback.json'
    if (Test-Path -LiteralPath $polMapPath) {
        $polRaw  = Get-Content -LiteralPath $polMapPath -Raw
        $polMaps = if ($polRaw -and $polRaw.Trim()) { @($polRaw | ConvertFrom-Json | Where-Object { $null -ne $_ }) } else { @() }
        foreach ($pm in $polMaps) {
            $src = Join-Path $Dir $pm.Backup
            if (Test-Path -LiteralPath $src) {
                $p2 = $pm
                Invoke-StepAction "restore Registry.pol ($($p2.Original))" { Copy-Item -LiteralPath $src -Destination $p2.Original -Force -ErrorAction Stop }
            }
        }
    }
    $adJsonPath = Join-Path $Dir 'ad-rollback.json'
    if (Test-Path -LiteralPath $adJsonPath) {
        $adRaw   = Get-Content -LiteralPath $adJsonPath -Raw
        $adItems = if ($adRaw -and $adRaw.Trim()) { @($adRaw | ConvertFrom-Json | Where-Object { $null -ne $_ }) } else { @() }
        [array]::Reverse($adItems)
        if ($adItems.Count -gt 0) {
            Import-Module ActiveDirectory -ErrorAction SilentlyContinue
            Import-Module GroupPolicy -ErrorAction SilentlyContinue
            foreach ($ae in $adItems) {
                $entry = $ae
                Invoke-StepAction "restore AD/GPO state ($($entry.Kind): $($entry.Target))" {
                    switch ([string]$entry.Kind) {
                        'ad_attr' {
                            if ($null -eq $entry.Value -or "$($entry.Value)" -eq '') {
                                Set-ADObject -Identity $entry.Target -Clear $entry.Attr -ErrorAction Stop
                            } else {
                                $ht = @{}; $ht[[string]$entry.Attr] = $entry.Value
                                Set-ADObject -Identity $entry.Target -Replace $ht -ErrorAction Stop
                            }
                        }
                        'pw2k_member' {
                            Set-ADGroup -Identity 'S-1-5-32-554' -Add @{ member = [string]$entry.Value } -ErrorAction Stop
                        }
                        'gpo_status' {
                            $g = Get-GPO -Guid $entry.Target -ErrorAction Stop
                            $g.GpoStatus = [string]$entry.Value
                        }
                        'gpo_link_created' {
                            Remove-GPLink -Guid $entry.Target -Target ([string]$entry.Value) -ErrorAction Stop | Out-Null
                        }
                        'gpo_link_enabled' {
                            Set-GPLink -Guid $entry.Target -Target ([string]$entry.Value) -LinkEnabled ([string]$entry.Prior) -ErrorAction Stop | Out-Null
                        }
                        'gpo_perm_removed' {
                            Set-GPPermission -Guid $entry.Target -TargetName ([string]$entry.Account) -TargetType Group -PermissionLevel ([string]$entry.Value) -ErrorAction Stop | Out-Null
                        }
                        'smb_share_access' {
                            Revoke-SmbShareAccess -Name $entry.Target -AccountName ([string]$entry.Account) -Force -ErrorAction Stop | Out-Null
                            Grant-SmbShareAccess -Name $entry.Target -AccountName ([string]$entry.Account) -AccessRight ([string]$entry.Value) -Force -ErrorAction Stop | Out-Null
                        }
                        'gpo_file' {
                            $srcF = Join-Path $Dir ([string]$entry.Backup)
                            if (Test-Path -LiteralPath $srcF) {
                                Copy-Item -LiteralPath $srcF -Destination ([string]$entry.Target) -Force -ErrorAction Stop
                            } else { throw "Missing GPO backup file $srcF" }
                        }
                        'ad_deny_ace' {
                            $gAcl = Get-Acl -Path "AD:$($entry.Target)" -ErrorAction Stop
                            $sid  = New-Object System.Security.Principal.SecurityIdentifier([string]$entry.Sid)
                            $rights = [System.DirectoryServices.ActiveDirectoryRights]$entry.Rights
                            $ot = if ($entry.ObjectType) { [guid]$entry.ObjectType } else { [guid]::Empty }
                            $rule = if ($ot -ne [guid]::Empty) {
                                New-Object System.DirectoryServices.ActiveDirectoryAccessRule($sid, $rights, [System.Security.AccessControl.AccessControlType]::Deny, $ot)
                            } else {
                                New-Object System.DirectoryServices.ActiveDirectoryAccessRule($sid, $rights, [System.Security.AccessControl.AccessControlType]::Deny)
                            }
                            $gAcl.AddAccessRule($rule)
                            Set-Acl -Path "AD:$($entry.Target)" -AclObject $gAcl -ErrorAction Stop
                        }
                    }
                }
            }
        }
    }
    $regJsonPath = Join-Path $Dir 'reg-rollback.json'
    if (Test-Path -LiteralPath $regJsonPath) {
        $regRaw = Get-Content -LiteralPath $regJsonPath -Raw
        $items  = if ($regRaw -and $regRaw.Trim()) { @($regRaw | ConvertFrom-Json | Where-Object { $null -ne $_ }) } else { @() }
        [array]::Reverse($items)
        foreach ($it in $items) {
            $item = $it
            if (-not $item.Existed) {
                Invoke-StepAction "delete added registry value $($item.Path)\$($item.Name)" {
                    Remove-ItemProperty -LiteralPath $item.Path -Name $item.Name -Force -ErrorAction Stop
                }
            } else {
                $val = $item.Value
                if ($item.Kind -eq 'MultiString') { $val = [string[]]@($val) }
                Invoke-StepAction "restore $($item.Path)\$($item.Name)" {
                    if (-not (Test-Path -LiteralPath $item.Path)) { New-Item -Path $item.Path -Force | Out-Null }
                    New-ItemProperty -LiteralPath $item.Path -Name $item.Name -Value $val -PropertyType $item.Kind -Force -ErrorAction Stop | Out-Null
                }
            }
        }
    }
    Invoke-StepAction 'refresh Group Policy (gpupdate /force)' {
        & $exeGpupdate /force | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "gpupdate exited with $LASTEXITCODE" }
    }
    if ($isDryRun) { Say 'Rollback DryRun complete - no system settings were changed.' 'Cyan'; return $true }
    return ($script:StepFailures -eq $beforeFails)
}

function Invoke-DefenseVerification {
    Step "Read-only Windows Server 2022 verification & role scorecard (Profile: $Profile)"
    $script:vPass = 0; $script:vWarn = 0; $script:vFail = 0
    $check = {
        param([string]$Name, [bool]$Ok, [string]$Detail, [bool]$WarnOnly = $false)
        if ($Ok) {
            $script:vPass++
            Say ("  [PASS] {0,-42} {1}" -f $Name, $Detail) 'Green'
        } elseif ($WarnOnly) {
            $script:vWarn++
            Say ("  [WARN] {0,-42} {1}" -f $Name, $Detail) 'Yellow'
        } else {
            $script:vFail++
            Say ("  [FAIL] {0,-42} {1}" -f $Name, $Detail) 'Red'
        }
    }
    $gv = { param($p, $n) $k = Get-Item -LiteralPath $p -ErrorAction SilentlyContinue; if ($k) { $k.GetValue($n, $null) } else { $null } }

    & $check 'Windows Server OS target' $isServerOs "$($osInfo.Caption) (Build $buildNum, ProductType=$productType)" ($isServerOs -and -not $isServer2022)
    if ($isServerOs -and -not $isServer2022) {
        & $check 'Windows Server 2022 build (20348)' $false "Detected Build $buildNum (script tuned for Server 2022 Build 20348)" $true
    }
    & $check 'UAC Admin Approval Mode' ((& $gv 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableLUA') -eq 1) "EnableLUA = $(& $gv 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableLUA')"
    $wdig = & $gv 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential'
    & $check 'WDigest plaintext cache disabled' ($wdig -eq 0) "UseLogonCredential = $wdig"
    $rppl = & $gv 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RunAsPPL'
    & $check 'LSA RunAsPPL enabled' ($rppl -eq 1) "RunAsPPL = $rppl (reboot if just set)"
    $lmc = & $gv 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'LmCompatibilityLevel'
    & $check 'NTLMv2 only (LmCompatibilityLevel)' ($lmc -eq 5) "Value = $lmc (target 5)"
    & $check 'AlwaysInstallElevated off (HKLM)' ((& $gv 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated') -ne 1) 'Disabled'

    $smb = Get-SmbServerConfiguration -ErrorAction SilentlyContinue
    if ($smb) {
        & $check 'SMB server v1 disabled' (-not $smb.EnableSMB1Protocol) "EnableSMB1Protocol = $($smb.EnableSMB1Protocol)"
        & $check 'SMB server signing required' ($smb.RequireSecuritySignature) "RequireSecuritySignature = $($smb.RequireSecuritySignature)"
        & $check 'SMB server encryption enabled' ($smb.EncryptData) "EncryptData = $($smb.EncryptData), RejectUnencryptedAccess = $($smb.RejectUnencryptedAccess)"
    }
    $smbc = Get-SmbClientConfiguration -ErrorAction SilentlyContinue
    if ($smbc) {
        & $check 'SMB client signing required' ($smbc.RequireSecuritySignature) "RequireSecuritySignature = $($smbc.RequireSecuritySignature)"
    }

    $fwOff = @(Get-NetFirewallProfile -ErrorAction SilentlyContinue | Where-Object { -not $_.Enabled })
    & $check 'Windows Firewall (all 3 profiles)' ($fwOff.Count -eq 0) ($(if ($fwOff.Count) { "Disabled: $(($fwOff.Name) -join ', ')" } else { 'Domain/Private/Public ON' }))

    $mp = Get-MpComputerStatus -ErrorAction SilentlyContinue
    & $check 'Microsoft Defender real-time AV' ([bool]($mp -and $mp.RealTimeProtectionEnabled)) ($(if ($mp) { "AMServiceEnabled=$($mp.AMServiceEnabled), RealTime=$($mp.RealTimeProtectionEnabled)" } else { 'Status unavailable' }))

    $tls10 = & $gv 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Server' 'Enabled'
    $tls11 = & $gv 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.1\Server' 'Enabled'
    $tls12 = & $gv 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.2\Server' 'Enabled'
    & $check 'SCHANNEL legacy TLS 1.0/1.1 off' ($tls10 -eq 0 -and $tls11 -eq 0) "TLS1.0=$tls10, TLS1.1=$tls11, TLS1.2=$tls12" $true

    $llmnr = & $gv 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast'
    $mdns  = & $gv 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters' 'EnableMDNS'
    $wpadH = & $gv 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp' 'DisableWpad'
    & $check 'Name-poisoning (LLMNR/mDNS/WPAD off)' ($llmnr -eq 0 -and $mdns -eq 0 -and $wpadH -eq 1) "EnableMulticast=$llmnr, EnableMDNS=$mdns, WinHttp.DisableWpad=$wpadH" $true

    $auNo  = & $gv 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' 'NoAutoUpdate'
    $auOpt = & $gv 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' 'AUOptions'
    & $check 'Server Windows Update safe mode' ($auNo -ne 1 -and ($auOpt -in 3, 4)) "NoAutoUpdate=$auNo, AUOptions=$auOpt (3=download-only recommended)" $true

    if (-not $isServerCore -and $isServerOs) {
        $escA = & $gv 'HKLM:\SOFTWARE\Microsoft\Active Setup\Installed Components\{A509B1A7-37EF-4b3f-8CFC-4F3A74704073}' 'IsInstalled'
        $escU = & $gv 'HKLM:\SOFTWARE\Microsoft\Active Setup\Installed Components\{A509B1A8-37EF-4b3f-8CFC-4F3A74704073}' 'IsInstalled'
        if ($null -ne $escA -or $null -ne $escU) {
            & $check 'IE Enhanced Security Config (Admin/User)' ($escA -eq 1 -and $escU -eq 1) "Admins=$escA, Users=$escU" $true
        }
    }

    $wrmBasic = & $gv 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service' 'AllowBasic'
    $wrmClear = & $gv 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service' 'AllowUnencryptedTraffic'
    & $check 'WinRM Basic/unencrypted auth disabled' ($wrmBasic -eq 0 -and $wrmClear -eq 0) "AllowBasic=$wrmBasic, AllowUnencryptedTraffic=$wrmClear" $true

    $sshdCfgV = Join-Path $progData 'ssh\sshd_config'
    if (Test-Path -LiteralPath $sshdCfgV) {
        $sshLinesV = try { @(Get-Content -LiteralPath $sshdCfgV -ErrorAction Stop | Where-Object { $_ -match '^\s*[^#\s]' }) } catch { $null }
        if ($null -eq $sshLinesV) {
            & $check 'OpenSSH sshd_config readable' $false "Run elevated to inspect $sshdCfgV" $true
        } else {
            $badSsh = @($sshLinesV | Where-Object { $_ -match '(?i)^\s*(PermitEmptyPasswords\s+yes|StrictModes\s+no)\b' })
            & $check 'OpenSSH server hardened' ($badSsh.Count -eq 0) ($(if ($badSsh.Count) { "Insecure directives: $($badSsh -join '; ')" } else { 'No PermitEmptyPasswords/StrictModes issues' }))
        }
    }

    if ($isDC) {
        $ldapSig = & $gv 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' 'LDAPServerIntegrity'
        $ldapCb  = & $gv 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' 'LdapEnforceChannelBinding'
        & $check 'DC LDAP signing & channel binding' ($ldapSig -eq 2 -and $ldapCb -eq 2) "LDAPServerIntegrity=$ldapSig, LdapEnforceChannelBinding=$ldapCb"
        try {
            Import-Module ActiveDirectory -ErrorAction Stop
            $dObj = Get-ADDomain -ErrorAction Stop
            $maqV = (Get-ADObject $dObj.DistinguishedName -Properties 'ms-DS-MachineAccountQuota' -ErrorAction Stop).'ms-DS-MachineAccountQuota'
            & $check 'AD MachineAccountQuota = 0 (noPac/RBCD)' ($maqV -eq 0) "ms-DS-MachineAccountQuota = $maqV"
            $dsCfg = "CN=Directory Service,CN=Windows NT,CN=Services,$((Get-ADRootDSE -ErrorAction Stop).configurationNamingContext)"
            $dshV  = [string](Get-ADObject $dsCfg -Properties dsHeuristics -ErrorAction Stop).dsHeuristics
            & $check 'AD dsHeuristics anonymous LDAP off' (-not ($dshV.Length -ge 7 -and $dshV[6] -eq '2')) ($(if ($dshV) { "dsHeuristics=$dshV" } else { 'Not set' }))
            $pw2kV = Get-ADGroup -Identity 'S-1-5-32-554' -Properties member -ErrorAction Stop
            $badPw = @($pw2kV.member | Where-Object { $_ -match '^CN=(S-1-1-0|S-1-5-7),' })
            & $check 'Pre-Win2k Access free of Everyone/Anon' ($badPw.Count -eq 0) ($(if ($badPw.Count) { "Found: $($badPw -join ', ')" } else { 'Clean' }))
            $krbtgt = Get-ADUser -Identity 'krbtgt' -Properties PasswordLastSet -ErrorAction SilentlyContinue
            if ($krbtgt -and $krbtgt.PasswordLastSet) {
                $kAge = [int]([Math]::Floor(((Get-Date) - $krbtgt.PasswordLastSet).TotalDays))
                & $check 'krbtgt password age <= 180 days' ($kAge -le 180) "Last changed $kAge day(s) ago" $true
            }
            $sysRootUnc = "\\$($dObj.DNSRoot)\SYSVOL\$($dObj.DNSRoot)\Policies"
            if (Test-Path -LiteralPath $sysRootUnc) {
                $gppHits = @(Get-ChildItem -LiteralPath $sysRootUnc -Filter '*.xml' -Recurse -ErrorAction SilentlyContinue | Select-String -Pattern 'cpassword\s*=\s*"[^"]+"' | Select-Object -ExpandProperty Path -Unique)
                & $check 'SYSVOL GPP cpassword XML check' ($gppHits.Count -eq 0) ($(if ($gppHits.Count) { "Redacted hits in $($gppHits.Count) XML file(s): $($gppHits -join '; ')" } else { 'None found' }))
            }
        } catch {
            & $check 'AD DS domain audit' $false "Unavailable: $($_.Exception.Message)" $true
        }
        try {
            $evAcctV = ((New-Object System.Security.Principal.SecurityIdentifier('S-1-1-0')).Translate([System.Security.Principal.NTAccount]).Value -split '\\')[-1]
            foreach ($shV in 'SYSVOL', 'NETLOGON') {
                $badShare = @(Get-SmbShareAccess -Name $shV -ErrorAction SilentlyContinue | Where-Object { ($_.AccountName -eq $evAcctV -or $_.AccountName -eq 'Everyone') -and "$($_.AccessControlType)" -eq 'Allow' -and "$($_.AccessRight)" -in 'Full', 'Change' })
                & $check "SMB share $shV Everyone not writable" ($badShare.Count -eq 0) ($(if ($badShare.Count) { 'Everyone has Change/Full' } else { 'Read-only OK' }))
            }
        } catch {}
    }

    if ($partOfDomain -or $isDC -or (Get-Service -Name CertSvc -ErrorAction SilentlyContinue)) {
        try {
            $rootDse = [ADSI]'LDAP://RootDSE'
            $cfgNc   = [string]$rootDse.configurationNamingContext
            if ($cfgNc) {
                $caParent = [ADSI]"LDAP://CN=Enrollment Services,CN=Public Key Services,CN=Services,$cfgNc"
                $cas = @($caParent.Children)
                if ($cas.Count -gt 0) {
                    $tmplParent = [ADSI]"LDAP://CN=Certificate Templates,CN=Public Key Services,CN=Services,$cfgNc"
                    $esc1 = New-Object System.Collections.Generic.List[string]
                    $esc2 = New-Object System.Collections.Generic.List[string]
                    $esc3 = New-Object System.Collections.Generic.List[string]
                    foreach ($tp in $tmplParent.Children) {
                        $tName = [string]$tp.Properties['cn'].Value
                        $nf    = [int]($tp.Properties['msPKI-Certificate-Name-Flag'].Value)
                        $ekus  = @($tp.Properties['pKIExtendedKeyUsage'])
                        $hasClientAuth = (@($ekus | Where-Object { $_ -in '1.3.6.1.5.5.7.3.2', '1.3.6.1.5.2.3.4', '1.3.6.1.4.1.311.20.2.2' }).Count -gt 0)
                        if (($nf -band 1) -and ($hasClientAuth -or $ekus.Count -eq 0 -or ($ekus -contains '2.5.29.37.0'))) { [void]$esc1.Add($tName) }
                        if ($ekus.Count -eq 0 -or ($ekus -contains '2.5.29.37.0')) { [void]$esc2.Add($tName) }
                        if ($ekus -contains '1.3.6.1.4.1.311.20.2.1') { [void]$esc3.Add($tName) }
                    }
                    & $check 'ADCS templates ESC1 (enrollee SAN) review' ($esc1.Count -eq 0) ($(if ($esc1.Count) { "Verify enrollment ACLs on: $($esc1 -join ', ')" } else { 'None flagged' })) $true
                    & $check 'ADCS templates ESC2/ESC3 review' (($esc2.Count + $esc3.Count) -eq 0) "AnyPurpose/NoEKU=$($esc2.Count), CertReqAgent=$($esc3.Count)" $true
                }
            }
        } catch {}
        $certSvc = Get-Service -Name CertSvc -ErrorAction SilentlyContinue
        if ($certSvc) {
            $caActive = & $gv 'HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration' 'Active'
            if ($caActive) {
                $editFlags = [int](& $gv "HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\$caActive\PolicyModules\CertificateAuthority_MicrosoftDefault.Policy" 'EditFlags')
                & $check 'ADCS ESC6 EDITF_ATTRIBUTESUBJECTALTNAME2' (($editFlags -band 0x40000) -eq 0) "EditFlags = 0x$($editFlags.ToString('X'))"
            }
            $certSrvWeb = Test-Path -LiteralPath (Join-Path $env:SystemRoot 'System32\CertSrv')
            if ($certSrvWeb -and (Get-Service -Name W3SVC -ErrorAction SilentlyContinue)) {
                & $check 'ADCS ESC8 HTTP Web Enrollment check' $false 'CertSrv files exist alongside IIS - verify HTTPS-only/EPA or remove Web Enrollment' $true
            }
        }
    }

    if (Get-Service -Name DNS -ErrorAction SilentlyContinue) {
        try {
            $badXfer = @(Get-DnsServerZone -ErrorAction Stop | Where-Object { -not $_.IsAutoCreated -and $_.ZoneName -ne 'TrustAnchors' -and $_.ZoneType -eq 'Primary' -and $_.SecureSecondaries -eq 'TransferAnyServer' })
            & $check 'DNS zone transfers restricted' ($badXfer.Count -eq 0) ($(if ($badXfer.Count) { "Open zones: $(($badXfer.ZoneName) -join ', ')" } else { 'All primary zones restricted' }))
            $dnsCacheV = Get-DnsServerCache -ErrorAction SilentlyContinue
            & $check 'DNS cache pollution protection' ([bool]($dnsCacheV -and $dnsCacheV.EnablePollutionProtection)) "EnablePollutionProtection = $(if($dnsCacheV){$dnsCacheV.EnablePollutionProtection})"
            $gqV = Get-DnsServerGlobalQueryBlockList -ErrorAction SilentlyContinue
            & $check 'DNS Global Query Block List (wpad)' ([bool]($gqV -and $gqV.Enable)) "Enable = $(if($gqV){$gqV.Enable})"
        } catch {
            & $check 'DNS Server role audit' $false "Run elevated to query DNS zones: $($_.Exception.Message)" $true
        }
        $sigRed = & $gv 'HKLM:\SYSTEM\CurrentControlSet\Services\DNS\Parameters' 'TcpReceivePacketSize'
        & $check 'DNS SIGRed mitigation (0xFF00)' ($sigRed -eq 65280) "TcpReceivePacketSize = $sigRed"
        $pluginV = & $gv 'HKLM:\SYSTEM\CurrentControlSet\Services\DNS\Parameters' 'ServerLevelPluginDll'
        & $check 'DNS ServerLevelPluginDll absent' (-not $pluginV) ($(if ($pluginV) { "PLUGIN LOADED: $pluginV" } else { 'None' }))
    }

    if (Get-Service -Name DHCPServer -ErrorAction SilentlyContinue) {
        try {
            $dl = Get-DhcpServerAuditLog -ErrorAction Stop
            & $check 'DHCP server audit logging enabled' ([bool]$dl.Enable) "Enable = $($dl.Enable)"
            $dn = Get-DhcpServerv4DnsSetting -ErrorAction Stop
            & $check 'DHCPv4 Name Protection enabled' ([bool]$dn.NameProtection) "NameProtection = $($dn.NameProtection)"
        } catch {
            & $check 'DHCP Server role audit' $false "Run elevated to query DHCP settings: $($_.Exception.Message)" $true
        }
    }

    if (Get-Service -Name W3SVC -ErrorAction SilentlyContinue) {
        try {
            Import-Module WebAdministration -ErrorAction Stop
            $sysPools = @(Get-ChildItem IIS:\AppPools -ErrorAction SilentlyContinue | Where-Object { [string]$_.processModel.identityType -eq 'LocalSystem' })
            & $check 'IIS AppPools free of LocalSystem' ($sysPools.Count -eq 0) ($(if ($sysPools.Count) { "LocalSystem pools: $(($sysPools.Name) -join ', ')" } else { 'Clean' }))
            $rshV = Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter 'system.webServer/security/requestFiltering' -Name 'removeServerHeader' -ErrorAction SilentlyContinue
            if ($null -ne $rshV -and $rshV.PSObject.Properties['Value']) { $rshV = $rshV.Value }
            & $check 'IIS removeServerHeader enabled' ([bool]$rshV) "removeServerHeader = $rshV" $true
        } catch {
            & $check 'IIS W3SVC role audit' $false "Run elevated to inspect IIS config: $($_.Exception.Message)" $true
        }
    }

    Compare-Server2022ReadmeState -ReadmeObj $script:ReadmeState -CheckFn $check

    Say "Verification summary: $($script:vPass) PASS, $($script:vWarn) WARN, $($script:vFail) FAIL" $(if ($script:vFail -gt 0) { 'Red' } elseif ($script:vWarn -gt 0) { 'Yellow' } else { 'Green' })
}

$roleName    = switch ($productType) { 2 { 'Domain Controller' } 3 { if ($partOfDomain) { 'Member Server' } else { 'Standalone Server' } } 1 { 'Workstation [UNSUPPORTED FOR APPLY]' } default { "Type-$productType" } }
$installMode = if ($isServerCore) { 'Server Core' } else { 'Desktop Experience' }
Say "Invoke-WindowsServer2022.ps1 v1.1  Profile=$Profile$(if ($isDryRun) {' [DRY RUN]'})" 'Cyan'
Say "Host: $($osInfo.Caption) (Build $buildNum) | Role: $roleName | Mode: $installMode | DomainJoined: $partOfDomain | RAM: $ramGb GB | User: $meName | Admin: $isAdmin"
if (-not $isServerOs) {
    Say '  [WARN] Host is not a Windows Server OS - only read-only -VerifyOnly and -DryRun are permitted here.' 'Yellow'
}

if ($VerifyOnly) {
    Invoke-DefenseVerification
    return
}

$cmdArgs    = @([Environment]::GetCommandLineArgs())
$nonIntFlag = @($cmdArgs | Where-Object { $_ -match '^(?i)-NonI(nteractive)?$' }).Count -gt 0
$inRedir    = try { [Console]::IsInputRedirected } catch { $false }
$canPrompt  = [Environment]::UserInteractive -and -not $nonIntFlag -and -not $inRedir
$noAction   = (-not $Apply -and -not $DryRun -and -not $WhatIfPreference -and -not $VerifyOnly -and -not $Rollback)

if ($noAction) {
    Invoke-DefenseVerification
    if ($canPrompt) {
        Say ''
        Say '== Choose an action (scorecard above made zero changes)' 'Cyan'
        Say '  [1] Dry-Run Preview (shows every change; modifies nothing)' 'Gray'
        Say '  [2] Apply Safe Real-Environment Baseline (creates ACL-locked rollback backup first)' 'Green'
        Say '  [3] Apply Real-Environment + Persistence & OpenSSH Hardening' 'Green'
        Say '  [4] Apply CyberPatriot Competition Mode' 'Yellow'
        Say '  [5] Rollback Latest Backup' 'Yellow'
        Say '  [Q] Quit (no changes made)' 'Gray'
        $pick = (Read-Host 'Choose [1-5 or Q]').Trim()
        switch ($pick.ToUpper()) {
            '1' {
                $DryRun = [switch]$true
                $isDryRun = $true
            }
            '2' {
                $Apply = [switch]$true
                $Profile = 'RealEnv'
                $isComp = $false
                $isDryRun = $false
            }
            '3' {
                $Apply = [switch]$true
                $Profile = 'RealEnv'
                $isComp = $false
                $RemediatePersistence = [switch]$true
                $isDryRun = $false
            }
            '4' {
                $Apply = [switch]$true
                $Profile = 'Competition'
                $isComp = $true
                $RemediatePersistence = [switch]$true
                $isDryRun = $false
                $engineRx     = '(?i)\\(aeacus|CyberPatriot|CCS)\\|\\(phocus|CCSClient)\.exe|\\Scoring\\Magistrate\\|\\Magistrate(\.Windows|HUD)\.exe'
                $engineUserRx = '^(?i)(magistrate|aeacus|cyberpatriot|ccsclient)$'
            }
            '5' {
                $Rollback = 'Latest'
            }
            default {
                Say 'Exited without changes.' 'Cyan'
                return
            }
        }
    } else {
        Say 'No action flag specified in non-interactive session; defaulting to safe -DryRun preview (pass -Apply to enforce).' 'Yellow'
        $DryRun = [switch]$true
        $isDryRun = $true
    }
}

$needsAdmin = [bool]((-not $isDryRun) -and ($Rollback -or $Apply))
if ($needsAdmin -and -not $isServerOs) {
    Write-Host "Refusing -Apply/-Rollback: Invoke-WindowsServer2022.ps1 targets Windows Server 2022 (Member Server, Standalone Server, or Domain Controller). Detected client Workstation ($($osInfo.Caption), ProductType=$productType)." -ForegroundColor Red
    $global:LASTEXITCODE = 1
    if ($PSCommandPath) { exit 1 }
    return
}
if ($needsAdmin -and -not $isAdmin) {
    $qFile = { param([string]$s) '"' + ($s -replace '"', '\"') + '"' }
    $elevFileParts = New-Object System.Collections.Generic.List[string]
    if ($Rollback) {
        [void]$elevFileParts.Add("-Rollback $(& $qFile $Rollback)")
        if ($isDryRun)   { [void]$elevFileParts.Add('-DryRun') }
        if ($BackupRoot) { [void]$elevFileParts.Add("-BackupRoot $(& $qFile $BackupRoot)") }
        if ($ReadmePath) { [void]$elevFileParts.Add("-ReadmePath $(& $qFile $ReadmePath)") }
        if ($NoReadme)   { [void]$elevFileParts.Add('-NoReadme') }
    } else {
        [void]$elevFileParts.Add("-Apply -Profile $Profile")
        foreach ($sw in 'NoReadme', 'RemediatePersistence', 'StrictSmbEncryption', 'BlockWorkgroupRemoteAdmin', 'AllowLegacyKerberosRc4', 'AllowDomainChanges', 'EnableAdRecycleBin', 'SkipFeatures', 'SkipUserFlags', 'KeepServices', 'ExploitProtection', 'AllDomainGpos') {
            if ((Get-Variable -Name $sw -ValueOnly)) {
                [void]$elevFileParts.Add("-$sw")
            }
        }
        if ($ReadmePath) { [void]$elevFileParts.Add("-ReadmePath $(& $qFile $ReadmePath)") }
        if ($Config) {
            $cfgFull = try { (Resolve-Path -LiteralPath $Config -ErrorAction Stop).ProviderPath } catch { $Config }
            [void]$elevFileParts.Add("-Config $(& $qFile $cfgFull)")
        }
        if ($BackupRoot) {
            [void]$elevFileParts.Add("-BackupRoot $(& $qFile $BackupRoot)")
        }
        if ($CriticalServices.Count) {
            $csv = $CriticalServices -join ','
            [void]$elevFileParts.Add("-CriticalServices $(& $qFile $csv)")
        }
    }

    Write-Host 'Administrator privileges are required to modify security policy or roll back.' -ForegroundColor Red
    if ($canPrompt -and $PSCommandPath -and (Test-Path -LiteralPath $PSCommandPath)) {
        $goElev = (Read-Host 'Open an elevated Administrator PowerShell window to run this action now? [y/N]').Trim()
        if ($goElev -match '^(?i)y') {
            $psExe   = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
            $argLine = "-NoExit -NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" $($elevFileParts -join ' ')"
            Start-Process -FilePath $psExe -Verb RunAs -ArgumentList $argLine
            return
        }
    } elseif (-not $PSCommandPath) {
        Say 'Save Invoke-WindowsServer2022.ps1 to a local file and run it from an elevated Administrator PowerShell session.' 'Yellow'
    }
    $global:LASTEXITCODE = 1
    if ($PSCommandPath) { exit 1 }
    return
}

if (-not $isAdmin -and $isDryRun) {
    Say 'Note: Running Dry-Run without Administrator rights; restricted keys/secedit privileges require an elevated window to inspect.' 'Yellow'
}

if ($Rollback) {
    $rbOk = Invoke-RollbackFromBackup -Dir $Rollback
    if (-not $rbOk) {
        $global:LASTEXITCODE = 1
        if ($PSCommandPath) { exit 1 }
    }
    return
}

$canEditDomain = [bool]($isDC -and ($AllowDomainChanges -or $isComp))

# ------------------------------------------------------------------ 1. ACL-Locked Backup & Rollback Manifest
Step 'Backup current system policies and registry hives (ACL-locked)'
if (-not $isDryRun) {
    try {
        New-Item -ItemType Directory -Path $backup -Force -ErrorAction Stop | Out-Null
        Set-LockedDirectoryAcl -DirPath $backup
        $script:logFile = Join-Path $backup 'harden-log.txt'
        $script:evFile  = Join-Path $backup 'forensics-evidence.txt'
        $log | ForEach-Object { Add-Content -LiteralPath $script:logFile -Value $_ -Encoding UTF8 }

        & $exeSecedit  /export /cfg "$backup\secpol-before.inf" /quiet | Out-Null
        $ecSec = $LASTEXITCODE
        & $exeAuditpol /backup /file:"$backup\auditpol-before.csv" | Out-Null
        $ecAud = $LASTEXITCODE
        & $exeNetsh    advfirewall export "$backup\firewall-before.wfw" | Out-Null
        $ecFw  = $LASTEXITCODE
        if ($ecSec -ne 0 -or -not (Test-Path -LiteralPath "$backup\secpol-before.inf")) { throw "secedit backup failed (exit $ecSec)" }
        if ($ecAud -ne 0 -or -not (Test-Path -LiteralPath "$backup\auditpol-before.csv")) { throw "auditpol backup failed (exit $ecAud)" }
        if ($ecFw  -ne 0 -or -not (Test-Path -LiteralPath "$backup\firewall-before.wfw")) { throw "firewall backup failed (exit $ecFw)" }

        $exportKeys = [ordered]@{
            'lsa'            = 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa'
            'schannel'       = 'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL'
            'lanmanserver'   = 'HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
            'lanmanwks'      = 'HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'
            'policies-sys'   = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies'
            'policies'       = 'HKLM\SOFTWARE\Policies'
            'terminal'       = 'HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server'
            'winlogon'       = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
            'ifeo'           = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
            'print-monitors' = 'HKLM\SYSTEM\CurrentControlSet\Control\Print\Monitors'
        }
        foreach ($kName in $exportKeys.Keys) {
            & $exeReg export $exportKeys[$kName] "$backup\$kName.reg" /y 2>$null | Out-Null
        }
        $script:BackupReady = $true
        Save-RollbackManifests
        Say "  ACL-locked backup saved to $backup (SYSTEM + Administrators only)" 'Green'
    } catch {
        $script:StepFailures++
        Say "  ABORTING: Backup failed before any changes were applied - $($_.Exception.Message)" 'Red'
        $global:LASTEXITCODE = 1
        if ($PSCommandPath) { exit 1 }
        return
    }
} else {
    Say '  (backup skipped in DryRun)' 'Yellow'
}

try {

# ------------------------------------------------------------------ 2. Missing Core Tools & Accessibility Sign-In Backdoors
$coreTools = @(@('System32\cmd.exe', 'System32\conhost.exe', 'regedit.exe', 'System32\taskmgr.exe', 'System32\mmc.exe', 'System32\sc.exe', 'System32\net.exe', 'System32\reg.exe', 'System32\secedit.exe', 'System32\auditpol.exe', 'System32\gpupdate.exe') |
    ForEach-Object { Join-Path $env:SystemRoot $_ } |
    Where-Object { -not (Test-Path -LiteralPath $_) })
if ($coreTools.Count) {
    Step 'Restore missing core Windows utilities'
    foreach ($toolPath in $coreTools) {
        $tp = $toolPath
        if (Test-Path -LiteralPath $exeSfc) {
            Invoke-StepAction "restore missing $tp via sfc /scanfile" {
                & $exeSfc "/scanfile=$tp" | Out-Null
                if (-not (Test-Path -LiteralPath $tp)) { throw 'sfc could not restore file; run DISM /Online /Cleanup-Image /RestoreHealth' }
            }
        } else {
            Say "  $tp missing and sfc.exe unavailable; run DISM /Online /Cleanup-Image /RestoreHealth" 'Yellow'
        }
    }
}

Step 'Accessibility binary integrity check (sticky keys backdoor detection)'
$accTools = @('sethc.exe', 'utilman.exe', 'osk.exe', 'Magnify.exe', 'Narrator.exe', 'DisplaySwitch.exe', 'AtBroker.exe', 'EaseOfAccessDialog.exe')
$refHashes = @{}
foreach ($r in 'System32\cmd.exe', 'SysWOW64\cmd.exe', 'System32\WindowsPowerShell\v1.0\powershell.exe', 'explorer.exe', 'System32\taskmgr.exe', 'System32\conhost.exe') {
    $rp = Join-Path $env:SystemRoot $r
    $rh = Get-FileSha256 $rp
    if ($rh) { $refHashes[$rh] = $r }
}
foreach ($b in $accTools) {
    $bp = Join-Path $env:SystemRoot "System32\$b"
    if (-not (Test-Path -LiteralPath $bp)) { continue }
    $h   = Get-FileSha256 $bp
    $sig = Get-SigStatusSafe $bp
    if (($h -and $refHashes.ContainsKey($h)) -or $sig -notin 'Valid', 'Unknown') {
        $why = if ($h -and $refHashes.ContainsKey($h)) { "hash matches $($refHashes[$h])" } else { "signature is $sig" }
        $bp2 = $bp; $b2 = $b
        Save-Evidence "Tampered accessibility binary detected: $b2 ($why)"
        Invoke-StepAction "restore $b2 via Windows Resource Protection (sfc /scanfile)" {
            & $exeSfc "/scanfile=$bp2" | Out-Null
            $h2   = Get-FileSha256 $bp2
            $sig2 = Get-SigStatusSafe $bp2
            if (($h2 -and $refHashes.ContainsKey($h2)) -or $sig2 -notin 'Valid', 'Unknown') {
                throw "sfc could not restore $b2 ($why); run DISM /Online /Cleanup-Image /RestoreHealth then sfc /scanfile=$bp2"
            }
        }
    }
}

# ------------------------------------------------------------------ 3. Account Policy & Service-Safe User Rights
Step 'Account policy (password/lockout) and service-safe user rights'
$pdcSysvolRoot = $null
if ($isDC) {
    if (-not $canEditDomain -and -not $isDryRun) {
        Say '  [INFO] DC Default Domain Policy edit skipped in RealEnv (pass -AllowDomainChanges to apply).' 'DarkGray'
    } else {
    $ddp = '{31B2F340-016D-11D2-945F-00C04FB984F9}'
    $want = [ordered]@{
        'System Access'   = [ordered]@{ MinimumPasswordAge = 1; MaximumPasswordAge = 60; MinimumPasswordLength = 14; PasswordComplexity = 1; PasswordHistorySize = 24; ClearTextPassword = 0; LockoutBadCount = 10; ResetLockoutCount = 30; LockoutDuration = 30 }
        'Kerberos Policy' = [ordered]@{ MaxTicketAge = 10; MaxRenewAge = 7; MaxServiceAge = 600; MaxClockSkew = 5; TicketValidateClient = 1 }
    }
    try {
        Import-Module ActiveDirectory -ErrorAction Stop
        $domObj = Get-ADDomain -ErrorAction Stop
        $gpoDN  = "CN=$ddp,CN=Policies,CN=System,$($domObj.DistinguishedName)"
        $gpoAD  = Get-ADObject -Identity $gpoDN -Properties versionNumber -ErrorAction Stop
        $localSysvol = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' -ErrorAction Stop).SysVol
        $pdcCandidate = if ($domObj.PDCEmulator) { "\\$($domObj.PDCEmulator)\SYSVOL" } else { $null }
        $pdcSysvolRoot = if ($pdcCandidate -and (Test-Path -LiteralPath (Join-Path $pdcCandidate "$($domObj.DNSRoot)\Policies"))) { $pdcCandidate } else { $localSysvol }
        $gpoDir = Join-Path $pdcSysvolRoot "$($domObj.DNSRoot)\Policies\$ddp"
        $tmpl   = Join-Path $gpoDir 'MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf'
        $gptIni = Join-Path $gpoDir 'GPT.INI'
        if (-not (Test-Path -LiteralPath $tmpl)) { throw "Not found: $tmpl" }
        $lines  = New-Object System.Collections.Generic.List[string]
        ([IO.File]::ReadAllText($tmpl)) -split "`r?`n" | ForEach-Object { [void]$lines.Add($_) }
        $changed = @()
        foreach ($sec in $want.Keys) {
            $hdr = -1; for ($i = 0; $i -lt $lines.Count; $i++) { if ($lines[$i].Trim() -ieq "[$sec]") { $hdr = $i; break } }
            if ($hdr -lt 0) { [void]$lines.Add("[$sec]"); $hdr = $lines.Count - 1 }
            $end = $lines.Count; for ($i = $hdr + 1; $i -lt $lines.Count; $i++) { if ($lines[$i].Trim().StartsWith('[')) { $end = $i; break } }
            foreach ($k in $want[$sec].Keys) {
                $v = $want[$sec][$k]; $found = $false
                for ($i = $hdr + 1; $i -lt $end; $i++) {
                    if ($lines[$i] -match "^\s*$k\s*=\s*(.*)$") {
                        $found = $true
                        if ($Matches[1].Trim() -ne "$v") { $changed += "$k $($Matches[1].Trim()) -> $v"; $lines[$i] = "$k = $v" }
                        break
                    }
                }
                if (-not $found) { $lines.Insert($end, "$k = $v"); $end++; $changed += "$k (not set) -> $v" }
            }
        }
        if ($changed.Count -eq 0) {
            Say '  Default Domain Policy already matches target account/Kerberos policy' 'Green'
        } elseif ($isDryRun) {
            foreach ($c in $changed) { Say "  would update Default Domain Policy$(if (-not $canEditDomain) { ' [requires -AllowDomainChanges on DC]' }): $c" 'Yellow' }
        } else {
            Copy-Item $tmpl (Join-Path $backup 'DefaultDomainPolicy-GptTmpl.inf') -Force
            Copy-Item $gptIni (Join-Path $backup 'DefaultDomainPolicy-GPT.INI') -Force
            Record-AdBefore ([pscustomobject]@{ Kind = 'gpo_file'; Target = $tmpl; Backup = 'DefaultDomainPolicy-GptTmpl.inf' })
            Record-AdBefore ([pscustomobject]@{ Kind = 'gpo_file'; Target = $gptIni; Backup = 'DefaultDomainPolicy-GPT.INI' })
            Record-AdBefore ([pscustomobject]@{ Kind = 'ad_attr'; Target = $gpoDN; Attr = 'versionNumber'; Value = [int]$gpoAD.versionNumber })
            [IO.File]::WriteAllText($tmpl, ($lines -join "`r`n"), [Text.Encoding]::Unicode)
            $ini     = [IO.File]::ReadAllText($gptIni)
            $fileVer = if ($ini -match '(?im)^\s*Version\s*=\s*(\d+)') { [int64]$Matches[1] } else { 0 }
            $baseVer = [Math]::Max($fileVer, [int64]$gpoAD.versionNumber)
            $userVer = ($baseVer -shr 16) -band 0xFFFF
            $machVer = (($baseVer -band 0xFFFF) + 1) -band 0xFFFF
            $newVer  = ($userVer -shl 16) -bor $machVer
            if ($ini -match '(?im)^\s*Version\s*=') {
                $ini = [regex]::Replace($ini, '(?im)^(\s*Version\s*=\s*)\d+', "`${1}$newVer")
            } else {
                $ini = $ini.TrimEnd() + "`r`nVersion=$newVer`r`n"
            }
            [IO.File]::WriteAllText($gptIni, $ini, [Text.Encoding]::ASCII)
            Set-ADObject -Identity $gpoDN -Replace @{ versionNumber = [int]$newVer } -ErrorAction Stop
            foreach ($c in $changed) { Say "  Default Domain Policy: $c" 'Green' }
        }
    } catch {
        $script:StepFailures++
        Say "  FAILED updating Default Domain Policy: $($_.Exception.Message)" 'Red'
    }
    }
} else {
    $broadRightRx = '^(\*?S-1-1-0|\*?S-1-5-11|\*?S-1-5-32-545|\*?S-1-5-32-546|\*?S-1-5-7|\*?S-1-5-4|Everyone|Users|Authenticated Users|Guests|ANONYMOUS LOGON)$'
    $curRights = @{}
    if ($isAdmin) {
        $tmpRights = if ($isDryRun) { Join-Path ([IO.Path]::GetTempPath()) "winhardening-rights-$stamp-$PID.inf" } else { Join-Path $backup "cur-rights-$stamp.inf" }
        & $exeSecedit /export /cfg $tmpRights /areas USER_RIGHTS /quiet | Out-Null
        if (Test-Path -LiteralPath $tmpRights) {
            foreach ($ln in Get-Content -LiteralPath $tmpRights) {
                if ($ln -match '^\s*(Se\w+)\s*=\s*(.+)$') {
                    $curRights[$Matches[1]] = @($Matches[2] -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ -and $_ -notmatch $broadRightRx })
                }
            }
            Remove-Item -LiteralPath $tmpRights -Force -ErrorAction SilentlyContinue
        }
    }

    $lockMemVal = ''
    if (-not $isComp -and $curRights.ContainsKey('SeLockMemoryPrivilege') -and $curRights['SeLockMemoryPrivilege'].Count) {
        $lockMemVal = $curRights['SeLockMemoryPrivilege'] -join ','
        Say "  Preserving existing SeLockMemoryPrivilege holders ($lockMemVal)" 'DarkGray'
    }
    $manageVolHolders = @('*S-1-5-32-544')
    if (-not $isComp -and $curRights.ContainsKey('SeManageVolumePrivilege')) {
        foreach ($h in $curRights['SeManageVolumePrivilege']) {
            if ($h -notin $manageVolHolders) { $manageVolHolders += $h }
        }
    }
    $manageVolVal = $manageVolHolders -join ','

    $inf = @"
[Unicode]
Unicode=yes
[Version]
signature="`$CHICAGO`$"
Revision=1
[System Access]
MinimumPasswordAge = 1
MaximumPasswordAge = 60
MinimumPasswordLength = 14
PasswordComplexity = 1
PasswordHistorySize = 24
ClearTextPassword = 0
LockoutBadCount = 10
LockoutDuration = 30
ResetLockoutCount = 30
EnableGuestAccount = 0
LSAAnonymousNameLookup = 0
[Privilege Rights]
SeTrustedCredManAccessPrivilege =
SeTcbPrivilege =
SeCreateTokenPrivilege =
SeCreatePermanentPrivilege =
SeLockMemoryPrivilege = $lockMemVal
SeRelabelPrivilege =
SeEnableDelegationPrivilege =
SeDebugPrivilege = *S-1-5-32-544
SeTakeOwnershipPrivilege = *S-1-5-32-544
SeLoadDriverPrivilege = *S-1-5-32-544
SeSystemEnvironmentPrivilege = *S-1-5-32-544
SeManageVolumePrivilege = $manageVolVal
SeProfileSingleProcessPrivilege = *S-1-5-32-544
SeRemoteShutdownPrivilege = *S-1-5-32-544
SeSecurityPrivilege = *S-1-5-32-544
SeDenyNetworkLogonRight = *S-1-5-32-546
SeDenyInteractiveLogonRight = *S-1-5-32-546
SeDenyRemoteInteractiveLogonRight = *S-1-5-32-546
SeDenyBatchLogonRight = *S-1-5-32-546
SeDenyServiceLogonRight = *S-1-5-32-546
"@
    if ($isDryRun) {
        Say '  would apply hardened password (len 14, lockout 10/30/30) and service-safe privilege template via secedit' 'Yellow'
    } else {
        $infPath = Join-Path $backup 'cp-hardened.inf'
        $dbPath  = Join-Path $backup 'cp-hardened.sdb'
        $inf | Set-Content -LiteralPath $infPath -Encoding Unicode
        $out = & $exeSecedit /configure /db $dbPath /cfg $infPath /areas SECURITYPOLICY USER_RIGHTS /quiet 2>&1
        if ($LASTEXITCODE -eq 0) { Say '  secedit account policy + user rights applied OK' 'Green' }
        else { $script:StepFailures++; Say "  secedit exit $LASTEXITCODE : $out" 'Red' }
    }
}

# ------------------------------------------------------------------ 4. Profile-Aware Audit Policy & PowerShell Telemetry
Step 'Audit policy & PowerShell logging'
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'SCENoApplyLegacyAuditPolicy' 1
Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' 'ProcessCreationIncludeCmdLine_Enabled' 1
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging' 1
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging' 'EnableModuleLogging' 1
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames' '*' '*' 'String'

$el = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog'
Set-Reg "$el\Security" 'MaxSize' 196608
foreach ($lg in 'Application', 'System', 'Setup') { Set-Reg "$el\$lg" 'MaxSize' 32768 }
if (-not $isDryRun) {
    try { & $exeWevtutil sl 'Microsoft-Windows-PowerShell/Operational' /ms:67108864 | Out-Null } catch {}
}

if ($isComp) {
    Invoke-StepAction 'enable Success+Failure auditing on all subcategories (Competition mode)' {
        & $exeAuditpol /set /category:* /success:enable /failure:enable | Out-Null
        if ($LASTEXITCODE -ne 0) {
            $cats = '{69979848-797A-11D9-BED3-505054503030},{69979849-797A-11D9-BED3-505054503030},{6997984A-797A-11D9-BED3-505054503030},{6997984B-797A-11D9-BED3-505054503030},{6997984C-797A-11D9-BED3-505054503030},{6997984D-797A-11D9-BED3-505054503030},{6997984E-797A-11D9-BED3-505054503030},{6997984F-797A-11D9-BED3-505054503030},{69979850-797A-11D9-BED3-505054503030}'
            & $exeAuditpol /set /category:$cats /success:enable /failure:enable | Out-Null
        }
    }
} else {
    $subGuids = @(
        '{0CCE9210-69AE-11D9-BED3-505054503030}', # Security State Change
        '{0CCE9211-69AE-11D9-BED3-505054503030}', # Security System Extension
        '{0CCE9212-69AE-11D9-BED3-505054503030}', # System Integrity
        '{0CCE9215-69AE-11D9-BED3-505054503030}', # Logon
        '{0CCE9216-69AE-11D9-BED3-505054503030}', # Logoff
        '{0CCE9217-69AE-11D9-BED3-505054503030}', # Account Lockout
        '{0CCE921B-69AE-11D9-BED3-505054503030}', # Special Logon
        '{0CCE9227-69AE-11D9-BED3-505054503030}', # Other Object Access Events (Scheduled Tasks)
        '{0CCE9228-69AE-11D9-BED3-505054503030}', # Sensitive Privilege Use
        '{0CCE922B-69AE-11D9-BED3-505054503030}', # Process Creation
        '{0CCE922F-69AE-11D9-BED3-505054503030}', # Audit Policy Change
        '{0CCE9230-69AE-11D9-BED3-505054503030}', # Authentication Policy Change
        '{0CCE9235-69AE-11D9-BED3-505054503030}', # User Account Management
        '{0CCE9236-69AE-11D9-BED3-505054503030}', # Computer Account Management
        '{0CCE9237-69AE-11D9-BED3-505054503030}', # Security Group Management
        '{0CCE923F-69AE-11D9-BED3-505054503030}', # Credential Validation
        '{0CCE9240-69AE-11D9-BED3-505054503030}', # Kerberos Service Ticket Operations
        '{0CCE9242-69AE-11D9-BED3-505054503030}'  # Kerberos Authentication Service
    )
    if ($isDC) {
        $subGuids += '{0CCE923B-69AE-11D9-BED3-505054503030}' # Directory Service Access
        $subGuids += '{0CCE923C-69AE-11D9-BED3-505054503030}' # Directory Service Changes
    }
    Invoke-StepAction "enable $($subGuids.Count) high-signal Advanced Audit subcategories (WFP packet floods excluded)" {
        $arg = $subGuids -join ','
        & $exeAuditpol /set /subcategory:$arg /success:enable /failure:enable | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "auditpol exit $LASTEXITCODE" }
    }
}

# ------------------------------------------------------------------ 5. LSA, Credential Protection, UAC, Name-Poisoning & Network Stack
Step 'LSA, credential protection, UAC, name-poisoning & network stack'
$L  = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
$LS = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
$LW = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'
$SY = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'

Set-Reg $L 'RestrictAnonymousSAM' 1
Set-Reg $L 'RestrictAnonymous' 1
Set-Reg $L 'EveryoneIncludesAnonymous' 0
Set-Reg $L 'NoLMHash' 1
Set-Reg $L 'LmCompatibilityLevel' 5
Set-Reg $L 'LimitBlankPasswordUse' 1
Set-Reg $L 'DisableDomainCreds' 1
Set-Reg $L 'ForceGuest' 0
Set-Reg $L 'RunAsPPL' 1
Set-Reg "$L\MSV1_0" 'NTLMMinClientSec' 537395200
Set-Reg "$L\MSV1_0" 'NTLMMinServerSec' 537395200
Set-Reg "$L\MSV1_0" 'allownullsessionfallback' 0
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential' 0
# Note: DisableRestrictedAdmin is intentionally NOT forced to 1 here so AD jump-hosts can use mstsc /restrictedAdmin
# without injecting reusable credentials into target LSASS memory.

Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' 'RequireSignOrSeal' 1
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' 'SealSecureChannel' 1
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' 'SignSecureChannel' 1
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' 'RequireStrongKey' 1
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' 'DisablePasswordChange' 0
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\LDAP' 'LDAPClientIntegrity' 1
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' 'SafeDllSearchMode' 1
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' 'CWDIllegalInDllSearch' 2
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' 'ProtectionMode' 1
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\kernel' 'DisableExceptionChainValidation' 0
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\kernel' 'ObCaseInsensitive' 1
if ($isComp -or $ramGb -lt 32) {
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management' 'ClearPageFileAtShutdown' 1
} else {
    Say "  Skipping ClearPageFileAtShutdown=1 on $ramGb GB RAM server in RealEnv (avoids 15-45 min reboot delays)" 'DarkGray'
}

Set-Reg $SY 'EnableLUA' 1
Set-Reg $SY 'ConsentPromptBehaviorAdmin' 2
Set-Reg $SY 'ConsentPromptBehaviorUser' 0
Set-Reg $SY 'PromptOnSecureDesktop' 1
Set-Reg $SY 'FilterAdministratorToken' 1
Set-Reg $SY 'EnableInstallerDetection' 1
Set-Reg $SY 'EnableSecureUIAPaths' 1
Set-Reg $SY 'EnableVirtualization' 1
Set-Reg $SY 'DisableCAD' 0
Set-Reg $SY 'DontDisplayLastUserName' 1
Set-Reg $SY 'InactivityTimeoutSecs' 900
Set-Reg $SY 'ShutdownWithoutLogon' 0
Set-Reg $SY 'DisableAutomaticRestartSignOn' 1
Set-Reg "$SY\CredSSP\Parameters" 'AllowEncryptionOracle' 0
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation' 'AllowProtectedCreds' 1

$wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
if (-not $isDC) {
    Set-Reg $wl 'CachedLogonsCount' '4' 'String'
    if ($partOfDomain -or $BlockWorkgroupRemoteAdmin -or $isComp) {
        Set-Reg $SY 'LocalAccountTokenFilterPolicy' 0
    } else {
        Say '  [WARN] Workgroup host: skipping LocalAccountTokenFilterPolicy=0 so remote WinRM/SMB local admin stays reachable (pass -BlockWorkgroupRemoteAdmin to enforce).' 'Yellow'
    }
    Set-Reg $LS 'NullSessionPipes' ([string[]]@()) 'MultiString'
    Set-Reg $L 'RestrictRemoteSAM' 'O:BAG:BAD:(A;;RC;;;BA)' 'String'
} else {
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' 'LDAPServerIntegrity' 2
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' 'LdapEnforceChannelBinding' 2
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' 'RefusePasswordChange' 0
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' 'FullSecureChannelProtection' 1
    Set-Reg $L 'SubmitControl' 0
    Remove-RegValue $L 'DsrmAdminLogonBehavior'
    Remove-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' 'VulnerableChannelAllowList'
}

$pnp = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint'
Set-Reg $pnp 'RestrictDriverInstallationToAdministrators' 1
Set-Reg $pnp 'NoWarningNoElevationOnInstall' 0
Set-Reg $pnp 'UpdatePromptSettings' 0
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Providers\LanMan Print Services\Servers' 'AddPrinterDrivers' 1
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Print' 'RpcAuthnLevelPrivacyEnabled' 1
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers' 'DisableWebPnPDownload' 1
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers' 'DisableHTTPPrinting' 1

Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun' 255
Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoAutorun' 1
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer' 'NoAutoplayfornonVolume' 1
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'EnableSmartScreen' 1
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'ShellSmartScreenLevel' 'Block' 'String'
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'DontDisplayNetworkSelectionUI' 1
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'DontEnumerateConnectedUsers' 1
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'BlockDomainPicturePassword' 1
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'AllowDomainPINLogon' 0

Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated' 0
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'EnableUserControl' 0
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'SafeForScripting' 0
Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Attachments' 'SaveZoneInformation' 2
foreach ($uSid in (Get-ChildItem Registry::HKEY_USERS -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' }).PSChildName) {
    Set-Reg "Registry::HKEY_USERS\$uSid\Software\Policies\Microsoft\Windows\Installer" 'AlwaysInstallElevated' 0
    Set-Reg "Registry::HKEY_USERS\$uSid\Software\Microsoft\Windows\CurrentVersion\Policies\Attachments" 'SaveZoneInformation' 2
}

foreach ($side in 'Service', 'Client') {
    Set-Reg "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\$side" 'AllowBasic' 0
    Set-Reg "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\$side" 'AllowUnencryptedTraffic' 0
}
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client' 'AllowDigest' 0
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service' 'DisableRunAs' 1

# Dual-stack name-poisoning & Kerberos encryption hardening (LLMNR, mDNS, WinHttp+WinINET WPAD, NBT-NS, Kerberos AES)
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast' 0
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters' 'EnableMDNS' 0
Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Wpad' 'WpadOverride' 1
Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp' 'DisableWpad' 1
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' 'DisableIPSourceRouting' 2
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters' 'DisableIPSourceRouting' 2
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' 'EnableICMPRedirect' 0
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters' 'NoNameReleaseOnDemand' 1

if (-not $isDC) {
    foreach ($nic in Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter 'IPEnabled = True' -ErrorAction SilentlyContinue) {
        if ($nic.TcpipNetbiosOptions -ne 2) {
            $n2 = $nic
            Invoke-StepAction "disable NetBIOS over TCP/IP on NIC '$($n2.Description)' (via CIM)" {
                $res = Invoke-CimMethod -InputObject $n2 -MethodName SetTcpipNetbios -Arguments @{ TcpipNetbiosOption = [uint32]2 } -ErrorAction Stop
                if ($res.ReturnValue -notin 0, 1) { throw "SetTcpipNetbios returned $($res.ReturnValue)" }
            }
        }
    }
}
if (-not $AllowLegacyKerberosRc4) {
    Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters' 'SupportedEncryptionTypes' 2147483640
}

$hp = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths'
foreach ($share in '\\*\SYSVOL', '\\*\NETLOGON') {
    $sh = $share
    Invoke-StepAction "harden UNC path $sh" { & $exeReg add $hp /v $sh /t REG_SZ /d 'RequireMutualAuthentication=1, RequireIntegrity=1' /f | Out-Null }
}

$wlKey = Get-Item -LiteralPath $wl -ErrorAction SilentlyContinue
if ($wlKey -and $wlKey.GetValue('DefaultPassword', $null)) {
    Save-Evidence "Winlogon DefaultPassword found for '$($wlKey.GetValue('DefaultUserName', ''))'"
    Say "  [WARN] Winlogon stored a plaintext DefaultPassword (saved to forensics-evidence.txt)" 'Yellow'
}
Remove-RegValue $wl 'DefaultPassword'
if ($wlKey -and [string]$wlKey.GetValue('AutoAdminLogon', '') -eq '1') { Set-Reg $wl 'AutoAdminLogon' '0' 'String' }

# ------------------------------------------------------------------ 6. Modern TLS / SCHANNEL & .NET Strong Crypto
Step 'Modern TLS / SCHANNEL & .NET strong cryptography'
$sch = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL'
foreach ($proto in 'Multi-Protocol Unified Hello', 'PCT 1.0', 'SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1') {
    foreach ($side in 'Client', 'Server') {
        Set-Reg "$sch\Protocols\$proto\$side" 'Enabled' 0
        Set-Reg "$sch\Protocols\$proto\$side" 'DisabledByDefault' 1
    }
}
foreach ($side in 'Client', 'Server') {
    Set-Reg "$sch\Protocols\TLS 1.2\$side" 'Enabled' 1
    Set-Reg "$sch\Protocols\TLS 1.2\$side" 'DisabledByDefault' 0
}
foreach ($weakC in 'NULL', 'DES 56/56', 'RC2 40/128', 'RC2 56/128', 'RC2 128/128', 'RC4 40/128', 'RC4 56/128', 'RC4 64/128', 'RC4 128/128', 'Triple DES 168') {
    Set-Reg "$sch\Ciphers\$weakC" 'Enabled' 0
}
Set-Reg "$sch\Hashes\MD5" 'Enabled' 0

foreach ($nf in @(
    'HKLM:\SOFTWARE\Microsoft\.NETFramework\v2.0.50727',
    'HKLM:\SOFTWARE\Wow6432Node\Microsoft\.NETFramework\v2.0.50727',
    'HKLM:\SOFTWARE\Microsoft\.NETFramework\v4.0.30319',
    'HKLM:\SOFTWARE\Wow6432Node\Microsoft\.NETFramework\v4.0.30319'
)) {
    Set-Reg $nf 'SchUseStrongCrypto' 1
    Set-Reg $nf 'SystemDefaultTlsVersions' 1
}

# ------------------------------------------------------------------ 7. Firewall (Critical Services Pre-Allow), Defender & Valid 16-Rule ASR Matrix
Step 'Windows Firewall (repair sabotaged dependencies + critical pre-allow + enable profiles)'
$mpsKey  = 'HKLM:\SYSTEM\CurrentControlSet\Services\MpsSvc'
$mpsItem = Get-Item -LiteralPath $mpsKey -ErrorAction SilentlyContinue
$dep     = if ($mpsItem) { @($mpsItem.GetValue('DependOnService', $null) | Where-Object { $_ }) } else { @() }
$extra   = @($dep | Where-Object { $_ -notin 'mpsdrv', 'bfe', 'nsi' })
if ($extra.Count) {
    $keep = @($dep | Where-Object { $_ -in 'mpsdrv', 'bfe', 'nsi' })
    foreach ($need in 'mpsdrv', 'bfe') { if ($keep -notcontains $need) { $keep += $need } }
    Invoke-StepAction "repair MpsSvc DependOnService (removed $($extra -join ', '))" {
        Set-ItemProperty -LiteralPath $mpsKey -Name DependOnService -Value ([string[]]$keep) -Type MultiString -ErrorAction Stop
    }
}
foreach ($pair in @(@('MpsSvc', 'NT Authority\LocalService'), @('BFE', 'NT AUTHORITY\LocalService'))) {
    $k      = "HKLM:\SYSTEM\CurrentControlSet\Services\$($pair[0])"
    $svcReg = Get-Item -LiteralPath $k -ErrorAction SilentlyContinue
    $on     = if ($svcReg) { $svcReg.GetValue('ObjectName', $null) } else { $null }
    if ($on -and ($on -replace '^(?i)NT AUTHORITY\\', '') -ne ($pair[1] -replace '^(?i)NT AUTHORITY\\', '')) {
        $acct = $pair[1]
        Invoke-StepAction "restore $($pair[0]) ObjectName to $acct (was '$on')" {
            Set-ItemProperty -LiteralPath $k -Name ObjectName -Value $acct -ErrorAction Stop
        }
    }
}
foreach ($fs in 'BFE', 'MpsSvc') {
    $svc = Get-Service -Name $fs -ErrorAction SilentlyContinue
    if ($svc -and ($svc.StartType -ne 'Automatic' -or $svc.Status -ne 'Running')) {
        Invoke-StepAction "set $fs Automatic and Running" {
            Set-Service -Name $fs -StartupType Automatic -ErrorAction Stop
            Start-Service -Name $fs -ErrorAction Stop
        }
    }
}

$fwGroups = @(
    @{ Keys = @('rdp', 'remotedesktop', 'remote-desktop', 'termservice'); Group = 'Remote Desktop' }
    @{ Keys = @('iis', 'web', 'http', 'https', 'w3svc', 'webserver');      Group = 'World Wide Web Services (HTTP)' }
    @{ Keys = @('iis', 'web', 'https', 'webserver');                       Group = 'Secure World Wide Web Services (HTTPS)' }
    @{ Keys = @('ftp', 'ftpsvc');                                          Group = 'FTP Server' }
    @{ Keys = @('smb', 'fileshare', 'file-sharing', 'filesharing', 'print', 'spooler'); Group = 'File and Printer Sharing' }
    @{ Keys = @('dns');                                                    Group = 'DNS Service' }
    @{ Keys = @('dhcp');                                                   Group = 'DHCP Server' }
    @{ Keys = @('ad', 'activedirectory', 'ad-ds', 'adds', 'ldap', 'domain'); Group = 'Active Directory Domain Services' }
    @{ Keys = @('winrm', 'remoting', 'powershell-remoting');               Group = 'Windows Remote Management' }
    @{ Keys = @('snmp');                                                   Group = 'SNMP Service' }
)
foreach ($entry in $fwGroups) {
    if (-not (Test-CriticalService $entry.Keys)) { continue }
    $grp   = $entry.Group
    $rules = @(Get-NetFirewallRule -DisplayGroup $grp -Direction Inbound -ErrorAction SilentlyContinue)
    if ($grp -eq 'FTP Server' -and -not $rules.Count) {
        $rules = @(Get-NetFirewallRule -Direction Inbound -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(?i)FTPSVC' -or $_.DisplayName -match '^(?i)FTP Server' })
    }
    if ($rules.Count -and -not @($rules | Where-Object { "$($_.Enabled)" -eq 'True' }).Count) {
        Invoke-StepAction "pre-enable inbound firewall rules for critical service '$grp'" {
            $rules | Enable-NetFirewallRule -ErrorAction Stop
        }
    }
}
if (Test-CriticalService @('ssh', 'sshd', 'openssh')) {
    $sshRules = @(Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue)
    if (-not $sshRules.Count) {
        $sshRules = @(Get-NetFirewallRule -DisplayGroup 'OpenSSH Server' -Direction Inbound -ErrorAction SilentlyContinue)
    }
    if ($sshRules.Count -and -not @($sshRules | Where-Object { "$($_.Enabled)" -eq 'True' }).Count) {
        Invoke-StepAction "pre-enable inbound firewall rule for critical service 'OpenSSH Server'" {
            $sshRules | Enable-NetFirewallRule -ErrorAction Stop
        }
    }
}

Invoke-StepAction 'enable Domain/Private/Public Firewall profiles (Block inbound, LogBlocked=True)' {
    Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Allow -LogBlocked True -LogAllowed ([bool]$isComp) -LogMaxSizeKilobytes 16384 -ErrorAction Stop
}
foreach ($pp in 'DomainProfile', 'PrivateProfile', 'StandardProfile', 'PublicProfile') {
    $k = Get-Item -LiteralPath "HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\$pp" -ErrorAction SilentlyContinue
    if ($k -and $null -ne $k.GetValue('EnableFirewall', $null)) { Set-Reg "HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\$pp" 'EnableFirewall' 1 }
    if ($k -and $k.GetValue('DefaultInboundAction', $null) -eq 0) { Set-Reg "HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\$pp" 'DefaultInboundAction' 1 }
}

Step 'Microsoft Defender & Attack Surface Reduction (ASR)'
$wdFeat = Get-WindowsFeature -Name Windows-Defender -ErrorAction SilentlyContinue
if ($wdFeat -and -not $wdFeat.Installed) {
    if ([string]$wdFeat.InstallState -eq 'Removed') {
        Say '  [WARN] Defender feature files removed; reinstall with Install-WindowsFeature Windows-Defender -Source <media>\sources\sxs' 'Red'
    } else {
        Invoke-StepAction 'reinstall Windows-Defender feature' { Install-WindowsFeature Windows-Defender -ErrorAction Stop | Out-Null }
    }
}
$dp = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'
Remove-RegValue $dp 'DisableAntiSpyware'
Remove-RegValue $dp 'DisableAntiVirus'
foreach ($n in 'DisableRealtimeMonitoring', 'DisableBehaviorMonitoring', 'DisableOnAccessProtection', 'DisableScanOnRealtimeEnable', 'DisableIOAVProtection', 'DisableScriptScanning') {
    Remove-RegValue "$dp\Real-Time Protection" $n
}
$tsda = Get-Item -LiteralPath "$dp\Threats\ThreatSeverityDefaultAction" -ErrorAction SilentlyContinue
if ($tsda) {
    foreach ($lvl in $tsda.GetValueNames()) {
        if ([string]$tsda.GetValue($lvl) -in '6', '9') { Remove-RegValue "$dp\Threats\ThreatSeverityDefaultAction" $lvl }
    }
}
$wd = Get-Service -Name WinDefend -ErrorAction SilentlyContinue
if ($wd -and $wd.Status -ne 'Running' -and -not $isDryRun) {
    Invoke-StepAction 'start WinDefend service' { Start-Service WinDefend -ErrorAction Stop }
}
$defReady = $isDryRun
for ($i = 0; $i -lt 20 -and -not $defReady; $i++) {
    $st = Get-MpComputerStatus -ErrorAction SilentlyContinue
    if ($st -and $st.AMServiceEnabled) { $defReady = $true } else { Start-Sleep 2 }
}
if ($defReady) {
    Invoke-StepAction 'enable Defender RealTime, Behavior, IOAV, Script, BlockAtFirstSeen, PUA, NetworkProtection & Cloud MAPS' {
        Set-MpPreference -DisableRealtimeMonitoring $false -DisableBehaviorMonitoring $false -DisableIOAVProtection $false -DisableScriptScanning $false -DisableBlockAtFirstSeen $false -PUAProtection Enabled -EnableNetworkProtection Enabled -MAPSReporting Advanced -SubmitSamplesConsent SendSafeSamples -ErrorAction Stop
    }
    $curPref = Get-MpPreference -ErrorAction SilentlyContinue
    if (-not $isComp -and $curPref -and [int]$curPref.EnableControlledFolderAccess -eq 0) {
        Invoke-StepAction 'enable Defender Controlled Folder Access in AuditMode (non-breaking telemetry)' {
            Set-MpPreference -EnableControlledFolderAccess AuditMode -ErrorAction Stop
        }
    }
    $asrLowFp = @(
        '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2', # Block credential stealing from LSASS
        'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550', # Block executable content from email client and webmail
        '5beb7efe-fd9a-4556-801d-275e5ffc04cc', # Block obfuscated scripts
        'd3e037e1-3eb8-44c8-a917-57927947596d', # Block JS/VBS launching downloaded executables
        'd4f940ab-401b-4efc-aadc-ad5f3c50688a', # Block Office child processes
        '3b576869-a4ec-4529-8536-b80a7769e899', # Block Office creating executable content
        '75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84', # Block Office process injection
        '26190899-1602-49e8-8b27-eb1d0a1ce869', # Block Outlook child processes
        '92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b', # Block Win32 API calls from Office macros
        '7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c', # Block Adobe Reader child processes
        'e6db77e5-3df2-4cf1-b95a-636979351e5b', # Block WMI persistence
        'b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4', # Block untrusted/unsigned USB executables
        '56a863a9-875e-4185-98a7-b882c64b5ce5'  # Block abuse of exploited vulnerable signed drivers
    )
    $asrHighFriction = @(
        'd1e49aac-8f56-4280-b9ba-993a6d77406c', # Block PSExec/WMI process creation (full 36-char GUID)
        '01443614-cd74-433a-b99e-2ecdc07bfc25', # Block executables unless prevalence/age/trusted list met
        'c1db55ab-c21a-4637-bb3f-a12568109d35'  # Advanced protection against ransomware
    )
    $hfAction = if ($isComp) { 'Enabled' } else { 'AuditMode' }
    Invoke-StepAction "configure $($asrLowFp.Count) ASR rules in Enabled (Block) + $($asrHighFriction.Count) high-friction rules in $hfAction" {
        Add-MpPreference -AttackSurfaceReductionRules_Ids $asrLowFp -AttackSurfaceReductionRules_Actions @($asrLowFp | ForEach-Object { 'Enabled' }) -ErrorAction Stop
        Add-MpPreference -AttackSurfaceReductionRules_Ids $asrHighFriction -AttackSurfaceReductionRules_Actions @($asrHighFriction | ForEach-Object { $hfAction }) -ErrorAction Stop
    }
    $ex = Get-MpPreference -ErrorAction SilentlyContinue
    if ($ex) {
        foreach ($extItem in @($ex.ExclusionExtension) | Where-Object { $_ -and $_.TrimStart('.') -match '^(?i)(exe|dll|ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|hta|scr|com|msi|sys|cpl|lnk|jar)$' }) {
            $e2 = $extItem
            Invoke-StepAction "remove dangerous Defender extension exclusion '$e2'" { Remove-MpPreference -ExclusionExtension $e2 -ErrorAction Stop }
        }
        foreach ($kind in 'ExclusionPath', 'ExclusionProcess') {
            foreach ($x in @($ex.$kind) | Where-Object { $_ -and $_ -match '(?i)\.(exe|dll|ps1|bat|cmd|vbs|js|scr|sys|com|hta)$' -and $_ -notmatch $engineRx }) {
                # Bare filenames in ExclusionProcess (e.g. 'sqlservr.exe') fail Test-Path; only auto-remove path-qualified unsigned/missing binaries
                if ($kind -eq 'ExclusionProcess' -and $x -notmatch '[\\/]') {
                    Say "  [WARN] Bare-name Defender ExclusionProcess '$x' left for manual review" 'Yellow'
                    continue
                }
                if ($x -match '[*?]') {
                    Say "  [WARN] Wildcard Defender $kind '$x' left for manual review" 'Yellow'
                    continue
                }
                $xe = [Environment]::ExpandEnvironmentVariables($x)
                if ((Test-Path -LiteralPath $xe) -and (Get-SigStatusSafe $xe) -in 'Valid', 'Unknown') { continue }
                $x2 = $x; $k2 = $kind
                Invoke-StepAction "remove unsigned/missing Defender $k2 '$x2'" { $sp = @{ $k2 = $x2; ErrorAction = 'Stop' }; Remove-MpPreference @sp }
            }
        }
        foreach ($x in @($ex.ExclusionPath) | Where-Object { $_ -match '^[A-Za-z]:\\?$' }) {
            $x2 = $x
            Invoke-StepAction "remove full-drive Defender exclusion '$x2'" { Remove-MpPreference -ExclusionPath $x2 -ErrorAction Stop }
        }
    }
} else {
    Say '  [WARN] WinDefend is not yet fully active (reboot and re-run after clearing DisableAntiSpyware).' 'Yellow'
}

# ------------------------------------------------------------------ 8. SMB, RDP, Updates & Optional Features
Step 'SMB, Remote Desktop, Windows Update & risky optional features'
$rejectUnenc = [bool]$StrictSmbEncryption
Invoke-StepAction "configure SMB server (SMBv1 off, signing on, EncryptData=True, RejectUnencryptedAccess=$rejectUnenc)" {
    Set-SmbServerConfiguration -EnableSMB1Protocol $false -RequireSecuritySignature $true -EnableSecuritySignature $true -EncryptData $true -RejectUnencryptedAccess $rejectUnenc -Force -ErrorAction Stop
}
Invoke-StepAction 'require SMB client signing (Set-SmbClientConfiguration)' {
    Set-SmbClientConfiguration -RequireSecuritySignature $true -EnableSecuritySignature $true -Force -ErrorAction Stop
}
Set-Reg $LS 'DisableCompression' 1
Set-Reg $LW 'RequireSecuritySignature' 1
Set-Reg $LW 'EnableSecuritySignature' 1
Set-Reg $LW 'EnablePlainTextPassword' 0
Set-Reg $LW 'AllowInsecureGuestAuth' 0
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation' 'AllowInsecureGuestAuth' 0

$mrx20 = Get-Item -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb20' -ErrorAction SilentlyContinue
if ($mrx20 -and $mrx20.GetValue('Start', $null) -eq 4) { Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb20' 'Start' 2 }

$ts  = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
$tsp = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
Set-Reg "$ts\WinStations\RDP-Tcp" 'UserAuthentication' 1
Set-Reg "$ts\WinStations\RDP-Tcp" 'SecurityLayer' 2
Set-Reg "$ts\WinStations\RDP-Tcp" 'MinEncryptionLevel' 3
Set-Reg $tsp 'DisablePasswordSaving' 1
Set-Reg $tsp 'fPromptForPassword' 1
Set-Reg $tsp 'fDisableCdm' 1
Set-Reg $tsp 'fEncryptRPCTraffic' 1
Set-Reg $tsp 'MinEncryptionLevel' 3
Set-Reg $tsp 'UserAuthentication' 1
Set-Reg $tsp 'SecurityLayer' 2
Set-Reg $tsp 'fAllowUnsolicited' 0
Set-Reg $tsp 'fAllowToGetHelp' 0
Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' 'fAllowToGetHelp' 0

# Windows Update (AUOptions=3 on Servers in RealEnv prevents unexpected production reboots; clears Update pauses)
$wu = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
$auMode = if ($isComp) { 4 } else { 3 }
Set-Reg "$wu\AU" 'NoAutoUpdate' 0
Set-Reg "$wu\AU" 'AUOptions' $auMode
Remove-RegValue $wu 'DisableWindowsUpdateAccess'
Remove-RegValue $wu 'SetDisableUXWUAccess'
Remove-RegValue $wu 'DoNotConnectToWindowsUpdateInternetLocations'
Remove-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoWindowsUpdate'
foreach ($pv in 'PauseUpdatesExpiryTime', 'PauseFeatureUpdatesEndTime', 'PauseQualityUpdatesEndTime') {
    Remove-RegValue 'HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings' $pv
}
foreach ($svc in 'wuauserv', 'UsoSvc', 'BITS') {
    $s = Get-Service -Name $svc -ErrorAction SilentlyContinue
    if ($s -and $s.StartType -eq 'Disabled') { Invoke-StepAction "restore $svc from Disabled to Manual" { Set-Service -Name $svc -StartupType Manual -ErrorAction Stop } }
}

if (-not $SkipFeatures) {
    $hasSrvMgr = [bool](Get-Command -Name Get-WindowsFeature -ErrorAction SilentlyContinue)
    $srvMap = @(
        @{ Srv = 'FS-SMB1';       Opt = 'SMB1Protocol' },
        @{ Srv = 'PowerShell-V2'; Opt = 'MicrosoftWindowsPowerShellV2Root' },
        @{ Srv = 'PowerShell-V2'; Opt = 'MicrosoftWindowsPowerShellV2' },
        @{ Srv = 'Telnet-Client'; Opt = 'TelnetClient' },
        @{ Srv = 'TFTP-Client';   Opt = 'TFTP' }
    )
    $handledSrv = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($item in $srvMap) {
        if ($hasSrvMgr) {
            if ($handledSrv.Add($item.Srv)) {
                $wf = Get-WindowsFeature -Name $item.Srv -ErrorAction SilentlyContinue
                if ($wf -and $wf.Installed) {
                    $fnS = $item.Srv
                    Invoke-StepAction "uninstall risky Server feature $fnS" { Uninstall-WindowsFeature -Name $fnS -Restart:$false -ErrorAction Stop | Out-Null }
                }
            }
        } else {
            $feat = Get-WindowsOptionalFeature -Online -FeatureName $item.Opt -ErrorAction SilentlyContinue
            if ($feat -and $feat.State -eq 'Enabled') {
                $fn = $item.Opt
                Invoke-StepAction "disable risky optional feature $fn" { Disable-WindowsOptionalFeature -Online -FeatureName $fn -NoRestart -ErrorAction Stop | Out-Null }
            }
        }
    }
    if (Test-Path -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10') {
        Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10' 'Start' 4
    }
}

# ------------------------------------------------------------------ 9. Boot Options, Exploit Protection, Services, DNS & IIS
Step 'Boot integrity, services & role hardening (DNS/IIS)'
$bcd = & $exeBcdedit /enum '{current}' 2>$null
foreach ($bk in 'debug', 'bootdebug', 'testsigning', 'nointegritychecks') {
    if ($bcd | Select-String -Pattern "^\s*$bk\s+Yes") {
        $bFlag = $bk
        Invoke-StepAction "disable boot option $bFlag" { & $exeBcdedit /set '{current}' $bFlag off | Out-Null; if ($LASTEXITCODE -ne 0) { throw "bcdedit exit $LASTEXITCODE" } }
    }
}

if ($ExploitProtection) {
    Invoke-StepAction 'enable system Exploit Protection (DEP, CFG, SEHOP, BottomUp, HighEntropy)' {
        Set-ProcessMitigation -System -Enable DEP, CFG, SEHOP, BottomUp, HighEntropy -ErrorAction Stop
    }
}

$mustRun = [ordered]@{ 'EventLog' = 'Automatic'; 'MpsSvc' = 'Automatic'; 'BFE' = 'Automatic'; 'LanmanWorkstation' = 'Automatic' }
if ($isDC) {
    foreach ($n in 'NTDS', 'ADWS', 'Kdc', 'Netlogon', 'LanmanServer', 'W32Time', 'DFSR', 'DNS') {
        if (Get-Service -Name $n -ErrorAction SilentlyContinue) { $mustRun[$n] = 'Automatic' }
    }
}
if ($script:ReadmeState -and $script:ReadmeState.Status -in 'README_OK', 'README_PARTIAL') {
    foreach ($n in @($script:ReadmeState.ServiceNames)) {
        if ($n -and (Get-Service -Name $n -ErrorAction SilentlyContinue)) { $mustRun[$n] = 'Automatic' }
    }
}
foreach ($n in @($mustRun.Keys)) {
    $s = Get-Service -Name $n -ErrorAction SilentlyContinue
    if ($s -and ($s.StartType -eq 'Disabled' -or $s.Status -ne 'Running')) {
        $n2 = $n; $m2 = $mustRun[$n]
        Invoke-StepAction "ensure required service $n2 is $m2 and Running" {
            try { Set-Service -Name $n2 -StartupType $m2 -ErrorAction Stop }
            catch { Set-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$n2" -Name Start -Value 2 -ErrorAction Stop }
            Start-Service -Name $n2 -ErrorAction Stop
        }
    }
}

if (-not $KeepServices) {
    $offList = [ordered]@{ 'RemoteRegistry' = 'Remote Registry'; 'SSDPSRV' = 'SSDP Discovery'; 'upnphost' = 'UPnP Device Host'; 'simptcp' = 'Simple TCP/IP Services' }
    if (-not (Test-CriticalService @('webdav', 'webclient'))) {
        $offList['WebClient'] = 'WebClient (WebDAV client relay risk)'
    }
    if ($isDC) {
        $sharedPrinters = @(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Printers' -ErrorAction SilentlyContinue | Where-Object { ([int]$_.GetValue('Attributes', 0) -band 0x8) -ne 0 })
        if (-not $sharedPrinters.Count -and -not (Test-CriticalService @('print', 'printing', 'spooler'))) {
            $offList['Spooler'] = 'Print Spooler (DC without shared printers)'
        }
    }
    foreach ($n in @($offList.Keys)) {
        $protectedByReadme = $script:ReadmeState -and (
            @($script:ReadmeState.ServiceNames | Where-Object { $_ -ieq $n }).Count -gt 0 -or
            ($script:ReadmeState.PSObject.Properties['ConflictedServices'] -and @($script:ReadmeState.ConflictedServices | Where-Object { $_ -ieq $n }).Count -gt 0)
        )
        if ($protectedByReadme) {
            Say "  Preserving README-referenced service $n" 'DarkGray'
            continue
        }
        $s = Get-Service -Name $n -ErrorAction SilentlyContinue
        if ($s -and ($s.StartType -ne 'Disabled' -or $s.Status -ne 'Stopped')) {
            $n2 = $n
            Invoke-StepAction "disable $($offList[$n]) ($n2)" { Stop-Service -Name $n2 -Force -ErrorAction SilentlyContinue; Set-Service -Name $n2 -StartupType Disabled -ErrorAction Stop }
        }
    }
}

if (Get-Service -Name DNS -ErrorAction SilentlyContinue) {
    foreach ($z in Get-DnsServerZone -ErrorAction SilentlyContinue | Where-Object { -not $_.IsAutoCreated -and $_.ZoneName -ne 'TrustAnchors' -and $_.ZoneType -eq 'Primary' }) {
        $zn = $z.ZoneName
        if ($z.SecureSecondaries -eq 'TransferAnyServer') { Invoke-StepAction "DNS zone $zn : restrict zone transfers to name servers" { Set-DnsServerPrimaryZone -Name $zn -SecureSecondaries TransferToZoneNameServer -ErrorAction Stop } }
        if ($z.IsDsIntegrated -and $z.DynamicUpdate -eq 'NonsecureAndSecure') { Invoke-StepAction "DNS zone $zn : secure dynamic updates only" { Set-DnsServerPrimaryZone -Name $zn -DynamicUpdate Secure -ErrorAction Stop } }
    }
    $c = Get-DnsServerCache -ErrorAction SilentlyContinue
    if ($c -and -not $c.EnablePollutionProtection) { Invoke-StepAction 'enable DNS cache pollution protection' { Set-DnsServerCache -PollutionProtection $true -ErrorAction Stop } }
    $gq = Get-DnsServerGlobalQueryBlockList -ErrorAction SilentlyContinue
    if ($gq -and -not $gq.Enable) { Invoke-StepAction 'enable DNS global query block list (wpad, isatap)' { Set-DnsServerGlobalQueryBlockList -Enable $true -ErrorAction Stop } }
    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\DNS\Parameters' 'TcpReceivePacketSize' 65280
}

if (Get-Service -Name W3SVC -ErrorAction SilentlyContinue) {
    Import-Module WebAdministration -ErrorAction SilentlyContinue
    foreach ($site in Get-ChildItem IIS:\Sites -ErrorAction SilentlyContinue) {
        $ps = "IIS:\Sites\$($site.Name)"
        if ($site.Bindings.Collection | Where-Object { $_.protocol -like 'http*' }) {
            $db = Get-WebConfigurationProperty -Filter /system.webServer/directoryBrowse -Name enabled -PSPath $ps -ErrorAction SilentlyContinue
            if ($null -ne $db -and $db.PSObject.Properties['Value']) { $db = $db.Value }
            if ($db -eq $true) { Invoke-StepAction "IIS $($site.Name): disable directory browsing" { Set-WebConfigurationProperty -Filter /system.webServer/directoryBrowse -Name enabled -Value $false -PSPath $ps -ErrorAction Stop } }
            $em = Get-WebConfigurationProperty -Filter /system.webServer/httpErrors -Name errorMode -PSPath $ps -ErrorAction SilentlyContinue
            if ($null -ne $em -and $em.PSObject.Properties['Value']) { $em = $em.Value }
            if ([string]$em -match '^Detailed') { Invoke-StepAction "IIS $($site.Name): set custom error pages" { Set-WebConfigurationProperty -Filter /system.webServer/httpErrors -Name errorMode -Value 'Custom' -PSPath $ps -ErrorAction Stop } }
        }
        if (-not $site.logFile.enabled) { Invoke-StepAction "IIS $($site.Name): enable logging" { Set-ItemProperty $ps -Name logFile.enabled -Value $true -ErrorAction Stop } }
    }
    try {
        $rsh = Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter 'system.webServer/security/requestFiltering' -Name 'removeServerHeader' -ErrorAction SilentlyContinue
        if ($rsh -and -not $rsh.Value) { Invoke-StepAction 'IIS: enable removeServerHeader' { Set-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter 'system.webServer/security/requestFiltering' -Name 'removeServerHeader' -Value $true -ErrorAction Stop } }
        $xpb = Get-WebConfiguration -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter "system.webServer/httpProtocol/customHeaders/add[@name='X-Powered-By']" -ErrorAction SilentlyContinue
        if ($xpb) { Invoke-StepAction 'IIS: remove X-Powered-By header' { Remove-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter 'system.webServer/httpProtocol/customHeaders' -Name '.' -AtElement @{ name = 'X-Powered-By' } -ErrorAction Stop } }
    } catch {}
}

# ------------------------------------------------------------------ 10. Server 2022 IE ESC, DNS/DHCP Roles & Active Directory Domain Integrity
Step 'Server 2022 roles (IE ESC, DNS plugin check, DHCP & AD DS / SYSVOL / Default GPO integrity)'
if (-not $isServerCore) {
    foreach ($escId in '{A509B1A7-37EF-4b3f-8CFC-4F3A74704073}', '{A509B1A8-37EF-4b3f-8CFC-4F3A74704073}') {
        $escKey = "HKLM:\SOFTWARE\Microsoft\Active Setup\Installed Components\$escId"
        if (Test-Path -LiteralPath $escKey) { Set-Reg $escKey 'IsInstalled' 1 }
    }
}

$dnsParV = 'HKLM:\SYSTEM\CurrentControlSet\Services\DNS\Parameters'
if (Test-Path -LiteralPath $dnsParV) {
    $pluginDll = (Get-ItemProperty -LiteralPath $dnsParV -ErrorAction SilentlyContinue).ServerLevelPluginDll
    if ($pluginDll) {
        Save-Evidence "DNS ServerLevelPluginDll loaded: $pluginDll"
        Say "  [WARN] DNS Server loads ServerLevelPluginDll: $pluginDll (DnsAdmins attack vector - review/remove manually)" 'Red'
    }
}

if (Get-Service -Name DHCPServer -ErrorAction SilentlyContinue) {
    try {
        $dl = Get-DhcpServerAuditLog -ErrorAction Stop
        if ($dl -and -not $dl.Enable) { Invoke-StepAction 'enable DHCP Server audit logging' { Set-DhcpServerAuditLog -Enable $true -ErrorAction Stop } }
        $dn = Get-DhcpServerv4DnsSetting -ErrorAction Stop
        if ($dn -and -not $dn.NameProtection) { Invoke-StepAction 'enable DHCPv4 Name Protection' { Set-DhcpServerv4DnsSetting -NameProtection $true -ErrorAction Stop } }
    } catch {
        Say "  FAILED hardening DHCP Server role: $($_.Exception.Message)" 'Red'
    }
}

if ($isDC) {
    if (-not $canEditDomain) {
        Say '  [INFO] Skipping domain-wide AD/GPO/share edits on DC in RealEnv (pass -AllowDomainChanges to apply).' 'DarkGray'
    } else {
    try {
        Import-Module ActiveDirectory -ErrorAction Stop
        Import-Module GroupPolicy -ErrorAction SilentlyContinue
        $domObj = Get-ADDomain -ErrorAction Stop

        try {
            $dsPath = "CN=Directory Service,CN=Windows NT,CN=Services,$((Get-ADRootDSE -ErrorAction Stop).configurationNamingContext)"
            $dsh    = (Get-ADObject -Identity $dsPath -Properties dsHeuristics -ErrorAction Stop).dsHeuristics
            if ($dsh -and $dsh.Length -ge 7 -and $dsh[6] -eq '2') {
                $newDsh = $dsh.Substring(0, 6) + '0' + $dsh.Substring(7)
                Record-AdBefore ([pscustomobject]@{ Kind = 'ad_attr'; Target = $dsPath; Attr = 'dsHeuristics'; Value = $dsh })
                Invoke-StepAction "clear anonymous LDAP in dsHeuristics ('$dsh' -> '$newDsh')" {
                    if ($newDsh -match '^0+$') { Set-ADObject -Identity $dsPath -Clear dsHeuristics -ErrorAction Stop }
                    else { Set-ADObject -Identity $dsPath -Replace @{ dsHeuristics = $newDsh } -ErrorAction Stop }
                }
            }
        } catch { Say "  FAILED AD dsHeuristics check: $($_.Exception.Message)" 'Red' }

        try {
            $maq = (Get-ADObject -Identity $domObj.DistinguishedName -Properties 'ms-DS-MachineAccountQuota' -ErrorAction Stop).'ms-DS-MachineAccountQuota'
            if ($maq -gt 0) {
                Record-AdBefore ([pscustomobject]@{ Kind = 'ad_attr'; Target = $domObj.DistinguishedName; Attr = 'ms-DS-MachineAccountQuota'; Value = [int]$maq })
                Invoke-StepAction "set ms-DS-MachineAccountQuota ($maq -> 0) to prevent unauthorized domain joins" {
                    Set-ADDomain -Identity $domObj -Replace @{ 'ms-DS-MachineAccountQuota' = 0 } -ErrorAction Stop
                }
            }
        } catch { Say "  FAILED MachineAccountQuota check: $($_.Exception.Message)" 'Red' }

        try {
            $pw2k = Get-ADGroup -Identity 'S-1-5-32-554' -Properties member -ErrorAction Stop
            foreach ($m in @($pw2k.member | Where-Object { $_ -match '^CN=(S-1-1-0|S-1-5-7),' })) {
                $m2 = $m
                Record-AdBefore ([pscustomobject]@{ Kind = 'pw2k_member'; Target = 'S-1-5-32-554'; Value = $m2 })
                Invoke-StepAction "remove $($m2 -split ',' | Select-Object -First 1) from Pre-Windows 2000 Compatible Access" {
                    Set-ADGroup -Identity $pw2k -Remove @{ member = $m2 } -ErrorAction Stop
                }
            }
        } catch { Say "  FAILED Pre-Windows 2000 Compatible Access cleanup: $($_.Exception.Message)" 'Red' }

        $rbin = Get-ADOptionalFeature -Filter "Name -eq 'Recycle Bin Feature'" -ErrorAction SilentlyContinue
        if ($rbin -and -not @($rbin.EnabledScopes).Count) {
            if ($EnableAdRecycleBin) {
                Invoke-StepAction 'enable forest-wide Active Directory Recycle Bin' {
                    Enable-ADOptionalFeature -Identity $rbin -Scope ForestOrConfigurationSet -Target (Get-ADForest).Name -Confirm:$false -ErrorAction Stop
                }
            } else {
                Say '  [INFO] AD Recycle Bin is disabled; pass -EnableAdRecycleBin to enable (irreversible forest change).' 'DarkGray'
            }
        }

        $dcOu        = "OU=Domain Controllers,$($domObj.DistinguishedName)"
        $secCse      = '[{827D319E-6EAC-11D2-A4EA-00C04F79F83A}{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}]'
        $applyGuid   = 'edacfd8f-ffb3-11d1-b41d-00a0c968f939'
        $authAcct    = try { ((New-Object System.Security.Principal.SecurityIdentifier('S-1-5-11')).Translate([System.Security.Principal.NTAccount]).Value -split '\\')[-1] } catch { 'Authenticated Users' }
        foreach ($pair in @(@('31B2F340-016D-11D2-945F-00C04FB984F9', $domObj.DistinguishedName), @('6AC1786C-016F-11D2-945F-00C04FB984F9', $dcOu))) {
            $gId  = $pair[0]; $tgt = $pair[1]
            $gpo  = Get-GPO -Guid $gId -ErrorAction SilentlyContinue
            if (-not $gpo) { Say "  [WARN] Default GPO {$gId} is missing; rebuild with dcgpofix /target:both" 'Red'; continue }
            $gn   = $gpo.DisplayName
            $gDN  = "CN={$gId},CN=Policies,CN=System,$($domObj.DistinguishedName)"
            if ([string]$gpo.GpoStatus -ne 'AllSettingsEnabled') {
                $g2 = $gpo
                Record-AdBefore ([pscustomobject]@{ Kind = 'gpo_status'; Target = $gId; Value = [string]$gpo.GpoStatus })
                Invoke-StepAction "GPO '$gn': set GpoStatus to AllSettingsEnabled (was $($gpo.GpoStatus))" { $g2.GpoStatus = 'AllSettingsEnabled' }
            }
            $lk = @((Get-GPInheritance -Target $tgt -ErrorAction Stop).GpoLinks | Where-Object { $_.GpoId -eq $gpo.Id })
            if (-not $lk.Count) {
                $g2 = $gpo
                Record-AdBefore ([pscustomobject]@{ Kind = 'gpo_link_created'; Target = $gId; Value = $tgt })
                Invoke-StepAction "GPO '$gn': restore missing link on $tgt" { New-GPLink -Guid $g2.Id -Target $tgt -LinkEnabled Yes -ErrorAction Stop | Out-Null }
            } elseif (-not $lk[0].Enabled) {
                $g2 = $gpo
                Record-AdBefore ([pscustomobject]@{ Kind = 'gpo_link_enabled'; Target = $gId; Value = $tgt; Prior = 'No' })
                Invoke-StepAction "GPO '$gn': re-enable link on $tgt" { Set-GPLink -Guid $g2.Id -Target $tgt -LinkEnabled Yes -ErrorAction Stop | Out-Null }
            }
            $gObj = Get-ADObject -Identity $gDN -Properties gPCWQLFilter, gPCFileSysPath, gPCMachineExtensionNames -ErrorAction Stop
            if ($gObj.gPCWQLFilter) {
                Record-AdBefore ([pscustomobject]@{ Kind = 'ad_attr'; Target = $gDN; Attr = 'gPCWQLFilter'; Value = [string]$gObj.gPCWQLFilter })
                Invoke-StepAction "GPO '$gn': clear WMI filter $($gObj.gPCWQLFilter)" { Set-ADObject -Identity $gDN -Clear gPCWQLFilter -ErrorAction Stop }
            }
            $stdPath = "\\$($domObj.DNSRoot)\SysVol\$($domObj.DNSRoot)\Policies\{$gId}"
            if ($gObj.gPCFileSysPath -and $gObj.gPCFileSysPath -ne $stdPath) {
                Record-AdBefore ([pscustomobject]@{ Kind = 'ad_attr'; Target = $gDN; Attr = 'gPCFileSysPath'; Value = [string]$gObj.gPCFileSysPath })
                Invoke-StepAction "GPO '$gn': restore standard gPCFileSysPath -> $stdPath" { Set-ADObject -Identity $gDN -Replace @{ gPCFileSysPath = $stdPath } -ErrorAction Stop }
            }
            $ext = [string]$gObj.gPCMachineExtensionNames
            if ($ext -notmatch '827D319E-6EAC-11D2-A4EA-00C04F79F83A') {
                Record-AdBefore ([pscustomobject]@{ Kind = 'ad_attr'; Target = $gDN; Attr = 'gPCMachineExtensionNames'; Value = $ext })
                $newExt = (@([regex]::Matches($ext, '\[[^\]]+\]') | ForEach-Object { $_.Value }) + $secCse | Sort-Object -Unique) -join ''
                Invoke-StepAction "GPO '$gn': restore Security Settings CSE in gPCMachineExtensionNames" { Set-ADObject -Identity $gDN -Replace @{ gPCMachineExtensionNames = $newExt } -ErrorAction Stop }
            }
            $perm = Get-GPPermission -Guid $gpo.Id -TargetName $authAcct -TargetType Group -ErrorAction SilentlyContinue
            if (-not $perm -or [string]$perm.Permission -notmatch 'GpoApply|GpoEdit') {
                $g2 = $gpo
                $priorPerm = if ($perm) { [string]$perm.Permission } else { 'None' }
                Record-AdBefore ([pscustomobject]@{ Kind = 'gpo_perm_removed'; Target = $gId; Account = $authAcct; Value = $priorPerm })
                Invoke-StepAction "GPO '$gn': restore GpoApply for S-1-5-11 ($authAcct)" { Set-GPPermission -Guid $g2.Id -TargetName $authAcct -TargetType Group -PermissionLevel GpoApply -ErrorAction Stop | Out-Null }
            }
            $gAcl   = Get-Acl -Path "AD:$gDN" -ErrorAction Stop
            $denies = @($gAcl.Access | Where-Object { $_.AccessControlType -eq 'Deny' -and ($_.ObjectType.ToString() -eq $applyGuid -or [string]$_.ActiveDirectoryRights -match 'GenericAll|GenericRead|ReadProperty') })
            if ($denies.Count) {
                $who = ($denies | ForEach-Object { $_.IdentityReference.Value } | Select-Object -Unique) -join ', '
                foreach ($d0 in $denies) {
                    $dSid = try { $d0.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { $null }
                    if ($dSid) {
                        Record-AdBefore ([pscustomobject]@{ Kind = 'ad_deny_ace'; Target = $gDN; Sid = $dSid; Rights = [string]$d0.ActiveDirectoryRights; ObjectType = [string]$d0.ObjectType })
                    }
                }
                Invoke-StepAction "GPO '$gn': remove blocking Deny ACE(s) for $who" {
                    foreach ($d in $denies) { [void]$gAcl.RemoveAccessRuleSpecific($d) }
                    Set-Acl -Path "AD:$gDN" -AclObject $gAcl -ErrorAction Stop
                }
            }
        }

        $evAcct = try { ((New-Object System.Security.Principal.SecurityIdentifier('S-1-1-0')).Translate([System.Security.Principal.NTAccount]).Value -split '\\')[-1] } catch { 'Everyone' }
        foreach ($shn in 'SYSVOL', 'NETLOGON') {
            foreach ($a in @(Get-SmbShareAccess -Name $shn -ErrorAction SilentlyContinue | Where-Object { ($_.AccountName -eq $evAcct -or $_.AccountName -eq 'Everyone') -and "$($_.AccessControlType)" -eq 'Allow' -and "$($_.AccessRight)" -in 'Full', 'Change' })) {
                $sh2 = $shn
                Record-AdBefore ([pscustomobject]@{ Kind = 'smb_share_access'; Target = $sh2; Account = $evAcct; Value = [string]$a.AccessRight })
                Invoke-StepAction "share $sh2 : downgrade $evAcct ($($a.AccessRight) -> Read)" {
                    Revoke-SmbShareAccess -Name $sh2 -AccountName $evAcct -Force -ErrorAction Stop | Out-Null
                    Grant-SmbShareAccess -Name $sh2 -AccountName $evAcct -AccessRight Read -Force -ErrorAction Stop | Out-Null
                }
            }
        }
    } catch {
        $script:StepFailures++
        Say "  FAILED AD DS / Default GPO hardening: $($_.Exception.Message)" 'Red'
    }
    }
}

# ------------------------------------------------------------------ 11. Built-In Accounts & Service-Account-Aware User Flags
Step 'Built-in Guest & service-account-aware user flags'
$svcAccounts = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
foreach ($s in Get-CimInstance -ClassName Win32_Service -ErrorAction SilentlyContinue) {
    if ($s.StartName) { [void]$svcAccounts.Add(($s.StartName -split '\\')[-1]) }
}
foreach ($t in Get-ScheduledTask -ErrorAction SilentlyContinue) {
    if ($t.Principal -and $t.Principal.PSObject.Properties['UserId'] -and $t.Principal.UserId) {
        [void]$svcAccounts.Add(($t.Principal.UserId -split '\\')[-1])
    }
}

if (-not $isDC) {
    $guest = Get-LocalUser | Where-Object { $_.SID.Value -like '*-501' }
    if ($guest -and $guest.Enabled) { Invoke-StepAction "disable Guest account '$($guest.Name)'" { Disable-LocalUser -SID $guest.SID -ErrorAction Stop } }
    if (-not $SkipUserFlags) {
        foreach ($u in Get-LocalUser | Where-Object { $_.Enabled -and $_.SID.Value -notmatch '-(500|501|503|504)$' -and $_.Name -notmatch $engineUserRx }) {
            if ($svcAccounts.Contains($u.Name)) {
                Say "  [WARN] Local user '$($u.Name)' runs a service or scheduled task - left PasswordNeverExpires untouched." 'Yellow'
                continue
            }
            if (-not $u.PasswordExpires -or -not $u.UserMayChangePassword) {
                $u2 = $u
                Invoke-StepAction "enable password expiry & user change for '$($u2.Name)'" { Set-LocalUser -SID $u2.SID -PasswordNeverExpires $false -UserMayChangePassword $true -ErrorAction Stop }
            }
            if (-not $u.PasswordRequired) {
                $un = $u.Name
                Invoke-StepAction "require password for '$un'" { & $exeNet user "$un" /passwordreq:yes | Out-Null; if ($LASTEXITCODE -ne 0) { throw "net user exit $LASTEXITCODE" } }
            }
        }
    }
} else {
    if (-not $canEditDomain) {
        Say '  [INFO] Skipping AD user account edits on DC in RealEnv (pass -AllowDomainChanges to apply).' 'DarkGray'
    } else {
    Import-Module ActiveDirectory -ErrorAction SilentlyContinue
    $g = Get-ADUser -Filter * -Properties Enabled | Where-Object { $_.SID.Value -like '*-501' }
    if ($g -and $g.Enabled) { Invoke-StepAction 'disable AD Guest account' { Disable-ADAccount -Identity $g -ErrorAction Stop } }
    if (-not $SkipUserFlags) {
        $domSid = try { (Get-ADDomain -ErrorAction Stop).DomainSID.Value } catch { $null }
        $privIds = @('S-1-5-32-544')
        if ($domSid) { $privIds += @("$domSid-512", "$domSid-519", "$domSid-518") }
        $privDn = @($privIds | ForEach-Object { try { (Get-ADGroup -Identity $_ -ErrorAction SilentlyContinue).DistinguishedName } catch {} } | Where-Object { $_ })
        foreach ($u in Get-ADUser -Filter * -Properties PasswordNotRequired, DoesNotRequirePreAuth, AllowReversiblePasswordEncryption, PasswordNeverExpires, ServicePrincipalName, TrustedForDelegation, CannotChangePassword, userAccountControl, AccountNotDelegated, MemberOf, PrimaryGroupID, Enabled) {
            if ($u.SamAccountName -eq 'krbtgt' -or $u.SamAccountName -match $engineUserRx -or $u.SID.Value -match '-50[12]$') { continue }
            $u2 = $u
            if ($u2.PasswordNotRequired)               { Invoke-StepAction "AD $($u2.SamAccountName): PasswordNotRequired -> False" { Set-ADUser $u2 -PasswordNotRequired $false -ErrorAction Stop } }
            if ($u2.DoesNotRequirePreAuth)             { Invoke-StepAction "AD $($u2.SamAccountName): require Kerberos pre-auth" { Set-ADAccountControl $u2 -DoesNotRequirePreAuth $false -ErrorAction Stop } }
            if ($u2.AllowReversiblePasswordEncryption) { Invoke-StepAction "AD $($u2.SamAccountName): disable reversible encryption" { Set-ADUser $u2 -AllowReversiblePasswordEncryption $false -ErrorAction Stop } }
            if ($u2.TrustedForDelegation)              { Invoke-StepAction "AD $($u2.SamAccountName): disable unconstrained delegation" { Set-ADAccountControl $u2 -TrustedForDelegation $false -ErrorAction Stop } }
            if ([int]$u2.userAccountControl -band 0x200000) { Invoke-StepAction "AD $($u2.SamAccountName): disable DES-only Kerberos" { Set-ADAccountControl $u2 -UseDESKeyOnly $false -ErrorAction Stop } }
            if ($u2.PasswordNeverExpires -and -not $u2.ServicePrincipalName -and -not $svcAccounts.Contains($u2.SamAccountName)) {
                Invoke-StepAction "AD $($u2.SamAccountName): enable password expiry" { Set-ADUser $u2 -PasswordNeverExpires $false -ErrorAction Stop }
            }
            $isPriv = $privDn.Count -and (@($u2.MemberOf | Where-Object { $privDn -contains $_ }).Count -or [int]$u2.PrimaryGroupID -in 512, 518, 519)
            if ($u2.Enabled -and $isPriv -and -not $u2.AccountNotDelegated) { Invoke-StepAction "AD admin $($u2.SamAccountName): mark AccountNotDelegated" { Set-ADAccountControl $u2 -AccountNotDelegated $true -ErrorAction Stop } }
        }
    }
    }
}

# ------------------------------------------------------------------ 12. Opt-In Persistence Remediation (-RemediatePersistence)
if ($RemediatePersistence) {
    Step 'Persistence remediation (evidence captured before cleanup)'
    $wlItem   = Get-Item -LiteralPath $wl -ErrorAction SilentlyContinue
    $shellVal = if ($wlItem) { $wlItem.GetValue('Shell', $null) } else { $null }
    if ($isServerCore) {
        if ($shellVal -and $shellVal -notmatch '^(?i)cmd\.exe(\s+/k\s+.*sconfig.*)?$') {
            Save-Evidence "Winlogon Shell (Server Core) was '$shellVal'"
            Set-Reg $wl 'Shell' 'cmd.exe' 'String'
        }
    } elseif ($shellVal -and $shellVal -notmatch '^(?i)explorer\.exe$') {
        Save-Evidence "Winlogon Shell was '$shellVal'"
        Set-Reg $wl 'Shell' 'explorer.exe' 'String'
    }
    $uiVal = if ($wlItem) { $wlItem.GetValue('Userinit', $null) } else { $null }
    if ($uiVal -and $uiVal -notmatch '^(?i)[A-Z]:\\Windows\\system32\\userinit\.exe,?$') {
        Save-Evidence "Winlogon Userinit was '$uiVal'"
        Set-Reg $wl 'Userinit' "$env:SystemRoot\system32\userinit.exe," 'String'
    }
    $appInitKey  = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows'
    $appInitItem = Get-Item -LiteralPath $appInitKey -ErrorAction SilentlyContinue
    $appInitVal  = if ($appInitItem) { $appInitItem.GetValue('AppInit_DLLs', $null) } else { $null }
    if ($appInitVal) {
        Save-Evidence "AppInit_DLLs was '$appInitVal'"
        Set-Reg $appInitKey 'AppInit_DLLs' '' 'String'
    }
    Set-Reg $appInitKey 'LoadAppInit_DLLs' 0

    $ifeoRoot = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
    foreach ($k in Get-ChildItem -LiteralPath $ifeoRoot -ErrorAction SilentlyContinue) {
        $dbg = $k.GetValue('Debugger', $null)
        if ($dbg -and $dbg -notmatch '(?i)(procexp(64)?|vsjitdebugger|windbg|cdb)\.exe') {
            Save-Evidence "IFEO Debugger on $($k.PSChildName) -> $dbg"
            Remove-RegValue "$ifeoRoot\$($k.PSChildName)" 'Debugger'
        }
        if ($k.GetValue('GlobalFlag', $null) -eq 512) {
            Save-Evidence "IFEO GlobalFlag 0x200 (SilentProcessExit) on $($k.PSChildName)"
            Remove-RegValue "$ifeoRoot\$($k.PSChildName)" 'GlobalFlag'
        }
    }
    $speRoot = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit'
    foreach ($sk in Get-ChildItem -LiteralPath $speRoot -ErrorAction SilentlyContinue) {
        $mon = $sk.GetValue('MonitorProcess', $null)
        if ($mon) {
            Save-Evidence "SilentProcessExit monitor on $($sk.PSChildName) -> $mon"
            Invoke-StepAction "remove SilentProcessExit monitor on $($sk.PSChildName)" { Remove-Item -LiteralPath $sk.PSPath -Recurse -Force -ErrorAction Stop }
        }
    }

    $expRun = Get-Item -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run' -ErrorAction SilentlyContinue
    if ($expRun) {
        foreach ($rn in $expRun.GetValueNames()) {
            $rv = [string]$expRun.GetValue($rn)
            Save-Evidence "Policies\Explorer\Run '$rn' -> $rv"
            Say "  [WARN] Found Policies\Explorer\Run entry '$rn' -> $rv (logged to forensics-evidence.txt)" 'Yellow'
        }
    }

    foreach ($tk in Get-ChildItem -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree' -Recurse -ErrorAction SilentlyContinue) {
        if ($tk.GetValue('Id', $null) -and -not $tk.GetValue('SD', $null)) {
            $tName = $tk.Name -replace '^.*\\Tree', ''
            Save-Evidence "Hidden Tarrask scheduled task (missing SD): $tName"
            Say "  [WARN] Hidden scheduled task detected (missing SD): $tName (logged to forensics-evidence.txt)" 'Red'
        }
    }

    $sysFolderRx = '^(?i)' + [regex]::Escape($env:SystemRoot) + '\\(System32|SysWOW64)\\[^\\]+$'
    foreach ($nk in 'HKLM:\SOFTWARE\Microsoft\NetSh', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\NetSh') {
        $k = Get-Item -LiteralPath $nk -ErrorAction SilentlyContinue
        if (-not $k) { continue }
        foreach ($n in $k.GetValueNames()) {
            $v = [Environment]::ExpandEnvironmentVariables([string]$k.GetValue($n)).Trim('"')
            $plain = $v -notmatch '\\'
            $f = if ($plain) { Join-Path $env:SystemRoot "System32\$v" } else { $v }
            if ($plain -and -not (Test-Path -LiteralPath $f)) { continue }
            if ($f -match $sysFolderRx -and (Test-Path -LiteralPath $f) -and ((Get-SigStatusSafe $f) -in 'Valid', 'Unknown')) { continue }
            Save-Evidence "Unsigned/non-system NetSh helper '$n' -> $f"
            Remove-RegValue $nk $n
        }
    }

    foreach ($pm in Get-ChildItem -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Monitors' -ErrorAction SilentlyContinue) {
        $drv = [string]$pm.GetValue('Driver', '')
        if (-not $drv) { continue }
        $v = [Environment]::ExpandEnvironmentVariables($drv).Trim('"')
        $plain = $v -notmatch '\\'
        $f = if ($plain) { Join-Path $env:SystemRoot "System32\$v" } else { $v }
        if ($plain -and -not (Test-Path -LiteralPath $f)) { continue }
        if ($f -match $sysFolderRx -and (Test-Path -LiteralPath $f) -and ((Get-SigStatusSafe $f) -in 'Valid', 'Unknown')) { continue }
        $pmName = $pm.PSChildName; $pmPath = $pm.PSPath
        Save-Evidence "Unsigned/non-system Print Monitor '$pmName' -> $f"
        Invoke-StepAction "remove rogue Print Monitor '$pmName'" { Remove-Item -LiteralPath $pmPath -Recurse -Force -ErrorAction Stop }
    }

    foreach ($s in Get-CimInstance -ClassName Win32_Service -ErrorAction SilentlyContinue) {
        $p = [string]$s.PathName
        if ($p -and -not $p.StartsWith('"') -and $p -match '^([A-Za-z]:\\[^"]*?\.exe)(\s+.*)?$' -and $p -notmatch '^(?i)[A-Z]:\\Windows\\' -and $Matches[1] -match ' ') {
            $argsPart = if ($Matches.ContainsKey(2)) { $Matches[2] } else { '' }
            $newPath = '"{0}"{1}' -f $Matches[1], $argsPart
            $sn = $s.Name
            Save-Evidence "Unquoted service '$sn' path: $p"
            Invoke-StepAction "quote unquoted service path for $sn" {
                Set-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$sn" -Name ImagePath -Value $newPath -ErrorAction Stop
            }
        }
    }
    foreach ($sk in Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue) {
        $fc = $sk.GetValue('FailureCommand', $null)
        if (-not $fc -or $fc -match $engineRx) { continue }
        $fa = $sk.GetValue('FailureActions', $null); $runs = $false
        if ($fa -is [byte[]] -and $fa.Length -ge 20) {
            $cnt = [BitConverter]::ToInt32($fa, 12); $off = [BitConverter]::ToInt32($fa, 16)
            if ($off -lt 20 -or $off -ge $fa.Length) { $off = 20 }
            for ($i = 0; $i -lt $cnt -and ($off + 8 * $i + 4) -le $fa.Length; $i++) {
                if ([BitConverter]::ToInt32($fa, $off + 8 * $i) -eq 3) { $runs = $true }
            }
        }
        if ($runs) {
            $svcN = $sk.PSChildName
            Save-Evidence "Service '$svcN' FailureCommand: $fc"
            Invoke-StepAction "clear FailureCommand on service $svcN" {
                & $exeSc failure $svcN actions= restart/60000 command= '""' | Out-Null
                if ($LASTEXITCODE -ne 0) { throw "sc.exe failure exited with $LASTEXITCODE" }
            }
        }
    }

    $ppRules = @(& $exeNetsh interface portproxy show all 2>$null | Where-Object { $_ -match '^\s*(\d+\.\d+\.\d+\.\d+|\*|[0-9a-f:]+)\s+\d+\s+' })
    if ($ppRules.Count) {
        Save-Evidence ("Active portproxy rules cleared: " + ($ppRules -join '; '))
        Invoke-StepAction 'reset active netsh portproxy tunnels' { & $exeNetsh interface portproxy reset | Out-Null }
    }

    $sshdCfg = Join-Path $progData 'ssh\sshd_config'
    if (Test-Path -LiteralPath $sshdCfg) {
        $sshText = try { [IO.File]::ReadAllText($sshdCfg) } catch { $null }
        if ($null -ne $sshText) {
            $sshNew  = [regex]::Replace($sshText, '(?im)^(\s*)PermitEmptyPasswords\s+yes\b', '${1}PermitEmptyPasswords no')
            $sshNew  = [regex]::Replace($sshNew,  '(?im)^(\s*)StrictModes\s+no\b', '${1}StrictModes yes')
            if ($sshNew -ne $sshText) {
                Save-Evidence "OpenSSH sshd_config had PermitEmptyPasswords yes or StrictModes no ($sshdCfg)"
                Invoke-StepAction "harden OpenSSH sshd_config ($sshdCfg)" {
                    Copy-Item -LiteralPath $sshdCfg -Destination (Join-Path $backup 'sshd_config.before') -Force
                    [IO.File]::WriteAllText($sshdCfg, $sshNew, [Text.Encoding]::UTF8)
                }
            }
        }
    }
    $sshAdminKeys = Join-Path $progData 'ssh\administrators_authorized_keys'
    if (Test-Path -LiteralPath $sshAdminKeys) {
        Invoke-StepAction 'lock OpenSSH administrators_authorized_keys ACL to SYSTEM + Administrators (SIDs)' {
            & $exeIcacls $sshAdminKeys /inheritance:r /grant '*S-1-5-18:F' /grant '*S-1-5-32-544:F' | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "icacls exit $LASTEXITCODE" }
        }
    }
}

# ------------------------------------------------------------------ 13. Local & Domain Registry.pol Synchronization
$lpol = Join-Path $env:SystemRoot 'System32\GroupPolicy\Machine\Registry.pol'
if (Test-Path -LiteralPath $lpol) {
    Step 'Local Group Policy (Registry.pol) synchronization'
    $lch = @(Repair-PolFile -PolPath $lpol)
    foreach ($c in $lch) { Say "  $(if ($isDryRun) { 'would fix' } else { 'fixed' }) local policy: $c" $(if ($isDryRun) { 'Yellow' } else { 'Green' }) }
    if ($lch.Count -and -not $isDryRun) {
        $lgi = Join-Path $env:SystemRoot 'System32\GroupPolicy\gpt.ini'
        if (Test-Path -LiteralPath $lgi) {
            $t = [IO.File]::ReadAllText($lgi)
            if ($t -match '(?im)^\s*Version\s*=\s*(\d+)') {
                $t = [regex]::Replace($t, '(?im)^(\s*Version\s*=\s*)\d+', "`${1}$([int64]$Matches[1] + 1)")
                [IO.File]::WriteAllText($lgi, $t, [Text.Encoding]::ASCII)
            }
        }
    }
}

if ($isDC) {
    if (-not $canEditDomain -and -not $isDryRun) {
        Say '  [INFO] Skipping Domain GPO Registry.pol sync on DC in RealEnv (pass -AllowDomainChanges to apply).' 'DarkGray'
    } else {
    Step 'Domain GPO Registry.pol synchronization (PDC Emulator, Default GPOs unless -AllDomainGpos)'
    try {
        Import-Module ActiveDirectory -ErrorAction Stop
        Import-Module GroupPolicy -ErrorAction SilentlyContinue
        $domObj = Get-ADDomain -ErrorAction Stop
        if (-not $pdcSysvolRoot) {
            $localSysvol = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' -ErrorAction Stop).SysVol
            $pdcCandidate = if ($domObj.PDCEmulator) { "\\$($domObj.PDCEmulator)\SYSVOL" } else { $null }
            $pdcSysvolRoot = if ($pdcCandidate -and (Test-Path -LiteralPath (Join-Path $pdcCandidate "$($domObj.DNSRoot)\Policies"))) { $pdcCandidate } else { $localSysvol }
        }
        $defaultGuids = @('{31B2F340-016D-11D2-945F-00C04FB984F9}', '{6AC1786C-016F-11D2-945F-00C04FB984F9}')
        foreach ($gdir in Get-ChildItem (Join-Path $pdcSysvolRoot "$($domObj.DNSRoot)\Policies") -Directory -ErrorAction Stop) {
            if (-not $AllDomainGpos -and ($defaultGuids -notcontains $gdir.Name)) { continue }
            $gpol = Join-Path $gdir.FullName 'Machine\Registry.pol'
            if (-not (Test-Path -LiteralPath $gpol)) { continue }
            $fixed = @(Repair-PolFile -PolPath $gpol)
            if (-not $fixed.Count) { continue }
            $gname = try { (Get-GPO -Guid $gdir.Name.Trim('{}') -ErrorAction Stop).DisplayName } catch { $gdir.Name }
            if ($isDryRun) {
                foreach ($f in $fixed) { Say "  would fix GPO '$gname': $f" 'Yellow' }
                continue
            }
            $gptIni = Join-Path $gdir.FullName 'GPT.INI'
            $gpoDN  = "CN=$($gdir.Name),CN=Policies,CN=System,$($domObj.DistinguishedName)"
            $adVer  = [int64](Get-ADObject -Identity $gpoDN -Properties versionNumber -ErrorAction Stop).versionNumber
            $ini    = [IO.File]::ReadAllText($gptIni)
            $fVer   = if ($ini -match '(?im)^\s*Version\s*=\s*(\d+)') { [int64]$Matches[1] } else { 0 }
            $baseV  = [Math]::Max($fVer, $adVer)
            $newVer = (($baseV -shr 16) -shl 16) -bor (((($baseV -band 0xFFFF) + 1) -band 0xFFFF))
            if ($ini -match '(?im)^\s*Version\s*=') {
                $ini = [regex]::Replace($ini, '(?im)^(\s*Version\s*=\s*)\d+', "`${1}$newVer")
            } else {
                $ini = $ini.TrimEnd() + "`r`nVersion=$newVer`r`n"
            }
            [IO.File]::WriteAllText($gptIni, $ini, [Text.Encoding]::ASCII)
            Set-ADObject -Identity $gpoDN -Replace @{ versionNumber = [int]$newVer } -ErrorAction Stop
            foreach ($f in $fixed) { Say "  GPO '$gname': $f" 'Green' }
        }
    } catch {
        $script:StepFailures++
        Say "  FAILED synchronizing domain GPOs: $($_.Exception.Message)" 'Red'
    }
    }
}
} finally {
    Save-RollbackManifests
}

# ------------------------------------------------------------------ 14. Save Rollback Manifests, Refresh GP & Verify
Step 'Finish & verify'
if (-not $isDryRun) {
    Save-RollbackManifests
    Invoke-StepAction 'refresh Group Policy (gpupdate /force)' {
        & $exeGpupdate /force | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "gpupdate exited with $LASTEXITCODE" }
    }
    Invoke-DefenseVerification
    Say "ACL-locked backup & automated rollback folder: $backup" 'Cyan'
    Say "Automated rollback command: .\Invoke-WindowsServer2022.ps1 -Rollback `"$backup`"" 'Cyan'
    Say "Or quick latest rollback:   .\Invoke-WindowsServer2022.ps1 -Rollback Latest" 'Cyan'
    if ($script:StepFailures -gt 0) {
        Say "Completed with $($script:StepFailures) failed step(s); review log above." 'Red'
        $global:LASTEXITCODE = 1
        if ($PSCommandPath) { exit 1 }
    }
} else {
    Say 'DryRun complete - no system settings were changed.' 'Cyan'
}

# =============================================================================
# Example configuration for Invoke-WindowsServer2022.ps1 (v1.1)
# Target: Windows Server 2022 (Member Server, Standalone Server, Domain Controller, Server Core)
# Usage:
#   Copy-Item .\server2022.example.psd1 .\my-server2022.psd1
#   .\Invoke-WindowsServer2022.ps1 -Config .\my-server2022.psd1 -DryRun
#   .\Invoke-WindowsServer2022.ps1 -Config .\my-server2022.psd1 -Apply
# =============================================================================
@{
    # 'RealEnv' (production-safe Server 2022 defaults) or 'Competition' (CyberPatriot Server 2022 scoring mode)
    Profile                   = 'RealEnv'

    # Optional offline CyberPatriot README controls (auto-discovers local README when empty)
    ReadmePath                = ''
    NoReadme                  = $false

    # Required server roles whose inbound Windows Firewall groups are pre-enabled before
    # setting DefaultInboundAction = Block. Valid keywords:
    #   rdp, iis, web, http, https, ftp, smb, fileshare, dns, dhcp, ad, winrm, ssh, snmp, webdav
    CriticalServices          = @('rdp', 'dns', 'ad')

    # Real-environment compatibility & access switches (all default to $false for safety)
    StrictSmbEncryption       = $false   # Set $true only if zero SMB 2.x / Linux / scanner clients connect
    BlockWorkgroupRemoteAdmin = $false   # Set $true on standalone non-domain servers if remote WinRM/SMB local admin is unwanted
    AllowLegacyKerberosRc4    = $false   # Set $true only if legacy RC4 Kerberos trusts require compatibility
    AllowDomainChanges        = $false   # DC only: explicitly allow AD/GPO/SYSVOL share changes in RealEnv (always recorded in ad-rollback.json)
    EnableAdRecycleBin        = $false   # DC only: enable forest-wide AD Recycle Bin (irreversible forest change; auto-enabled in Competition)

    # Opt-in remediation & optional server switches
    RemediatePersistence      = $false   # Set $true to remediate Winlogon/IFEO/NetSh/PrintMonitor/Service/OpenSSH hijacks
    SkipFeatures              = $false   # Skip uninstalling FS-SMB1 / PowerShell-V2 / Telnet-Client / TFTP-Client
    SkipUserFlags             = $false   # Skip AD/local user PasswordExpires & UAC flag normalization
    KeepServices              = $false   # Skip disabling RemoteRegistry/SSDPSRV/upnphost/WebClient/DC-Spooler
    ExploitProtection         = $false   # Opt-in system DEP/CFG/SEHOP/ASLR (test legacy apps first)
    AllDomainGpos             = $false   # DC only: default updates Default Domain Policy & Default DC Policy only
}

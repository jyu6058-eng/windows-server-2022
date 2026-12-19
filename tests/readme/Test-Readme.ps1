#requires -Version 5.1
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2
$os = Get-CimInstance Win32_OperatingSystem
if ($os.ProductType -notin 2,3 -or $os.BuildNumber -ne '20348' -or
    $PSVersionTable.PSEdition -ne 'Desktop' -or $PSVersionTable.PSVersion.Major -ne 5 -or
    $PSVersionTable.PSVersion.Minor -ne 1) { throw 'Requires Windows Server build 20348 and Windows PowerShell 5.1.' }
Write-Output 'Environment verified: Windows Server build 20348, Windows PowerShell 5.1.'

$production = (Resolve-Path (Join-Path $PSScriptRoot '..\..\Invoke-WindowsServer2022.ps1')).Path
$source = [IO.File]::ReadAllText($production).Replace("`r`n", "`n")
$digest = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($source))).Replace('-', '')
if ($digest -ne '7C09413691C645AF651ED2A4382C8D4E44E91365F3CF297A2EE2D3D713B3E5CE') {
    throw 'Production source changed. Review parse-only execution and the selected functions before updating the fingerprint.'
}
$tokens = $null
$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($production, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw 'Production source has parser errors.' }
foreach ($name in 'Test-CriticalService','Compare-Server2022ReadmeState') {
    $def = @($ast.EndBlock.Statements | Where-Object { $_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -eq $name })
    if ($def.Count -ne 1) { throw "Missing production function $name." }
    . ([scriptblock]::Create($def[0].Extent.Text))
}

function Assert-Contract($condition, [string]$label) {
    if (-not $condition) { throw [InvalidOperationException]::new("ASSERT: $label") }
}
$failures = [Collections.Generic.List[string]]::new()
function Case([string]$label, [scriptblock]$test) {
    try { & $test; Write-Host "PASS $label" }
    catch {
        $detail = 'execution error'
        if ($_.Exception.Message.StartsWith('ASSERT: ')) { $detail = $_.Exception.Message }
        $failures.Add($label)
        Write-Host "FAIL $label ($detail)"
    }
}
function Inspect([string]$file, [switch]$Skip, [int]$ExpectedExit = 0) {
    $argsList = @('-NoLogo','-NoProfile','-NonInteractive','-File',(Join-Path $PSScriptRoot 'Invoke-Inspection.ps1'),'-FixtureRoot',$root)
    if ($file) { $argsList += @('-InputPath',$file) }
    if ($Skip) { $argsList += '-Skip' }
    $old = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $output = (& "$PSHOME\powershell.exe" @argsList 2>&1 | Out-String)
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $old }
    Assert-Contract ($output -notmatch 'CANARY_') 'credential marker emitted'
    Assert-Contract ($code -eq $ExpectedExit) "expected process exit $ExpectedExit, got $code"
    $r = ConvertFrom-Json -InputObject $output -ErrorAction Stop
    foreach ($key in 'Status','Path','Candidates','AuthorizedAdmins','AuthorizedUsers','CriticalServices','ServiceNames','FirewallKeywords','PasswordLinesRedacted','Notes') {
        Assert-Contract ($null -ne $r.PSObject.Properties[$key]) "missing JSON property $key"
    }
    return $r
}
function Is-Status($r, [string]$expected) {
    Assert-Contract ($r.Status -eq $expected) "expected $expected, got $($r.Status)"
}
function Exact-List($actual, [string[]]$expected, [string]$label) {
    Assert-Contract ((@($actual | Sort-Object) -join '|') -ceq (@($expected | Sort-Object) -join '|')) $label
}
function Get-SettingsSnapshot {
    # Startup configuration is stable even if the runner starts or stops a service.
    $services = Get-CimInstance Win32_Service | Sort-Object Name | Select-Object Name,StartMode
    $firewall = Get-NetFirewallProfile -PolicyStore PersistentStore | Sort-Object Name | Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction
    $users = Get-LocalUser | Sort-Object Name | Select-Object Name,Enabled
    $members = Get-LocalGroupMember -SID 'S-1-5-32-544' | Sort-Object Name | Select-Object -ExpandProperty Name
    ConvertTo-Json -Compress -Depth 4 -InputObject @($services,$firewall,$users,$members)
}

[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$tempBase = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$root = Join-Path $tempBase ('readme-contract-' + [guid]::NewGuid().ToString('N'))
$desktop = Join-Path $root 'Desktop'
$fixtures = Join-Path $PSScriptRoot 'fixtures'
$html = Join-Path $fixtures 'ccs\Desktop\Scenario README.html'
$lists = Join-Path $fixtures 'lists\Documents\README.txt'
$before = Get-SettingsSnapshot
[void][IO.Directory]::CreateDirectory($desktop)
try {
    Case 'HTML account boundaries and password markers' {
        $r = Inspect $html
        Is-Status $r README_OK
        Exact-List $r.AuthorizedAdmins @('lantern.ops') 'admin list differs'
        Exact-List $r.AuthorizedUsers @('orbit.reader') 'user list differs'
        Assert-Contract ($r.PasswordLinesRedacted -ge 2) 'expected multiple redactions'
    }
    Case 'explicit service mappings and service guard' {
        $r = Inspect $html
        $CriticalServices = $r.FirewallKeywords
        foreach ($pair in @(@('Spooler','print'),@('DNS','dns'))) {
            Assert-Contract ($r.ServiceNames -contains $pair[0]) 'missing required service name'
            Assert-Contract (Test-CriticalService @($pair[1])) 'service protection predicate returned false'
        }
        Assert-Contract (-not (Test-CriticalService @('ssh'))) 'unlisted service protected'
    }
    Case 'required FTP in scenario prose' {
        $r = Inspect $html
        Assert-Contract ($r.ServiceNames -contains 'FTPSVC' -and $r.FirewallKeywords -contains 'ftp') 'expected FTPSVC and ftp'
    }
    Case 'bracket headings and negative DNS requirement' {
        $r = Inspect $lists
        Exact-List $r.AuthorizedAdmins @('lantern.lead') 'bracket admin list differs'
        Exact-List $r.AuthorizedUsers @('orbit.viewer') 'bracket user list differs'
        Exact-List $r.ServiceNames @('sshd') 'expected only sshd'
        Exact-List $r.FirewallKeywords @('ssh') 'expected only ssh'
    }
    Case 'qualified Unicode identities' {
        $r = Inspect (Join-Path $fixtures 'qualified\README.txt')
        Is-Status $r README_OK
        Exact-List $r.AuthorizedAdmins @('NEBULA\lantern.lead') 'qualified admin not preserved'
        Exact-List $r.AuthorizedUsers @('lantern.lead',('NEBULA\' + [char]0xE9 + 'toile.reader')) 'qualified user not preserved'
    }
    Case 'incomplete lists are reported as partial' {
        Is-Status (Inspect (Join-Path $fixtures 'incomplete\README.txt')) README_PARTIAL
    }
    Case 'missing user section never condemns unlisted synthetic user' {
        $r = Inspect (Join-Path $fixtures 'incomplete\README.txt')
        $isDC = $false
        function Get-LocalGroup { 'SyntheticAdminGroup' }
        function Get-LocalGroupMember { [pscustomobject]@{Name='NEBULA\lantern.lead'} }
        function Get-LocalUser {
            foreach ($name in 'lantern.lead','orbit.viewer') {
                [pscustomobject]@{Name=$name;Enabled=$true;SID=@{Value='S-1-5-21-1-2-3-1101'}}
            }
        }
        $records = @(Compare-Server2022ReadmeState $r { param($title,$pass,$detail,$info)
            [pscustomobject]@{Title=$title;Pass=$pass;Detail=$detail}
        })
        Assert-Contract (@($records | Where-Object Title -match 'unavailable|live account comparison').Count -eq 0) 'synthetic account comparison unavailable'
        Assert-Contract (@($records | Where-Object { $_.Title -match 'unauthorized' -and -not $_.Pass -and $_.Detail -match 'orbit.viewer' }).Count -eq 0) 'unknown user list produced unauthorized finding'
    }
    Case 'credential in unmapped service remains private' {
        $null = Inspect (Join-Path $fixtures 'redaction\README.txt')
    }
    Case 'ambiguous account classifications fail closed' {
        $r = Inspect (Join-Path $fixtures 'ambiguous\README.txt')
        Is-Status $r README_AMBIGUOUS
        Assert-Contract ($r.AuthorizedAdmins.Count + $r.AuthorizedUsers.Count -eq 0) 'ambiguous account lists populated'
    }
    Case 'remote shortcut rejected' {
        Is-Status (Inspect (Join-Path $fixtures 'shortcuts\Remote scenario.url') -ExpectedExit 1) README_ERROR
    }
    Case 'malformed binary and empty explicit files' {
        foreach ($size in 0,8) {
            $path = Join-Path $root "invalid-$size.txt"
            [IO.File]::WriteAllBytes($path, [byte[]]::new($size))
            Is-Status (Inspect $path -ExpectedExit 1) README_ERROR
        }
    }
    Case 'missing local discovery' { Is-Status (Inspect) README_MISSING }
    Case 'offline shortcut discovery and conflict resolution' {
        $saved = Join-Path $root 'Saved scenario.html'
        Copy-Item -LiteralPath $html -Destination $saved
        $template = [IO.File]::ReadAllText((Join-Path $fixtures 'shortcuts\Local scenario.url.in'))
        [IO.File]::WriteAllText((Join-Path $desktop 'Scenario.url'), $template.Replace('__LOCAL_FILE_URI__', ([uri]$saved).AbsoluteUri))
        $r = Inspect
        Is-Status $r README_OK
        Assert-Contract ($r.Path -eq $saved) 'shortcut resolved to unexpected location'
        $second = Join-Path $desktop 'README.txt'
        Copy-Item -LiteralPath $lists -Destination $second
        $r = Inspect
        Is-Status $r README_CONFLICT
        Exact-List $r.Candidates @($saved,$second) 'unexpected conflict candidates'
        Assert-Contract (-not $r.Path -and $r.ServiceNames.Count -eq 0) 'conflict selected a winner'
        Assert-Contract ((Inspect $second).Path -eq $second) 'explicit selection failed'
        Is-Status (Inspect -Skip) README_SKIPPED
    }
    Case 'host settings unchanged during inspection' {
        Assert-Contract ((Get-SettingsSnapshot) -ceq $before) 'sampled host settings changed'
    }
} finally {
    $resolved = (Resolve-Path -LiteralPath $root).Path
    if ([IO.Path]::GetDirectoryName($resolved).TrimEnd('\') -ne $tempBase.TrimEnd('\') -or
        [IO.Path]::GetFileName($resolved) -notmatch '^readme-contract-[0-9a-f]{32}$') { throw 'Unexpected cleanup directory.' }
    Remove-Item -LiteralPath $resolved -Recurse -Force
}
if ($failures.Count) { Write-Host "$($failures.Count) contract case(s) failed."; exit 1 }
exit 0

<#
  Invoke-RemotePolicyProbe.ps1
  CyberOps Decentralized Policy Framework - Route 2 (Question 4, Member 4)

  Modes:
    Sweep : From Member 4's laptop, probe every target IP on every port (80, 3389, 22, 8291)
    Local : On EACH laptop (as Administrator): run defrag C: /U /V, read OS build,
            RDP state, firewall profiles and rules, and save a JSON audit file
    Merge : On Member 4's laptop, combine the sweep matrix and all laptops' audit files
            into one consolidated compliance log (JSON + text)

  Run straight from GitHub:
    $u = 'https://raw.githubusercontent.com/<user>/<repo>/main/Invoke-RemotePolicyProbe.ps1'
    & ([scriptblock]::Create((Invoke-RestMethod $u))) -Mode Sweep
#>
param(
    [ValidateSet('Sweep', 'Local', 'Merge')]
    [string]$Mode = 'Sweep',

    # Target IP matrix (edit if DHCP gave different addresses)
    [string[]]$Targets = @('192.168.88.10', '192.168.88.11', '192.168.88.12', '192.168.88.13'),

    # Port profiles: HTTP, RDP, SSH, WinBox
    [int[]]$Ports = @(80, 3389, 22, 8291),

    [string]$OutDir = 'C:\ComplianceAudit',

    [switch]$SkipDefrag
)

New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
$stamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'

function Test-Port {
    param([string]$Ip, [int]$Port, [int]$TimeoutMs = 800)
    $client = New-Object System.Net.Sockets.TcpClient
    $ok = $false
    try {
        $ok = $client.ConnectAsync($Ip, $Port).Wait($TimeoutMs) -and $client.Connected
    } catch {
        $ok = $false
    } finally {
        $client.Close()
    }
    if ($ok) { 'OPEN' } else { 'CLOSED' }
}

# ---------------------------------------------------------------- SWEEP
if ($Mode -eq 'Sweep') {
    Write-Host "[$stamp] Target IP matrix sweep: $($Targets -join ', ')" -ForegroundColor Cyan
    $matrix = foreach ($ip in $Targets) {
        $alive = Test-Connection -ComputerName $ip -Count 1 -Quiet
        $row = [ordered]@{ IP = $ip; Ping = $(if ($alive) { 'UP' } else { 'NO REPLY' }) }
        foreach ($p in $Ports) { $row["Port$p"] = Test-Port -Ip $ip -Port $p }
        [pscustomobject]$row
    }
    $matrix | Format-Table -AutoSize
    $matrix | ConvertTo-Json | Set-Content "$OutDir\sweep-matrix.json" -Encoding UTF8
    Write-Host "Saved $OutDir\sweep-matrix.json" -ForegroundColor Green
}

# ---------------------------------------------------------------- LOCAL
if ($Mode -eq 'Local') {
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run PowerShell as Administrator (defrag and firewall checks need it).'
    }

    $host4 = $env:COMPUTERNAME
    $ipObj = Get-NetIPAddress -AddressFamily IPv4 |
        Where-Object { $_.IPAddress -like '192.168.88.*' } | Select-Object -First 1
    $ip = if ($ipObj) { $ipObj.IPAddress } else { 'not on 192.168.88.x' }

    $os = Get-CimInstance Win32_OperatingSystem

    # Remote Desktop (3389) state
    $deny = (Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server').fDenyTSConnections
    $rdpRules = @(Get-NetFirewallRule -DisplayGroup 'Remote Desktop' -ErrorAction SilentlyContinue)
    $rdpRulesOn = @($rdpRules | Where-Object { $_.Enabled -eq 'True' }).Count

    # Firewall profiles and local listening ports
    $profiles = Get-NetFirewallProfile | ForEach-Object {
        [pscustomobject]@{ Profile = $_.Name; Enabled = [bool]$_.Enabled }
    }
    $listening = foreach ($p in $Ports) {
        $l = Get-NetTCPConnection -State Listen -LocalPort $p -ErrorAction SilentlyContinue
        [pscustomobject]@{ Port = $p; Listening = [bool]$l }
    }

    # Maintenance: disk defragmentation (verbose)
    $defragLog = "$OutDir\defrag-$host4.log"
    if ($SkipDefrag) {
        'Defrag skipped (-SkipDefrag)' | Set-Content $defragLog
        $defragExit = 'skipped'
    } else {
        Write-Host "Running: defrag C: /U /V  (this can take a few minutes)" -ForegroundColor Yellow
        & defrag.exe C: /U /V 2>&1 | Tee-Object -FilePath $defragLog
        $defragExit = $LASTEXITCODE
    }

    $report = [ordered]@{
        Hostname          = $host4
        IP                = $ip
        AuditTime         = $stamp
        OS                = $os.Caption
        OSVersion         = $os.Version
        OSBuild           = $os.BuildNumber
        RDPEnabled        = ($deny -eq 0)
        RDPFirewallRulesOn = $rdpRulesOn
        FirewallProfiles  = $profiles
        LocalPorts        = $listening
        DefragExitCode    = $defragExit
        DefragLogFile     = $defragLog
        DefragSummary     = @(Get-Content $defragLog -ErrorAction SilentlyContinue | Where-Object { $_.Trim() } | Select-Object -Last 15)
    }
    $file = "$OutDir\audit-$host4.json"
    $report | ConvertTo-Json -Depth 4 | Set-Content $file -Encoding UTF8
    Write-Host "Saved $file and $defragLog" -ForegroundColor Green
    [pscustomobject]$report | Select-Object Hostname, IP, OSBuild, RDPEnabled, RDPFirewallRulesOn, DefragExitCode | Format-List
}

# ---------------------------------------------------------------- MERGE
if ($Mode -eq 'Merge') {
    $audits = @(Get-ChildItem $OutDir -Filter 'audit-*.json' |
        ForEach-Object { Get-Content $_.FullName -Raw | ConvertFrom-Json })
    $sweep = $null
    if (Test-Path "$OutDir\sweep-matrix.json") {
        $sweep = Get-Content "$OutDir\sweep-matrix.json" -Raw | ConvertFrom-Json
    }

    $all = [ordered]@{
        Framework   = 'CyberOps Decentralized Policy Framework - Route 2'
        Generated   = $stamp
        Auditor     = $env:COMPUTERNAME
        Targets     = $Targets
        Ports       = $Ports
        SweepMatrix = $sweep
        Endpoints   = $audits
    }
    $json = "$OutDir\consolidated-compliance-audit.json"
    $all | ConvertTo-Json -Depth 6 | Set-Content $json -Encoding UTF8

    $txt = "$OutDir\consolidated-compliance-audit.txt"
    $lines = @("CyberOps Route 2 Compliance Audit - $stamp", '', '== Port sweep matrix ==')
    if ($sweep) { $lines += ($sweep | Format-Table -AutoSize | Out-String) }
    $lines += '== Endpoint audits =='
    $lines += ($audits | Select-Object Hostname, IP, OSBuild, RDPEnabled, RDPFirewallRulesOn, DefragExitCode |
        Format-Table -AutoSize | Out-String)
    $lines | Set-Content $txt -Encoding UTF8

    Get-Content $txt
    Write-Host "Saved $json and $txt  ($($audits.Count) laptop(s) included)" -ForegroundColor Green
}

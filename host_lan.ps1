# One-click LAN hosting helper for ConsentLedger (CyberNex CB26-071)
# Hosts on:
#   - This PC:                http://localhost:8080/
#   - Other PC / Mobile LAN:  http://<Wi-Fi-IP>:8080/
# Keeps unmodified seed_app (port 8000) shielded from LAN firewall rules.

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

# 1. Detect working Python 3 (handles fresh installs before PATH refresh)
$pythonCmd = $null
foreach ($cand in @("py", "python", "python3")) {
    try {
        if ($cand -eq "py") {
            $ver = & py -3 --version 2>&1
            if ($LASTEXITCODE -eq 0 -and $ver -match "Python 3") { $pythonCmd = @("py", "-3"); break }
        } else {
            $ver = & $cand --version 2>&1
            if ($LASTEXITCODE -eq 0 -and $ver -match "Python 3") { $pythonCmd = @($cand); break }
        }
    } catch {}
}

if (-not $pythonCmd) {
    $found = Get-ChildItem -Path "$env:LOCALAPPDATA\Programs\Python", "C:\Program Files\Python*", "C:\Python*" -Filter "python.exe" -Recurse -ErrorAction SilentlyContinue |
        Sort-Object FullName -Descending | Select-Object -First 1 -ExpandProperty FullName
    if ($found) { $pythonCmd = @($found) }
}

if (-not $pythonCmd) {
    Write-Host "[!] Python 3 was not found yet." -ForegroundColor Yellow
    Write-Host "    Finish installing Python 3 (check 'Add Python to PATH'), then re-run: .\host_lan.ps1" -ForegroundColor Yellow
    exit 1
}

# 2. Detect primary LAN IPv4 (prefer Wi-Fi / non-VirtualBox adapters)
$ip = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object {
        $_.IPAddress -notlike "127.*" -and
        $_.IPAddress -notlike "169.254.*" -and
        $_.IPAddress -notlike "192.168.56.*" -and
        $_.InterfaceAlias -notmatch "Loopback|vEthernet|VirtualBox|VMware"
    } |
    Sort-Object { if ($_.InterfaceAlias -match "Wi-Fi|WLAN") { 0 } else { 1 } } |
    Select-Object -First 1 -ExpandProperty IPAddress

if (-not $ip) { $ip = "<PC-LAN-IP>" }

# 3. Check inbound firewall rule for TCP 8080 (never open 8000!)
$fwRule = Get-NetFirewallRule -DisplayName "ConsentLedger Proxy (TCP 8080)" -ErrorAction SilentlyContinue
Write-Host ""
Write-Host "=== ConsentLedger LAN Hosting ===" -ForegroundColor Cyan
Write-Host "This PC:              http://localhost:8080/" -ForegroundColor Green
Write-Host "Other PC / Mobile:    http://${ip}:8080/" -ForegroundColor Green
Write-Host "Security note:        Only port 8080 should be exposed; keep port 8000 (seed_app) private." -ForegroundColor DarkGray
Write-Host ""

if (-not $fwRule) {
    Write-Host "[i] Windows Firewall rule for TCP 8080 is not set yet." -ForegroundColor Yellow
    Write-Host "    If other PCs or mobile cannot connect, run this ONCE in Administrator PowerShell:" -ForegroundColor Yellow
    Write-Host '    New-NetFirewallRule -DisplayName "ConsentLedger Proxy (TCP 8080)" -Direction Inbound -Protocol TCP -LocalPort 8080 -RemoteAddress LocalSubnet -Action Allow -Profile Any' -ForegroundColor White
    Write-Host ""
} else {
    Write-Host "[OK] Firewall rule 'ConsentLedger Proxy (TCP 8080)' is present." -ForegroundColor Green
    Write-Host ""
}

# 4. Launch ConsentLedger (loopback-only seed_app + hardened reverse proxy exposed on LAN)
$env:GOV_PROXY_HOST = "0.0.0.0"
Write-Host "[i] Admin token for other PC / mobile login is stored in: governance_state\admin.token" -ForegroundColor Yellow
Write-Host ""
$exe = $pythonCmd[0]
$argsList = @()
if ($pythonCmd.Length -gt 1) { $argsList += $pythonCmd[1..($pythonCmd.Length - 1)] }
$argsList += "run.py"
& $exe @argsList

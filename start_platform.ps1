# One-click launcher for DPDP Shield Web Console (PowerShell)
param(
    [int]$Port = 8080,
    [switch]$LiveUpstream
)

$ErrorActionPreference = "Stop"
Set-Location -Path $PSScriptRoot
$env:PYTHONPATH = Join-Path $PSScriptRoot "src"

$KeyPath = Join-Path $PSScriptRoot "data\master.key"
if (-not (Test-Path $KeyPath)) {
    python -m dpdp_shield.cli init-key --out $KeyPath
}
$env:DPDP_MASTER_KEY_FILE = $KeyPath

if (-not $env:DPDP_ADMIN_TOKEN) {
    $env:DPDP_ADMIN_TOKEN = python -c "import secrets; print(secrets.token_hex(24))"
}

$Url = "http://127.0.0.1:$Port/"
Write-Host ""
Write-Host "  DPDP Shield Console" -ForegroundColor Cyan
Write-Host "  -------------------" -ForegroundColor DarkCyan
Write-Host "  URL         : $Url" -ForegroundColor Green
Write-Host "  ADMIN TOKEN : $env:DPDP_ADMIN_TOKEN" -ForegroundColor Yellow
Write-Host "  Mode        : $(if ($LiveUpstream) { 'Live Upstream' } else { 'Mock LLM (no API key needed)' })"
Write-Host ""
Write-Host "  Paste the ADMIN TOKEN into the bar at the top of the page." -ForegroundColor Gray
Write-Host ""

Start-Process $Url | Out-Null

if ($LiveUpstream) {
    python -m dpdp_shield.cli serve --port $Port
} else {
    python -m dpdp_shield.cli serve --mock --port $Port
}

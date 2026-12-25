# Local checks only. No third-party page is opened.
[CmdletBinding()]
param()
$compose = Join-Path $PSScriptRoot 'sandbox/qr-browser-sandbox/docker-compose.yml'
$checks = [ordered]@{
    'PostgreSQL TCP 5432' = { Test-NetConnection localhost -Port 5432 -InformationLevel Quiet -WarningAction SilentlyContinue }
    'Docker engine' = { docker info --format '{{.ServerVersion}}' *> $null; $LASTEXITCODE -eq 0 }
    'Sandbox services' = {
        $names = @(docker compose -f $compose ps --services --filter status=running 2>$null)
        $LASTEXITCODE -eq 0 -and 'api-gateway' -in $names -and 'browser-worker' -in $names -and 'egress-proxy' -in $names
    }
    'Sandbox gateway 8765' = {
        $reply = Invoke-RestMethod http://127.0.0.1:8765/health -TimeoutSec 5
        $reply.status -eq 'ok' -and $reply.service -eq 'qr-browser-sandbox'
    }
    'Spring Boot health' = { (Invoke-RestMethod http://127.0.0.1:8081/actuator/health -TimeoutSec 5).status -eq 'UP' }
    'Dashboard 8081' = { (Invoke-WebRequest http://127.0.0.1:8081/ -UseBasicParsing -TimeoutSec 5).StatusCode -eq 200 }
}
$failed = 0
foreach ($name in $checks.Keys) {
    try { $ok = & ($checks[$name]) } catch { $ok = $false }
    if ($ok) { Write-Host "PASS  $name" -ForegroundColor Green }
    else { Write-Host "FAIL  $name" -ForegroundColor Red; $failed++ }
}
if ($failed) { Write-Host "$failed check(s) failed."; exit 1 }
Write-Host 'All six checks passed.'
exit 0

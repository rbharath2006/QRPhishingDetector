# Only stop Java launched by this project's start-project.ps1.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$compose = Join-Path $PSScriptRoot 'sandbox/qr-browser-sandbox/docker-compose.yml'
$jar = Join-Path $PSScriptRoot 'target/qr_phishing_detector-0.0.1-SNAPSHOT.jar'
if (!(Test-Path -LiteralPath $compose)) { throw 'Place this script beside pom.xml.' }
$owned = @(Get-CimInstance Win32_Process -Filter "Name='java.exe'" |
    Where-Object { $_.CommandLine -and $_.CommandLine.Contains('-Dqr.launcher=local -jar "' + $jar + '"') })
foreach ($app in $owned) {
    $proc = Get-Process -Id $app.ProcessId -ErrorAction SilentlyContinue
    if (!$proc) { continue }
    if ($proc.ProcessName -ne 'java' -or [Math]::Abs(($proc.StartTime - $app.CreationDate).TotalSeconds) -gt 1) {
        throw 'Process identity changed. Retry shutdown.'
    }
    Stop-Process -InputObject $proc -ErrorAction Stop
    if (!$proc.WaitForExit(15000)) { throw 'Java did not exit in time.' }
    Write-Host 'Spring Boot stopped.'
}
if (!$owned.Count) { Write-Host 'No script-managed Spring Boot process found.' }
if (Get-NetTCPConnection -State Listen -LocalPort 8081 -ErrorAction SilentlyContinue) {
    Write-Warning 'Port 8081 is still in use. Other processes were left alone.'
}
docker compose -f $compose stop
if ($LASTEXITCODE -ne 0) { throw 'Could not confirm sandbox shutdown. Check Docker Desktop.' }
Write-Host 'Sandbox stopped. Images retained. PostgreSQL and Docker Desktop left running.'

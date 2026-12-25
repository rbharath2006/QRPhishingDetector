# Windows PowerShell 5.1+ | Run from the project root. Use -Rebuild for Docker source changes.
[CmdletBinding()]
param([switch]$Rebuild, [switch]$NoBrowser)
$ErrorActionPreference = 'Stop'
$compose = Join-Path $PSScriptRoot 'sandbox/qr-browser-sandbox/docker-compose.yml'
$jar = Join-Path $PSScriptRoot 'target/qr_phishing_detector-0.0.1-SNAPSHOT.jar'
$homeUrl = 'http://127.0.0.1:8081'
function Test-QrDocker {
    try { docker info --format '{{.ServerVersion}}' *> $null; return ($LASTEXITCODE -eq 0) }
    catch { return $false }
}
function Test-QrHealth($url, $expected) {
    try { return ((Invoke-RestMethod -Uri $url -TimeoutSec 3).status -eq $expected) }
    catch { return $false }
}
Push-Location $PSScriptRoot
try {
    foreach ($file in @('pom.xml','mvnw.cmd',$compose)) {
        if (!(Test-Path -LiteralPath $file)) { throw "Missing $file. Place all three scripts beside pom.xml." }
    }
    $java = (Get-Command java.exe -CommandType Application).Source
    Get-Command docker -ErrorAction Stop | Out-Null
    $listener = Get-NetTCPConnection -State Listen -LocalPort 8081 -ErrorAction SilentlyContinue
    if ($listener) {
        $running = Get-CimInstance Win32_Process -Filter "Name='java.exe'" |
            Where-Object { $_.CommandLine -like '*-Dqr.launcher=local*' -and $_.CommandLine.Contains($jar) -and $_.ProcessId -in $listener.OwningProcess }
        if (!$running) { throw 'Port 8081 is occupied. Stop the previous app in its own terminal first.' }
        if ($Rebuild) { throw 'Run .\stop-project.ps1 before rebuilding.' }
    }
    Write-Host '[1/5] Checking local PostgreSQL'
    if (!(Test-NetConnection localhost -Port 5432 -InformationLevel Quiet -WarningAction SilentlyContinue)) {
        $services = @(Get-Service -Name 'postgresql*' -ErrorAction SilentlyContinue)
        if ($services.Count -eq 1 -and $services[0].Status -eq 'Stopped') {
            try { Start-Service -Name $services[0].Name }
            catch { throw 'Start PostgreSQL in Windows Services, then retry.' }
        }
        if (!(Test-NetConnection localhost -Port 5432 -InformationLevel Quiet -WarningAction SilentlyContinue)) {
            throw 'Start local PostgreSQL on port 5432, then retry.'
        }
    }
    Write-Host '[2/5] Checking Docker Desktop'
    if (!(Test-QrDocker)) {
        $desktop = @("$env:LOCALAPPDATA\Programs\DockerDesktop\Docker Desktop.exe",
                     "$env:ProgramFiles\Docker\Docker\Docker Desktop.exe") |
                     Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
        if (!$desktop) { throw 'Open Docker Desktop manually, wait for the engine, then retry.' }
        Start-Process -FilePath $desktop
        $deadline = (Get-Date).AddMinutes(3)
        while (!(Test-QrDocker)) {
            if ((Get-Date) -gt $deadline) { throw 'Docker engine timed out. Check Docker Desktop.' }
            Start-Sleep 3
        }
    }
    Write-Host '[3/5] Starting sandbox'
    $flags = @()
    if ($Rebuild) { $flags += '--build' }
    docker compose -f $compose up -d @flags
    if ($LASTEXITCODE -ne 0) { throw 'Docker Compose startup failed.' }
    $deadline = (Get-Date).AddSeconds(90)
    while (!(Test-QrHealth 'http://127.0.0.1:8765/health' 'ok')) {
        if ((Get-Date) -gt $deadline) { throw 'Gateway timed out. Run .\check-health.ps1.' }
        Start-Sleep 2
    }
    Write-Host '[4/5] Checking Spring Boot'
    if (!$listener) {
        $build = $Rebuild -or !(Test-Path -LiteralPath $jar)
        if (!$build) {
            $stamp = (Get-Item -LiteralPath $jar).LastWriteTimeUtc
            $build = (Get-Item pom.xml).LastWriteTimeUtc -gt $stamp -or [bool](Get-ChildItem -Path 'src/main' -File -Recurse |
                Where-Object { $_.LastWriteTimeUtc -gt $stamp } | Select-Object -First 1)
        }
        if ($build) {
            & .\mvnw.cmd clean package -DskipTests
            if ($LASTEXITCODE -ne 0 -or !(Test-Path $jar)) { throw 'Packaging failed. Check Maven output.' }
        }
        $settings = @{
            DB_URL='jdbc:postgresql://localhost:5432/qr_phishing_db'
            DB_USERNAME='qr_detector_app'
            SERVER_PORT='8081'
            SERVER_ADDRESS='127.0.0.1'
            SANDBOX_ENABLED='true'
            REDIRECT_ANALYSIS_ENABLED='true'
            SANDBOX_GATEWAY_URL='http://127.0.0.1:8765'
        }
        if (!$env:DB_PASSWORD) {
            $secret = Read-Host 'PostgreSQL password for qr_detector_app' -AsSecureString
            if (!$secret.Length) { throw 'Password required.' }
            $settings.DB_PASSWORD = [Net.NetworkCredential]::new('', $secret).Password
            $secret.Dispose()
        }
        $old = @{}
        try {
            foreach ($key in $settings.Keys) {
                $old[$key] = [Environment]::GetEnvironmentVariable($key)
                [Environment]::SetEnvironmentVariable($key,$settings[$key],'Process')
            }
            $process = Start-Process -FilePath $java -ArgumentList ('-Dqr.launcher=local -jar "' + $jar + '"') -WorkingDirectory $PSScriptRoot -WindowStyle Hidden -PassThru -RedirectStandardOutput "$PSScriptRoot\target\qr-app.log" -RedirectStandardError "$PSScriptRoot\target\qr-error.log"
        } finally {
            foreach ($key in $old.Keys) { [Environment]::SetEnvironmentVariable($key,$old[$key],'Process') }
            $settings.Clear()
        }
    } else { Write-Host 'Already running. Stop and start again to pick up changes.' }
    Write-Host '[5/5] Waiting for Spring Boot'
    $deadline = (Get-Date).AddSeconds(100)
    while (!(Test-QrHealth "$homeUrl/actuator/health" 'UP')) {
        if ((!$listener -and $process.HasExited) -or (Get-Date) -gt $deadline) {
            throw 'Spring Boot unavailable. Check target\qr-app.log and target\qr-error.log.'
        }
        Start-Sleep 2
    }
    Write-Host "Ready: $homeUrl/" -ForegroundColor Green
    if (!$NoBrowser) { Start-Process "$homeUrl/" }
} finally { Pop-Location }

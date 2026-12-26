# Запускает весь SecretVuln в Docker (docker-compose.prod.yml).
# Использование:  powershell -ExecutionPolicy Bypass -File scripts\start.ps1 [-Port 8080] [-Mcp]
param(
    [int]$Port = 0,
    [switch]$Mcp
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$envFile = Join-Path $root ".env.prod"
$composeFile = Join-Path $root "docker-compose.prod.yml"

function New-Secret {
    $bytes = New-Object byte[] 32
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    -join ($bytes | ForEach-Object { $_.ToString("x2") })
}

function Save-Text($path, $text) {
    [System.IO.File]::WriteAllText($path, $text, (New-Object System.Text.UTF8Encoding($false)))
}

docker version --format "{{.Server.Version}}" | Out-Null
if ($LASTEXITCODE -ne 0) { Write-Host "Docker не отвечает — запустите Docker Desktop." -ForegroundColor Red; exit 1 }

if (-not (Test-Path $envFile)) {
    $volumes = docker volume ls -q --filter "name=secretvuln-app_postgres_data"
    if ($volumes) {
        Write-Host "База уже создана (том secretvuln-app_postgres_data), а .env.prod нет." -ForegroundColor Red
        Write-Host "Верните прежний .env.prod: со случайным паролем к этой базе не подключиться."
        exit 1
    }
    $text = [System.IO.File]::ReadAllText((Join-Path $root ".env.prod.example"))
    $text = $text -replace "(?m)^SV_DB_PASSWORD=[^\r\n]*", "SV_DB_PASSWORD=$(New-Secret)"
    $text = $text -replace "(?m)^SV_JWT_SECRET=[^\r\n]*", "SV_JWT_SECRET=$(New-Secret)"
    # Сначала пустой файл с доступом только владельцу, потом секреты
    New-Item -ItemType File -Path $envFile | Out-Null
    if ($env:OS -eq "Windows_NT") {
        $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        & icacls $envFile /inheritance:r /grant:r "*${me}:F" | Out-Null
    } else {
        & chmod 600 $envFile
    }
    if ($LASTEXITCODE -ne 0) { Remove-Item $envFile; throw "Не удалось ограничить доступ к .env.prod" }
    Save-Text $envFile $text
    Write-Host "Создан .env.prod со случайными секретами. Сохраните его копию." -ForegroundColor Yellow
}

if ($Port -gt 0) {
    $text = [System.IO.File]::ReadAllText($envFile)
    if ($text -match "(?m)^SV_HTTP_PORT=") {
        $text = $text -replace "(?m)^SV_HTTP_PORT=[^\r\n]*", "SV_HTTP_PORT=$Port"
    } else {
        $text += "`nSV_HTTP_PORT=$Port`n"
    }
    Save-Text $envFile $text
}

$compose = @("compose", "--env-file", $envFile, "-f", $composeFile)
if ($Mcp) { $compose += @("--profile", "mcp") }

Write-Host "Сборка и запуск (первый раз — несколько минут)..." -ForegroundColor Cyan
& docker @compose up -d --build --wait --wait-timeout 300
if ($LASTEXITCODE -ne 0) {
    Write-Host "`nСтек не поднялся. Состояние и логи:" -ForegroundColor Red
    & docker @compose ps -a
    & docker @compose logs --tail 40 migrate api web
    exit 1
}

# Порт берём у compose: он учитывает и .env.prod, и переменные окружения
$published = (& docker @compose port web 8080) -replace "^.*:", ""
$prefix = "docker compose --env-file .env.prod -f docker-compose.prod.yml"

Write-Host "`nГотово: http://localhost:$published" -ForegroundColor Green
Write-Host "`nАдминистратор (пароль спросит сама команда, из каталога проекта):"
Write-Host "  $prefix exec api python -m app.cli create-admin --email you@example.com"
Write-Host "Остановить:"
Write-Host "  $prefix --profile mcp down"

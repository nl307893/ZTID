$ErrorActionPreference = "Stop"

$projectRoot = $PSScriptRoot
$python = Join-Path $projectRoot ".venv\Scripts\python.exe"
$previousTestDatabaseUrl = $env:TEST_DATABASE_URL
$containerName = "ztid-test-" + [guid]::NewGuid().ToString("N").Substring(0, 12)
$containerId = $null
$testExitCode = 1

Push-Location $projectRoot
try {
    if (-not (Test-Path $python)) {
        if (-not (Get-Command python -ErrorAction SilentlyContinue)) {
            throw "Python 3.11+ is required and must be available on PATH."
        }
        & python -m venv .venv
        if ($LASTEXITCODE -ne 0) {
            throw "Could not create the .venv environment."
        }
    }

    Write-Host "Installing Python dependencies..."
    & $python -m pip install --disable-pip-version-check -r requirements.txt
    if ($LASTEXITCODE -ne 0) {
        throw "Could not install Python dependencies."
    }

    & docker info --format '{{.ServerVersion}}' *> $null
    if ($LASTEXITCODE -ne 0) {
        throw "Docker Desktop must be running to start the temporary test database."
    }

    $dbPassword = "ztid-" + [guid]::NewGuid().ToString("N")
    $dockerArgs = @(
        "run", "--detach", "--rm",
        "--name", $containerName,
        "--env", "POSTGRES_DB=ztid_test",
        "--env", "POSTGRES_USER=ztid_test",
        "--env", "POSTGRES_PASSWORD=$dbPassword",
        "--publish", "127.0.0.1::5432",
        "--health-cmd", "pg_isready -U ztid_test -d ztid_test",
        "--health-interval", "2s",
        "--health-timeout", "5s",
        "--health-retries", "30",
        "postgres:17-alpine"
    )
    $containerId = & docker @dockerArgs
    if ($LASTEXITCODE -ne 0) {
        throw "Could not start the temporary PostgreSQL container."
    }

    $portMapping = & docker port $containerName "5432/tcp"
    if ($LASTEXITCODE -ne 0 -or $portMapping -notmatch "127\.0\.0\.1:(\d+)") {
        throw "Could not determine the temporary PostgreSQL port."
    }
    $hostPort = $Matches[1]

    $databaseReady = $false
    for ($attempt = 0; $attempt -lt 60; $attempt++) {
        $health = & docker inspect --format "{{.State.Health.Status}}" $containerName
        if ($LASTEXITCODE -ne 0) {
            throw "Could not check PostgreSQL readiness."
        }
        if ($health -eq "healthy") {
            $databaseReady = $true
            break
        }
        if ($health -eq "unhealthy") {
            throw "The temporary PostgreSQL container became unhealthy."
        }
        Start-Sleep -Seconds 1
    }
    if (-not $databaseReady) {
        throw "Timed out waiting for the temporary PostgreSQL database."
    }

    $env:TEST_DATABASE_URL = "postgresql+psycopg://ztid_test:$dbPassword@127.0.0.1:$hostPort/ztid_test"
    Write-Host "Running all Python tests..."
    & $python -m unittest discover -s tests -p "test_*.py" -v
    $testExitCode = $LASTEXITCODE
}
finally {
    if ($containerId) {
        & docker stop $containerName *> $null
    }
    if ($null -eq $previousTestDatabaseUrl) {
        Remove-Item Env:\TEST_DATABASE_URL -ErrorAction SilentlyContinue
    }
    else {
        $env:TEST_DATABASE_URL = $previousTestDatabaseUrl
    }
    Pop-Location
}

if ($testExitCode -ne 0) {
    exit $testExitCode
}

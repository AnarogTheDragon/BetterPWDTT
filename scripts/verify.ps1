param(
    [string]$RootDir = (Split-Path -Parent $PSScriptRoot),
    [switch]$Core,
    [switch]$Build
)

$ErrorActionPreference = "Stop"

$logDir = Join-Path $env:TEMP "betterpwdtt-verify"
New-Item -ItemType Directory -Force -Path $logDir | Out-Null

function Invoke-VerifyStep {
    param(
        [string]$Name,
        [string]$WorkDir,
        [scriptblock]$Command
    )
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $logFile = Join-Path $logDir ($Name.ToLower().Replace(" ", "-") + ".log")
    Push-Location $WorkDir
    $prevEAP = $ErrorActionPreference
    try {
        $ErrorActionPreference = "Continue"
        $global:LASTEXITCODE = 0
        $output = (& $Command 2>&1 | ForEach-Object { "$_" }) -join "`n"
        $exit = $LASTEXITCODE
        $sw.Stop()
        [System.IO.File]::WriteAllText($logFile, $output, [System.Text.UTF8Encoding]::new($false))

        if ($exit -ne 0) {
            Write-Host ("[FAIL] {0} ({1:N1}s) -> log: {2}" -f $Name, $sw.Elapsed.TotalSeconds, $logFile) -ForegroundColor Red
            $lines = $output -split "`r?`n"
            $tail = $lines | Select-Object -Last 40
            $tail | ForEach-Object { Write-Host "  | $_" }
            throw "Verification step '$Name' failed with exit code $exit"
        }
        Write-Host ("[PASS] {0} ({1:N1}s)" -f $Name, $sw.Elapsed.TotalSeconds) -ForegroundColor Green
    } finally {
        $ErrorActionPreference = $prevEAP
        Pop-Location
    }
}

Write-Host "=== BetterPWDTT Verification ($RootDir) ==="

Invoke-VerifyStep -Name "server-tests" -WorkDir (Join-Path $RootDir "server") -Command {
    go test -count=1 ./...
}

Invoke-VerifyStep -Name "backend-tests" -WorkDir $RootDir -Command {
    go test -v ./backend/...
}

Invoke-VerifyStep -Name "app-tests" -WorkDir $RootDir -Command {
    go test -v .
}

if ($Core) {
    Invoke-VerifyStep -Name "core-tests" -WorkDir $RootDir -Command {
        go test ./core/...
    }
} else {
    Write-Host "[SKIP] core-tests (pass -Core to run network TURN/VK test suite)" -ForegroundColor DarkGray
}

$feDir = Join-Path $RootDir "frontend"
Invoke-VerifyStep -Name "frontend-lint" -WorkDir $feDir -Command {
    npm run lint
}
Invoke-VerifyStep -Name "frontend-test" -WorkDir $feDir -Command {
    npm test
}
Invoke-VerifyStep -Name "frontend-build" -WorkDir $feDir -Command {
    npm run build
}

if ($Build) {
    Invoke-VerifyStep -Name "wails3-build" -WorkDir $RootDir -Command {
        wails3 build
    }
    $exePath = Join-Path $RootDir "bin\BetterPWDTT.exe"
    if (-not (Test-Path $exePath)) {
        throw "Missing built executable: $exePath"
    }
    $raw = [System.IO.File]::ReadAllBytes($exePath)
    $ascii = [System.Text.Encoding]::ASCII.GetString($raw)
    if (-not $ascii.Contains("requireAdministrator")) {
        throw "Built binary is missing requireAdministrator manifest!"
    }
    $sizeMB = [Math]::Round((Get-Item $exePath).Length / 1MB, 2)
    Write-Host ("[PASS] binary-check ({0} MB, requireAdministrator manifest verified)" -f $sizeMB) -ForegroundColor Green
}

Write-Host "All verification steps succeeded. Logs: $logDir"

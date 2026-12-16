param(
    [string]$RootDir = (Split-Path -Parent $PSScriptRoot)
)

$ErrorActionPreference = "Stop"

$serverDir = Join-Path $RootDir "server"
$outDir = Join-Path $RootDir "backend\deployassets"
New-Item -ItemType Directory -Force -Path $outDir | Out-Null

function Compress-GzipFile {
    param([string]$InputPath, [string]$OutputPath)
    $inStream = [System.IO.File]::OpenRead($InputPath)
    $outStream = [System.IO.File]::Create($OutputPath)
    $gzip = New-Object System.IO.Compression.GzipStream($outStream, [System.IO.Compression.CompressionLevel]::Optimal)
    try {
        $inStream.CopyTo($gzip)
    } finally {
        $gzip.Dispose()
        $outStream.Dispose()
        $inStream.Dispose()
    }
}

$targets = @(
    @{ Arch = "amd64"; Out = "wdtt-server-linux-amd64" },
    @{ Arch = "arm64"; Out = "wdtt-server-linux-arm64" }
)

Push-Location $serverDir
try {
    foreach ($t in $targets) {
        $tmpBin = Join-Path $env:TEMP $t.Out
        $gzPath = Join-Path $outDir ($t.Out + ".gz")
        Write-Host "Building Linux/$($t.Arch) wdtt-server..."
        $env:GOOS = "linux"
        $env:GOARCH = $t.Arch
        $env:CGO_ENABLED = "0"
        go build -trimpath -ldflags="-s -w" -o $tmpBin .
        if ($LASTEXITCODE -ne 0) {
            throw "go build failed for linux/$($t.Arch)"
        }
        Compress-GzipFile -InputPath $tmpBin -OutputPath $gzPath
        Remove-Item $tmpBin -Force -ErrorAction SilentlyContinue
        $sizeMB = [Math]::Round((Get-Item $gzPath).Length / 1MB, 2)
        Write-Host "  -> $gzPath ($sizeMB MB)"
    }
} finally {
    Remove-Item Env:\GOOS -ErrorAction SilentlyContinue
    Remove-Item Env:\GOARCH -ErrorAction SilentlyContinue
    Remove-Item Env:\CGO_ENABLED -ErrorAction SilentlyContinue
    Pop-Location
}

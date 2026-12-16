param(
    [Parameter(Mandatory = $true)]
    [string]$Version,
    [string]$Notes = "",
    [string]$RootDir = "",
    [switch]$WithCore,
    [switch]$RebuildServer,
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
if ([string]::IsNullOrWhiteSpace($RootDir)) {
    $RootDir = Split-Path -Parent $PSScriptRoot
}

$ver = $Version.Trim().TrimStart("v", "V")
if ($ver -notmatch '^\d+\.\d+\.\d+$') {
    throw "Invalid version '$Version'. Expected semver like 2.0.1 or v2.0.1"
}
$tag = "v$ver"
$utf8NoBom = [System.Text.UTF8Encoding]::new($false)

function Find-GhCli {
    $cmd = Get-Command gh -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $std = "C:\Program Files\GitHub CLI\gh.exe"
    if (Test-Path $std) { return $std }
    return $null
}

function Set-VersionInFiles {
    param([string]$Root, [string]$NewVer)

    # 1. backend/paths.go
    $pathsGo = Join-Path $Root "backend\paths.go"
    $c = [System.IO.File]::ReadAllText($pathsGo, $utf8NoBom)
    $c2 = [regex]::Replace($c, '(const AppVersion = ")([^"]+)(")', "`${1}$NewVer`$3")
    if ($c2 -eq $c -and $c -notmatch [regex]::Escape("const AppVersion = `"$NewVer`"")) {
        throw "Failed to update AppVersion in $pathsGo"
    }
    [System.IO.File]::WriteAllText($pathsGo, $c2, $utf8NoBom)

    # 2. build/config.yml
    $cfgYml = Join-Path $Root "build\config.yml"
    $c = [System.IO.File]::ReadAllText($cfgYml, $utf8NoBom)
    $c2 = [regex]::Replace($c, '(?m)^(\s*version:\s*")([^"]+)(")', "`${1}$NewVer`$3")
    [System.IO.File]::WriteAllText($cfgYml, $c2, $utf8NoBom)

    # 3. build/windows/info.json
    $infoJson = Join-Path $Root "build\windows\info.json"
    $c = [System.IO.File]::ReadAllText($infoJson, $utf8NoBom)
    $c2 = [regex]::Replace($c, '("(?:file_version|product_version|FileVersion|ProductVersion)":\s*")([^"]+)(")', "`${1}$NewVer`$3")
    [System.IO.File]::WriteAllText($infoJson, $c2, $utf8NoBom)

    # 4. build/windows/BetterPWDTT.exe.manifest (4-part Windows version)
    $manifest = Join-Path $Root "build\windows\BetterPWDTT.exe.manifest"
    $c = [System.IO.File]::ReadAllText($manifest, $utf8NoBom)
    $c2 = [regex]::Replace($c, '(<assemblyIdentity[^>]*\bversion=")([^"]+)(")', "`${1}$NewVer.0`$3")
    [System.IO.File]::WriteAllText($manifest, $c2, $utf8NoBom)

    # 5. frontend/package.json
    $pkgJson = Join-Path $Root "frontend\package.json"
    $c = [System.IO.File]::ReadAllText($pkgJson, $utf8NoBom)
    $c2 = [regex]::Replace($c, '(?m)^(\s*"version":\s*")([^"]+)(")', "`${1}$NewVer`$3", 1)
    [System.IO.File]::WriteAllText($pkgJson, $c2, $utf8NoBom)
}

Push-Location $RootDir
try {
    $ghExe = Find-GhCli
    if (-not $DryRun) {
        if (-not $ghExe) {
            throw "GitHub CLI (gh) not found. Install it or run gh auth login."
        }
        $prevEAP = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        & $ghExe auth status 2>&1 | Out-Null
        $authExit = $LASTEXITCODE
        $ErrorActionPreference = $prevEAP
        if ($authExit -ne 0) {
            throw "GitHub CLI is not authenticated. Run 'gh auth login'."
        }
        $ErrorActionPreference = "Continue"
        & $ghExe auth setup-git 2>&1 | Out-Null
        $ErrorActionPreference = $prevEAP
        $existingTag = git tag -l $tag
        if ($existingTag) {
            throw "Git tag '$tag' already exists locally."
        }
    }

    if ($RebuildServer) {
        Write-Host "Rebuilding embedded Linux wdtt-server assets..."
        & (Join-Path $PSScriptRoot "build-server-assets.ps1") -RootDir $RootDir
    }

    if ($DryRun) {
        Write-Host "[DRY RUN] Skipping version file writes, commit, tag, and upload." -ForegroundColor Yellow
    } else {
        Write-Host "Updating version metadata to $ver..."
        Set-VersionInFiles -Root $RootDir -NewVer $ver
    }

    $verifyParams = @{ RootDir = $RootDir; Build = $true }
    if ($WithCore) { $verifyParams.Core = $true }
    & (Join-Path $PSScriptRoot "verify.ps1") @verifyParams

    if ($DryRun) {
        Write-Host "[DRY RUN] Verified cleanly. Ready for release $tag." -ForegroundColor Green
        return
    }

    if ([string]::IsNullOrWhiteSpace($Notes)) {
        $prevTag = (git describe --tags --abbrev=0 2>$null)
        if ($prevTag) {
            $commits = (git log "$prevTag..HEAD" --oneline) | Out-String
            $Notes = "Changes since ${prevTag}:`n`n$commits"
        } else {
            $Notes = "BetterPWDTT release $tag (Windows x64)"
        }
    }

    git add -A
    $staged = git diff --cached --name-only
    if ($staged) {
        git commit -m "chore: release $tag"
        if ($LASTEXITCODE -ne 0) { throw "git commit failed" }
    }

    git tag $tag
    if ($LASTEXITCODE -ne 0) { throw "git tag failed" }

    git push
    if ($LASTEXITCODE -ne 0) { throw "git push failed" }

    git push origin $tag
    if ($LASTEXITCODE -ne 0) { throw "git push tag failed" }

    $exePath = Join-Path $RootDir "bin\BetterPWDTT.exe"
    $notesFile = [System.IO.Path]::GetTempFileName()
    try {
        [System.IO.File]::WriteAllText($notesFile, $Notes, $utf8NoBom)
        & $ghExe release create $tag "${exePath}#BetterPWDTT.exe" --title "BetterPWDTT $tag" --notes-file $notesFile
        if ($LASTEXITCODE -ne 0) { throw "gh release create failed" }
    } finally {
        Remove-Item $notesFile -ErrorAction SilentlyContinue
    }

    Write-Host "Successfully published BetterPWDTT $tag!" -ForegroundColor Green
} finally {
    Pop-Location
}

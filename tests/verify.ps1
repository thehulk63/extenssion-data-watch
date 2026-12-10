$ErrorActionPreference = 'Stop'
$RootDir = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)

foreach ($target in @('dist\chromium', 'dist\firefox')) {
    $targetPath = Join-Path $RootDir $target
    $manifestPath = Join-Path $targetPath 'manifest.json'
    if (-not (Test-Path $manifestPath)) {
        throw "Missing manifest: $manifestPath"
    }
    $manifest = Get-Content $manifestPath -Raw | ConvertFrom-Json
    if ($manifest.manifest_version -ne 3) {
        throw "Expected manifest_version 3 in $manifestPath"
    }

    # Check icons exist
    foreach ($size in @('16', '48', '128')) {
        $iconRel = $manifest.icons.$size
        $iconFull = Join-Path $targetPath ($iconRel -replace '/', '\')
        if (-not (Test-Path $iconFull)) {
            throw "Missing icon $iconFull"
        }
    }

    # Check popup exists
    $popupFull = Join-Path $targetPath ($manifest.action.default_popup -replace '/', '\')
    if (-not (Test-Path $popupFull)) {
        throw "Missing popup $popupFull"
    }

    # Check content scripts exist
    foreach ($cs in $manifest.content_scripts) {
        foreach ($jsRel in $cs.js) {
            $jsFull = Join-Path $targetPath ($jsRel -replace '/', '\')
            if (-not (Test-Path $jsFull)) {
                throw "Missing content script $jsFull"
            }
        }
    }

    # Check target-specific background config
    if ($target -eq 'dist\chromium') {
        if (-not $manifest.background.service_worker) {
            throw "Chromium manifest must define background.service_worker"
        }
        if ($manifest.background.scripts) {
            throw "Chromium manifest must NOT define background.scripts"
        }
        $swFull = Join-Path $targetPath ($manifest.background.service_worker -replace '/', '\')
        if (-not (Test-Path $swFull)) {
            throw "Missing service worker $swFull"
        }
    } else {
        if (-not $manifest.background.scripts) {
            throw "Firefox manifest must define background.scripts"
        }
        if (-not $manifest.browser_specific_settings.gecko.id) {
            throw "Firefox manifest must define gecko.id"
        }
        foreach ($bgRel in $manifest.background.scripts) {
            $bgFull = Join-Path $targetPath ($bgRel -replace '/', '\')
            if (-not (Test-Path $bgFull)) {
                throw "Missing Firefox background script $bgFull"
            }
        }
    }
    Write-Host "PASS: Verified $target manifest & asset paths."
}

$nodeCmd = Get-Command node -ErrorAction SilentlyContinue
if ($nodeCmd) {
    & node (Join-Path $RootDir 'tests\run-tests.js')
    if ($LASTEXITCODE -ne 0) {
        throw "Node unit tests failed with exit code $LASTEXITCODE"
    }
} else {
    Write-Host "INFO: Node.js not installed; skipped JS VM unit tests."
}

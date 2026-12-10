# Build script for DataWatch cross-browser WebExtension
# Generates PNG icons if missing and outputs ready-to-load folders:
#   dist/chromium  -> Chrome, Edge, Brave, Opera, Vivaldi, Arc
#   dist/firefox   -> Firefox 128+

$ErrorActionPreference = 'Stop'

$RootDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$SrcDir = Join-Path $RootDir 'src'
$IconsDir = Join-Path $SrcDir 'icons'
$DistChromium = Join-Path $RootDir 'dist\chromium'
$DistFirefox = Join-Path $RootDir 'dist\firefox'

function New-ShieldIcon {
    param(
        [int]$Size,
        [string]$OutPath
    )
    Add-Type -AssemblyName System.Drawing
    $bmp = New-Object System.Drawing.Bitmap($Size, $Size)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.Clear([System.Drawing.Color]::Transparent)

    $bgBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(255, 11, 17, 32))
    $accentBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(255, 56, 189, 248))
    $innerBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(255, 15, 23, 42))

    $pad = [Math]::Max(1, [int]($Size * 0.06))
    $g.FillEllipse($bgBrush, $pad, $pad, $Size - ($pad * 2), $Size - ($pad * 2))

    $ringPenWidth = [Math]::Max(1.5, $Size * 0.1)
    $ringPen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(255, 56, 189, 248), $ringPenWidth)
    $ringPad = [Math]::Max(2, [int]($Size * 0.14))
    $g.DrawEllipse($ringPen, $ringPad, $ringPad, $Size - ($ringPad * 2), $Size - ($ringPad * 2))

    $eyeW = [Math]::Max(4, [int]($Size * 0.42))
    $eyeH = [Math]::Max(3, [int]($Size * 0.26))
    $eyeX = [int](($Size - $eyeW) / 2)
    $eyeY = [int](($Size - $eyeH) / 2)
    $g.FillEllipse($accentBrush, $eyeX, $eyeY, $eyeW, $eyeH)

    $pupilSize = [Math]::Max(2, [int]($Size * 0.16))
    $pupilX = [int](($Size - $pupilSize) / 2)
    $pupilY = [int](($Size - $pupilSize) / 2)
    $g.FillEllipse($innerBrush, $pupilX, $pupilY, $pupilSize, $pupilSize)

    $g.Dispose()
    $bgBrush.Dispose()
    $accentBrush.Dispose()
    $innerBrush.Dispose()
    $ringPen.Dispose()

    $bmp.Save($OutPath, [System.Drawing.Imaging.ImageFormat]::Png)
    $bmp.Dispose()
}

if (-not (Test-Path $IconsDir)) {
    New-Item -ItemType Directory -Path $IconsDir -Force | Out-Null
}

foreach ($size in @(16, 48, 128)) {
    $iconPath = Join-Path $IconsDir "icon$size.png"
    New-ShieldIcon -Size $size -OutPath $iconPath
}

function Copy-ExtensionTarget {
    param(
        [string]$TargetDir,
        [string]$ManifestName
    )
    if (Test-Path $TargetDir) {
        Remove-Item -Path $TargetDir -Recurse -Force
    }
    New-Item -ItemType Directory -Path $TargetDir -Force | Out-Null

    foreach ($sub in @('background', 'content', 'dashboard', 'icons', 'popup', 'shared')) {
        $srcSub = Join-Path $SrcDir $sub
        $dstSub = Join-Path $TargetDir $sub
        Copy-Item -Path $srcSub -Destination $dstSub -Recurse -Force
    }

    $srcManifest = Join-Path $SrcDir $ManifestName
    $dstManifest = Join-Path $TargetDir 'manifest.json'
    Copy-Item -Path $srcManifest -Destination $dstManifest -Force
}

Copy-ExtensionTarget -TargetDir $DistChromium -ManifestName 'manifest.chromium.json'
Copy-ExtensionTarget -TargetDir $DistFirefox -ManifestName 'manifest.firefox.json'

Write-Host "Built DataWatch targets successfully:"
Write-Host "  Chromium: $DistChromium"
Write-Host "  Firefox:  $DistFirefox"

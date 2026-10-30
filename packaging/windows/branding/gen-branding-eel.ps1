<#
.SYNOPSIS
  Generate the 电鳗云电脑 branding assets from the eel logo PNG.

.DESCRIPTION
  Replaces the old gen-branding.ps1 (which drew the punktfunk lens mark programmatically):
  everything now derives from the supplied source PNG (the electric-eel mark).

    punktfunk.ico              multi-size icon (16..256, PNG-compressed) — setup + exe resources
    punktfunk-tray-*.ico       tray status variants: logo + colored status dot
                               (running=green, stopped=gray, error=red, streaming=blue, degraded=yellow)
    wizard-image-*.bmp         Inno wizard side panel (164x314 @100..200%): navy gradient + logo + wordmark
    wizard-small-*.bmp         header tile (55x55 @100..200%): logo on the dark plate

  Outputs are COMMITTED next to this script; re-run when the logo changes.

.EXAMPLE
  pwsh -File packaging/windows/branding/gen-branding-eel.ps1 -SourcePng C:\path\eel-logo.png
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$SourcePng,
    [string]$OutDir = $PSScriptRoot
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing

$src = [System.Drawing.Image]::FromFile($SourcePng)

# Brand colors sampled from the eel logo plate.
$colTile = [System.Drawing.Color]::FromArgb(255, 0x18, 0x1C, 0x30)   # plate navy
$colPanelTop = [System.Drawing.Color]::FromArgb(255, 0x1E, 0x24, 0x3D)
$colPanelBot = [System.Drawing.Color]::FromArgb(255, 0x10, 0x13, 0x22)
$colText = [System.Drawing.Color]::FromArgb(255, 0xEA, 0xEC, 0xF8)

function New-Canvas([int]$w, [int]$h) {
    $bmp = [System.Drawing.Bitmap]::new($w, $h)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = 'AntiAlias'
    $g.InterpolationMode = 'HighQualityBicubic'
    $g.PixelOffsetMode = 'HighQuality'
    return @($bmp, $g)
}

# --- multi-size ICO (PNG-compressed entries) -------------------------------------------------
function Write-Ico([string]$path, [int[]]$sizes, [scriptblock]$render) {
    $pngs = @()
    foreach ($sz in $sizes) {
        $bmp, $g = New-Canvas $sz $sz
        & $render $g $sz | Out-Null
        $ms = [System.IO.MemoryStream]::new()
        $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
        $pngs += ,$ms.ToArray()
        $g.Dispose(); $bmp.Dispose()
    }
    $fs = [System.IO.File]::Create($path)
    $bw = [System.IO.BinaryWriter]::new($fs)
    $bw.Write([uint16]0); $bw.Write([uint16]1); $bw.Write([uint16]$sizes.Count)
    $off = 6 + 16 * $sizes.Count
    for ($i = 0; $i -lt $sizes.Count; $i++) {
        $sz = $sizes[$i]; $data = $pngs[$i]
        $bw.Write([byte]($sz -band 0xFF)); $bw.Write([byte]($sz -band 0xFF)) # 256 -> 0
        $bw.Write([byte]0); $bw.Write([byte]0)
        $bw.Write([uint16]1); $bw.Write([uint16]32)
        $bw.Write([uint32]$data.Length); $bw.Write([uint32]$off)
        $off += $data.Length
    }
    foreach ($data in $pngs) { $bw.Write($data) }
    $bw.Close(); $fs.Close()
}

# Base icon: the logo as-is (it carries its own dark plate).
Write-Ico (Join-Path $OutDir 'punktfunk.ico') @(16, 24, 32, 48, 64, 128, 256) {
    param($g, $sz)
    $g.Clear([System.Drawing.Color]::Transparent)
    $g.DrawImage($src, 0, 0, $sz, $sz)
}

# Tray variants: logo + status dot bottom-right.
$tray = @(
    @('running',   0x22, 0xC5, 0x5E),
    @('stopped',   0x9C, 0xA3, 0xAF),
    @('error',     0xEF, 0x44, 0x44),
    @('streaming', 0x3B, 0x82, 0xF6),
    @('degraded',  0xEA, 0xB3, 0x08)
)
foreach ($t in $tray) {
    $name = $t[0]; $r = $t[1]; $gg = $t[2]; $b = $t[3]
    Write-Ico (Join-Path $OutDir "punktfunk-tray-$name.ico") @(16, 24, 32, 48) {
        param($g, $sz)
        $g.Clear([System.Drawing.Color]::Transparent)
        $g.DrawImage($src, 0, 0, $sz, $sz)
        $d = [int]($sz * 0.34)
        $brush = [System.Drawing.SolidBrush]::new([System.Drawing.Color]::FromArgb(255, $r, $gg, $b))
        $g.FillEllipse($brush, $sz - $d, $sz - $d, $d, $d)
        $brush.Dispose()
    }
}

# Wizard side panel: 164x314 logical, navy gradient, logo centered, wordmark below.
foreach ($scale in @(100, 125, 150, 175, 200)) {
    $w = 164 * $scale / 100; $h = 314 * $scale / 100
    $bmp, $g = New-Canvas $w $h
    $brush = [System.Drawing.Drawing2D.LinearGradientBrush]::new(
        [System.Drawing.Rectangle]::new(0, 0, $w, $h), $colPanelTop, $colPanelBot, 90.0)
    $g.FillRectangle($brush, 0, 0, $w, $h); $brush.Dispose()
    $logo = [int]($w * 0.62)
    $g.DrawImage($src, [int](($w - $logo) / 2), [int]($h * 0.20), $logo, $logo)
    $font = [System.Drawing.Font]::new('Microsoft YaHei UI', [float](13 * $scale / 100), [System.Drawing.FontStyle]::Bold)
    $tb = [System.Drawing.SolidBrush]::new($colText)
    $fmt = [System.Drawing.StringFormat]::new(); $fmt.Alignment = 'Center'
    $g.DrawString('电鳗云电脑', $font, $tb, [System.Drawing.RectangleF]::new(0, [float]($h * 0.20 + $logo + 8 * $scale / 100), $w, 60), $fmt)
    $fmt.Dispose(); $tb.Dispose(); $font.Dispose()
    $bmp.Save((Join-Path $OutDir "wizard-image-$scale.bmp"), [System.Drawing.Imaging.ImageFormat]::Bmp)
    $g.Dispose(); $bmp.Dispose()
}

# Wizard small tile: 55x55 logical, logo on the dark plate color.
foreach ($scale in @(100, 125, 150, 175, 200)) {
    $sz = 55 * $scale / 100
    $bmp, $g = New-Canvas $sz $sz
    $g.Clear($colTile)
    $m = [int]($sz * 0.06)
    $g.DrawImage($src, $m, $m, $sz - 2 * $m, $sz - 2 * $m)
    $bmp.Save((Join-Path $OutDir "wizard-small-$scale.bmp"), [System.Drawing.Imaging.ImageFormat]::Bmp)
    $g.Dispose(); $bmp.Dispose()
}

$src.Dispose()
Write-Host "branding generated in $OutDir"

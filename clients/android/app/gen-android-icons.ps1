# 从 logo 源图生成安卓 adaptive-icon 资产（前景 + 单色剪影），按密度覆盖 res/drawable-*
param([string]$Source = "C:\Users\dijia\Desktop\logo.png")
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
$base = Split-Path -Parent $MyInvocation.MyCommand.Path
$res = (Resolve-Path (Join-Path $base "src\main\res")).Path
$src = [System.Drawing.Image]::FromFile($Source)

$densities = @(
    @('mdpi', 108), @('hdpi', 162), @('xhdpi', 216), @('xxhdpi', 324), @('xxxhdpi', 432)
)

foreach ($d in $densities) {
    $name = $d[0]; $sz = [int]$d[1]
    # 前景：整图铺满（logo 自带深色底板，adaptive 底色同色系，蒙版裁角后一致）
    $bmp = [System.Drawing.Bitmap]::new($sz, $sz)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = 'AntiAlias'; $g.InterpolationMode = 'HighQualityBicubic'
    $g.Clear([System.Drawing.Color]::Transparent)
    $g.DrawImage($src, 0, 0, $sz, $sz)
    $g.Dispose()
    $bmp.Save((Join-Path $res "drawable-$name\ic_launcher_foreground.png"), [System.Drawing.Imaging.ImageFormat]::Png)

    # 单色剪影：ColorMatrix 把亮度折进 alpha（深色底板→透明，鳗鱼+闪电成剪影），
    # 像素全黑；单趟 DrawImage，不逐像素循环。
    $mono = New-Object System.Drawing.Bitmap($sz, $sz)
    $gm = [System.Drawing.Graphics]::FromImage($mono)
    $gm.SmoothingMode = 'AntiAlias'; $gm.InterpolationMode = 'HighQualityBicubic'
    $gm.Clear([System.Drawing.Color]::Transparent)
    $cm = [System.Drawing.Imaging.ColorMatrix]::new()
    $cm.Matrix00 = 0; $cm.Matrix11 = 0; $cm.Matrix22 = 0   # RGB 输出恒 0（黑）
    $cm.Matrix40 = 0.96; $cm.Matrix41 = 1.88; $cm.Matrix42 = 0.36  # alpha ← 亮度×3.2
    $cm.Matrix43 = 0; $cm.Matrix44 = -0.51                          # alpha 阈值偏移
    $ia = [System.Drawing.Imaging.ImageAttributes]::new()
    $ia.SetColorMatrix($cm)
    $gm.DrawImage($bmp, [System.Drawing.Rectangle]::new(0, 0, $sz, $sz), 0, 0, $sz, $sz,
        [System.Drawing.GraphicsUnit]::Pixel, $ia)
    $ia.Dispose(); $gm.Dispose()
    $mono.Save((Join-Path $res "drawable-$name\ic_launcher_monochrome.png"), [System.Drawing.Imaging.ImageFormat]::Png)
    $bmp.Dispose(); $mono.Dispose()
    Write-Host "drawable-$name done ($sz)"
}
$src.Dispose()

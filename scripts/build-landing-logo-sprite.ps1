$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Docs = Join-Path $Root "docs"
$Html = Join-Path $Docs "index.html"

$Symbols = [ordered]@{
    "logo-small"  = "hush-signature-small.svg"
    "logo-medium" = "hush-signature.svg"
    "logo-large"  = "hush-signature-large.svg"
    "logo-seal"   = "hush-signature-on-seal.svg"
    "logo-icon"   = "hush-app-icon.svg"
}

$FillMap = [ordered]@{
    "#1A1713" = "lg-ink"
    "#F4F0E7" = "lg-paper"
    "#1E4A3A" = "lg-seal"
}

$Parts = [System.Collections.Generic.List[string]]::new()
$Parts.Add('<svg class="logo-sprite" aria-hidden="true" focusable="false" width="0" height="0"><defs>')

foreach ($Entry in $Symbols.GetEnumerator()) {
    $Id = $Entry.Key
    $File = Join-Path $Docs "assets/logo/$($Entry.Value)"
    $Svg = Get-Content -LiteralPath $File -Raw
    $ViewBox = [regex]::Match($Svg, 'viewBox="([^"]+)"').Groups[1].Value
    if (-not $ViewBox) { throw "Missing viewBox in $File" }

    $Svg = [regex]::Replace($Svg, '<title id="t">.*?</title>', '', 'Singleline')
    $Svg = [regex]::Replace($Svg, '<desc id="d">.*?</desc>', '', 'Singleline')
    $Svg = [regex]::Replace($Svg, '<svg[^>]*>', '')
    $Svg = [regex]::Replace($Svg, '</svg>', '')

    foreach ($Fill in $FillMap.Keys) {
        $Svg = $Svg.Replace('fill="' + $Fill + '"', 'class="' + $FillMap[$Fill] + '"')
    }

    $Parts.Add("<symbol id=`"$Id`" viewBox=`"$ViewBox`">" + $Svg.Trim() + "</symbol>")
}

$Parts.Add('</defs></svg>')
$Sprite = $Parts -join ""

$Content = Get-Content -LiteralPath $Html -Raw

$Content = [regex]::Replace($Content, '<svg class="logo-sprite".*?</svg>\s*', '', 'Singleline')

$Content = [regex]::Replace($Content, '(<body id="top">)', '$1' + "`r`n" + $Sprite, 1)

Set-Content -LiteralPath $Html -Value $Content -Encoding UTF8 -NoNewline
Write-Host "Rebuilt docs logo sprite in index.html"

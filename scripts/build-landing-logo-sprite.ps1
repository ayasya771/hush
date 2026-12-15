$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Landing = Join-Path $Root "landing"
$Html = Join-Path $Landing "index.html"

# Logo file -> symbol id.
$Symbols = [ordered]@{
    "logo-small"  = "hush-signature-small.svg"
    "logo-medium" = "hush-signature.svg"
    "logo-large"  = "hush-signature-large.svg"
    "logo-seal"   = "hush-signature-on-seal.svg"
    "logo-icon"   = "hush-app-icon.svg"
}

# Brand fills become token-driven classes so a mode switch repaints the artwork.
$FillMap = [ordered]@{
    "#1A1713" = "lg-ink"
    "#F4F0E7" = "lg-paper"
    "#1E4A3A" = "lg-seal"
}

$Parts = [System.Collections.Generic.List[string]]::new()
$Parts.Add('<svg class="logo-sprite" aria-hidden="true" focusable="false" width="0" height="0"><defs>')

foreach ($Entry in $Symbols.GetEnumerator()) {
    $Id = $Entry.Key
    $File = Join-Path $Landing "assets/logo/$($Entry.Value)"
    $Svg = Get-Content -LiteralPath $File -Raw
    $ViewBox = [regex]::Match($Svg, 'viewBox="([^"]+)"').Groups[1].Value
    if (-not $ViewBox) { throw "Missing viewBox in $File" }

    # Keep only the drawing: drop title/desc (the <use> host carries the label).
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

# Drop the sprite if a previous run already inserted one.
$Content = [regex]::Replace($Content, '<svg class="logo-sprite".*?</svg>\s*', '', 'Singleline')

# Insert the sprite as the first child of <body>.
$Content = [regex]::Replace($Content, '(<body id="top">)', '$1' + "`r`n" + $Sprite, 1)

# Replace every <img> logo with an inline <svg><use> that inherits the tokens.
$Replacements = @(
    @{
        Pattern = '<img src="assets/logo/hush-signature-small\.svg" alt="hush" width="130" height="32">'
        Result  = '<svg class="logo logo-small" viewBox="0 0 522 128" role="img" aria-label="hush"><use href="#logo-small"/></svg>'
    },
    @{
        Pattern = '<picture class="hero-signature">\s*<source media="\(min-width: 900px\)" srcset="assets/logo/hush-signature-large\.svg">\s*<img src="assets/logo/hush-signature\.svg" width="513" height="128">\s*</picture>'
        Result  = '<span class="hero-signature"><svg class="logo logo-medium" viewBox="0 0 513 128" role="img" aria-label="hush"><use href="#logo-medium"/></svg><svg class="logo logo-large" viewBox="0 0 508.5 128" role="img" aria-label="hush"><use href="#logo-large"/></svg></span>'
    },
    @{
        Pattern = '<img src="assets/logo/hush-signature-small\.svg" width="130" height="32">'
        Result  = '<svg class="logo logo-small" viewBox="0 0 522 128" role="img" aria-label="hush"><use href="#logo-small"/></svg>'
    },
    @{
        Pattern = '<img src="assets/logo/hush-app-icon\.svg" width="248" height="248">'
        Result  = '<svg class="logo logo-icon" viewBox="0 0 1024 1024" role="img" aria-label="hush app icon"><use href="#logo-icon"/></svg>'
    },
    @{
        Pattern = '<img src="assets/logo/hush-signature-on-seal\.svg" width="160" height="40">'
        Result  = '<svg class="logo logo-seal" viewBox="0 0 513 128" role="img" aria-label="hush"><use href="#logo-seal"/></svg>'
    }
)

foreach ($Item in $Replacements) {
    if ([regex]::IsMatch($Content, $Item.Pattern)) {
        $Content = [regex]::Replace($Content, $Item.Pattern, $Item.Result)
    }
    elseif (-not $Content.Contains($Item.Result)) {
        throw "Neither source markup nor generated markup found: $($Item.Pattern)"
    }
}

Set-Content -LiteralPath $Html -Value $Content -Encoding UTF8 -NoNewline
Write-Host "Rebuilt landing logo sprite and rewired index.html"

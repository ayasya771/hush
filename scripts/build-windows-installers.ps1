$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$Root = Split-Path -Parent $PSScriptRoot
$Targets = @(
    [pscustomobject]@{ Arch = "x64"; Target = "x86_64-pc-windows-msvc"; Output = "hush-setup-x64.exe" },
    [pscustomobject]@{ Arch = "x86"; Target = "i686-pc-windows-msvc"; Output = "hush-setup-x86.exe" },
    [pscustomobject]@{ Arch = "arm64"; Target = "aarch64-pc-windows-msvc"; Output = "hush-setup-arm64.exe" }
)

function Get-NsisPath {
    $Candidates = @()
    if ($env:HUSH_NSIS_DIR) {
        $Candidates += (Join-Path $env:HUSH_NSIS_DIR "Bin\makensis.exe")
    }
    $Candidates += "C:\Users\Ayasya\tools\nsis\Bin\makensis.exe"
    $Candidates += "C:\Program Files (x86)\NSIS\makensis.exe"
    $Candidates += "C:\Program Files\NSIS\makensis.exe"
    foreach ($Candidate in $Candidates) {
        if (Test-Path -LiteralPath $Candidate) {
            return $Candidate
        }
    }
    $PathMatch = Get-Command makensis.exe -ErrorAction SilentlyContinue
    if ($PathMatch) {
        return $PathMatch.Source
    }
    throw "makensis.exe was not found. Set HUSH_NSIS_DIR to an NSIS installation directory."
}

function Invoke-Checked {
    param([string]$Command, [string[]]$Arguments)
    & $Command @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "$Command failed with exit code $LASTEXITCODE"
    }
}

$Makensis = Get-NsisPath
$OutputDir = Join-Path $Root "dist\windows"
$Metadata = cargo metadata --no-deps --format-version 1 | ConvertFrom-Json
$CargoTargetDir = $Metadata.target_directory
New-Item -ItemType Directory -Force $OutputDir | Out-Null

Invoke-Checked "rustup" @("target", "add", ($Targets.Target -join " "))

foreach ($Entry in $Targets) {
    Write-Host "Building $($Entry.Target)"
    Invoke-Checked "cargo" @("build", "--release", "--locked", "-p", "app-client", "-p", "core-relay", "--target", $Entry.Target)
    $ReleaseDir = Join-Path $CargoTargetDir "$($Entry.Target)\release"
    $Client = Join-Path $ReleaseDir "app-client.exe"
    $Relay = Join-Path $ReleaseDir "core-relay.exe"
    if (-not (Test-Path -LiteralPath $Client)) {
        throw "Client binary was not found at $Client"
    }
    if (-not (Test-Path -LiteralPath $Relay)) {
        throw "Relay binary was not found at $Relay"
    }
    $Stage = Join-Path ([IO.Path]::GetTempPath()) "hush-installer-$($Entry.Arch)"
    $Payload = Join-Path $Stage "payload"
    Remove-Item $Stage -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force $Payload | Out-Null
    Copy-Item $Client (Join-Path $Payload "hush.exe")
    Copy-Item $Relay (Join-Path $Payload "hush-relay.exe")
    Copy-Item (Join-Path $Root "LICENSE") (Join-Path $Payload "readme.txt")
    Push-Location $Stage
    try {
        $StageInstaller = Join-Path $Stage "hush-setup.exe"
        Invoke-Checked $Makensis @("/DARCH=$($Entry.Arch)", "/DPAYLOAD_DIR=$Payload", "/DOUTPUT_FILE=$StageInstaller", (Join-Path $Root "installer\hush.nsi"))
    }
    finally {
        Pop-Location
    }
    Copy-Item (Join-Path $Stage "hush-setup.exe") (Join-Path $OutputDir $Entry.Output) -Force
    Remove-Item $Stage -Recurse -Force
    Write-Host "Created $($Entry.Output)"
}

Get-ChildItem $OutputDir -Filter "hush-setup-*.exe" | ForEach-Object {
    $Hash = Get-FileHash $_.FullName -Algorithm SHA256
    [pscustomobject]@{
        Name = $_.Name
        Bytes = $_.Length
        SHA256 = $Hash.Hash
    }
} | Format-Table -AutoSize

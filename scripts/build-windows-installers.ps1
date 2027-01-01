$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$Root = Split-Path -Parent $PSScriptRoot
$Version = [regex]::Match((Get-Content -Raw (Join-Path $Root "Cargo.toml")), '(?m)^version = "([^"]+)"').Groups[1].Value
$Targets = @(
    [pscustomobject]@{ Arch = "x64"; Target = "x86_64-pc-windows-msvc"; Output = "hush-setup-x64.exe" },
    [pscustomobject]@{ Arch = "x86"; Target = "i686-pc-windows-msvc"; Output = "hush-setup-x86.exe" },
    [pscustomobject]@{ Arch = "arm64"; Target = "aarch64-pc-windows-gnullvm"; Output = "hush-setup-arm64.exe" }
)

$MingwRelease = "20251104"
$MingwDir = "llvm-mingw-$MingwRelease-ucrt-x86_64"
$MingwArchive = "$MingwDir.zip"
$MingwUrl = "https://github.com/mstorsjo/llvm-mingw/releases/download/$MingwRelease/$MingwArchive"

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

function Get-MingwBin {
    $Candidates = @()
    if ($env:HUSH_MINGW_DIR) {
        $Candidates += (Join-Path $env:HUSH_MINGW_DIR "bin")
    }
    $Candidates += "C:\Users\Ayasya\tools\llvm-mingw-x64\$MingwDir\bin"
    foreach ($Candidate in $Candidates) {
        if (Test-Path -LiteralPath (Join-Path $Candidate "aarch64-w64-mingw32-clang.exe")) {
            return $Candidate
        }
    }
    $PathMatch = Get-Command aarch64-w64-mingw32-clang.exe -ErrorAction SilentlyContinue
    if ($PathMatch) {
        return (Split-Path -Parent $PathMatch.Source)
    }
    $Cache = Join-Path ([IO.Path]::GetTempPath()) "hush-llvm-mingw"
    $Archive = Join-Path $Cache $MingwArchive
    New-Item -ItemType Directory -Force $Cache | Out-Null
    if (-not (Test-Path -LiteralPath $Archive)) {
        Invoke-Checked "curl.exe" @("-L", "--fail", "-o", $Archive, $MingwUrl)
    }
    $Extracted = Join-Path $Cache "$MingwDir\bin"
    if (-not (Test-Path -LiteralPath $Extracted)) {
        Invoke-Checked "tar.exe" @("-xf", $Archive, "-C", $Cache)
    }
    return $Extracted
}

$Makensis = Get-NsisPath
$OutputDir = Join-Path $Root "dist\windows"
$Metadata = cargo metadata --no-deps --format-version 1 | ConvertFrom-Json
$CargoTargetDir = $Metadata.target_directory
New-Item -ItemType Directory -Force $OutputDir | Out-Null

Invoke-Checked "rustup" (@("target", "add") + $Targets.Target)

$MingwBin = Get-MingwBin
$env:PATH = "$MingwBin;$env:PATH"
$env:CARGO_TARGET_AARCH64_PC_WINDOWS_GNULLVM_LINKER = Join-Path $MingwBin "aarch64-w64-mingw32-clang.exe"
$env:CC_aarch64_pc_windows_gnullvm = Join-Path $MingwBin "aarch64-w64-mingw32-clang.exe"
$env:AR_aarch64_pc_windows_gnullvm = Join-Path $MingwBin "llvm-ar.exe"
$env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS = "-C target-feature=+crt-static"
$env:CARGO_TARGET_I686_PC_WINDOWS_MSVC_RUSTFLAGS = "-C target-feature=+crt-static"

foreach ($Entry in $Targets) {
    Write-Host "Building $($Entry.Target)"
    if ($Entry.Arch -eq "arm64") {
        $env:WINDRES = Join-Path $MingwBin "aarch64-w64-mingw32-windres.exe"
    } else {
        Remove-Item Env:WINDRES -ErrorAction SilentlyContinue
    }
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
    $StageInstaller = Join-Path $Stage "hush-setup.exe"
    Push-Location $Stage
    try {
        Invoke-Checked $Makensis @("/DARCH=$($Entry.Arch)", "/DAPP_VERSION=$Version", "/DPAYLOAD_DIR=$Payload", "/DOUTPUT_FILE=$StageInstaller", (Join-Path $Root "installer\hush.nsi"))
    }
    finally {
        Pop-Location
    }
    Copy-Item $StageInstaller (Join-Path $OutputDir $Entry.Output) -Force
    Remove-Item $Stage -Recurse -Force
    Write-Host "Created $($Entry.Output)"
}

Get-ChildItem $OutputDir -Filter "hush-setup-*.exe" | ForEach-Object {
    [pscustomobject]@{
        Name = $_.Name
        Bytes = $_.Length
        SHA256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    }
} | Format-Table -AutoSize

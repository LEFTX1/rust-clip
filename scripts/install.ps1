<#
.SYNOPSIS
    Install or update RustClip (Native Rust + GPUI Windows Clipboard Manager) from source.
.DESCRIPTION
    Clones or updates https://github.com/LEFTX1/rust-clip into %LOCALAPPDATA%\Programs\RustClip\src,
    compiles the native release binary with Cargo, copies rust-clip.exe into %LOCALAPPDATA%\Programs\RustClip,
    and preserves all existing local history/vault data in %LOCALAPPDATA%\rust-clip.
#>
[CmdletBinding()]
param(
    [string]$RepoUrl = "https://github.com/LEFTX1/rust-clip.git",
    [string]$InstallDir = "$env:LOCALAPPDATA\Programs\RustClip",
    [switch]$Launch,
    [switch]$EnableAutostart
)

$ErrorActionPreference = "Stop"

function Require-Command($Name, $Hint) {
    if (-not (Get-Command $Name -ErrorAction SilentlyContinue)) {
        Write-Error "Missing required tool '$Name'. $Hint"
    }
}

Require-Command "git" "Install Git for Windows: https://git-scm.com/download/win"
Require-Command "cargo" "Install Rust (MSVC toolchain): https://rustup.rs"

$srcDir = Join-Path $InstallDir "src"
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

if (Test-Path (Join-Path $srcDir ".git")) {
    Write-Host "[RustClip] Updating repository in $srcDir ..." -ForegroundColor Cyan
    git -C $srcDir pull --ff-only
} else {
    Write-Host "[RustClip] Cloning $RepoUrl into $srcDir ..." -ForegroundColor Cyan
    git clone --depth 1 $RepoUrl $srcDir
}

Write-Host "[RustClip] Building native release binary (Rust + GPUI)..." -ForegroundColor Cyan
Push-Location $srcDir
try {
    cargo build --release --locked -p clip-app
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed with exit code $LASTEXITCODE" }
} finally {
    Pop-Location
}

$builtExe = Join-Path $srcDir "target\release\rust-clip.exe"
$destExe = Join-Path $InstallDir "rust-clip.exe"

# Gracefully stop an existing resident instance installed in $InstallDir before overwriting
$running = Get-Process -Name "rust-clip" -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $destExe }
if ($running) {
    Write-Host "[RustClip] Stopping previous installed instance..." -ForegroundColor Yellow
    & $destExe quit 2>$null | Out-Null
    Start-Sleep -Milliseconds 600
    $running = Get-Process -Name "rust-clip" -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $destExe }
    if ($running) { $running | Stop-Process -Force }
}

Copy-Item -Force $builtExe $destExe
Write-Host "[RustClip] Installed successfully to: $destExe" -ForegroundColor Green
Write-Host "[RustClip] Local data directory (preserved): $env:LOCALAPPDATA\rust-clip" -ForegroundColor DarkGray

if ($EnableAutostart) {
    & $destExe policy autostart-on
}

if ($Launch) {
    Start-Process -FilePath $destExe -ArgumentList "--minimized"
    Write-Host "[RustClip] Started minimized in system tray. Press Win + V to open." -ForegroundColor Green
} else {
    Write-Host "[RustClip] Run `"$destExe`" to launch, or `"$destExe --minimized`" for tray mode." -ForegroundColor Cyan
}

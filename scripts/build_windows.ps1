# Windows 11 & Windows 10 PowerShell Build & Packaging Script for IlPanda
$ErrorActionPreference = "Stop"

$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
$SOURCE_DIR = Split-Path -Parent $SCRIPT_DIR
$DIST_DIR = Join-Path $SOURCE_DIR "dist"
$VERSION = "1.1.5"

Write-Host "🐼 =========================================================" -ForegroundColor Cyan
Write-Host "🐼 Building IlPanda Browser v$VERSION for Windows 11 (x64)" -ForegroundColor Cyan
Write-Host "🐼 =========================================================" -ForegroundColor Cyan

Set-Location $SOURCE_DIR

# 1. Compile Release Binaries with Cargo
Write-Host "🦀 Compiling optimized release binaries with Cargo..." -ForegroundColor Green
cargo build --release --workspace

# 2. Verify Output Binaries
$EXE_ILPANDA = Join-Path $SOURCE_DIR "target\release\ilpanda.exe"
$EXE_VAULTD = Join-Path $SOURCE_DIR "target\release\ilpanda-vaultd.exe"
$EXE_MCP = Join-Path $SOURCE_DIR "target\release\ilpanda-mcp.exe"

if (-not (Test-Path $EXE_ILPANDA)) {
    Write-Error "Error: ilpanda.exe was not created!"
}

# 3. Create Distribution Directory
if (Test-Path $DIST_DIR) {
    Remove-Item -Recurse -Force $DIST_DIR
}
New-Item -ItemType Directory -Path $DIST_DIR | Out-Null
$PORTABLE_DIR = Join-Path $DIST_DIR "ilpanda-windows-x64-$VERSION"
New-Item -ItemType Directory -Path $PORTABLE_DIR | Out-Null

# 4. Copy Binaries & Assets
Copy-Item $EXE_ILPANDA -Destination $PORTABLE_DIR
Copy-Item $EXE_VAULTD -Destination $PORTABLE_DIR
Copy-Item $EXE_MCP -Destination $PORTABLE_DIR
Copy-Item (Join-Path $SOURCE_DIR "assets\icons\ilpanda.ico") -Destination $PORTABLE_DIR
Copy-Item (Join-Path $SOURCE_DIR "README.md") -Destination $PORTABLE_DIR
Copy-Item (Join-Path $SOURCE_DIR "LICENSE") -Destination $PORTABLE_DIR

# 5. Create Portable ZIP Archive
$ZIP_FILE = Join-Path $DIST_DIR "ilpanda-windows-x86_64-v$VERSION.zip"
Write-Host "📦 Compressing portable zip package: $ZIP_FILE" -ForegroundColor Yellow
Compress-Archive -Path "$PORTABLE_DIR\*" -DestinationPath $ZIP_FILE -Force

# 6. Check for Inno Setup Compiler (ISCC.exe)
$ISCC_PATHS = @(
    "C:\Program Files (x86)\Inno Setup 6\ISCC.exe",
    "C:\Program Files\Inno Setup 6\ISCC.exe",
    (Get-Command iscc.exe -ErrorAction SilentlyContinue).Source
)

$FOUND_ISCC = $null
foreach ($path in $ISCC_PATHS) {
    if ($path -and (Test-Path $path)) {
        $FOUND_ISCC = $path
        break
    }
}

if ($FOUND_ISCC) {
    Write-Host "🔨 Compiling Windows 11 Installer with Inno Setup..." -ForegroundColor Green
    & $FOUND_ISCC (Join-Path $SCRIPT_DIR "installer_windows.iss")
    Write-Host "✅ Installer created successfully: $DIST_DIR\IlPanda-Setup-$VERSION.exe" -ForegroundColor Green
} else {
    Write-Host "ℹ️ Inno Setup not detected in PATH. To generate the .exe setup installer, install Inno Setup 6." -ForegroundColor Gray
}

Write-Host "=========================================================" -ForegroundColor Cyan
Write-Host "✅ Windows Build Completed Successfully!" -ForegroundColor Cyan
Write-Host "Artifacts location: $DIST_DIR" -ForegroundColor Cyan
Write-Host "=========================================================" -ForegroundColor Cyan

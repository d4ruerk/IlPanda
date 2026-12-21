@echo off
setlocal enabledelayedexpansion

echo =========================================================
echo  Building IlPanda Browser v1.2.0 for Windows 11 / 10
echo =========================================================

cd /d "%~dp0\.."

echo Compiling Release Workspace...
cargo build --release --workspace
if %ERRORLEVEL% neq 0 (
    echo [ERROR] Cargo compilation failed!
    exit /b %ERRORLEVEL%
)

if not exist "dist" mkdir dist
if not exist "dist\ilpanda-windows-x64-1.2.0" mkdir "dist\ilpanda-windows-x64-1.2.0"

copy /Y "target\release\ilpanda.exe" "dist\ilpanda-windows-x64-1.2.0\"
copy /Y "target\release\ilpanda-mcp.exe" "dist\ilpanda-windows-x64-1.2.0\"
copy /Y "assets\icons\ilpanda.ico" "dist\ilpanda-windows-x64-1.2.0\"
copy /Y "README.md" "dist\ilpanda-windows-x64-1.2.0\"
copy /Y "LICENSE" "dist\ilpanda-windows-x64-1.2.0\"

powershell -Command "Compress-Archive -Path 'dist\ilpanda-windows-x64-1.2.0\*' -DestinationPath 'dist\ilpanda-windows-x86_64-v1.2.0.zip' -Force"

echo =========================================================
echo [OK] Windows build complete! Files in source\dist
echo =========================================================

powershell -NoProfile -ExecutionPolicy Bypass -Command "if (Test-Path 'dist\\IlPanda-1.2.0-windows-x86_64.zip') { (Get-FileHash -Algorithm SHA256 'dist\\IlPanda-1.2.0-windows-x86_64.zip').Hash | Out-File -Encoding ascii 'dist\\IlPanda-1.2.0-windows-x86_64.zip.sha256' }"

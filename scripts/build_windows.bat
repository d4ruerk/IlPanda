@echo off
setlocal enabledelayedexpansion

echo =========================================================
echo  Building IlPanda Browser v1.0.0 for Windows 11 / 10
echo =========================================================

cd /d "%~dp0\.."

echo Compiling Release Workspace...
cargo build --release --workspace
if %ERRORLEVEL% neq 0 (
    echo [ERROR] Cargo compilation failed!
    exit /b %ERRORLEVEL%
)

if not exist "dist" mkdir dist
if not exist "dist\ilpanda-windows-x64-1.0.0" mkdir "dist\ilpanda-windows-x64-1.0.0"

copy /Y "target\release\ilpanda.exe" "dist\ilpanda-windows-x64-1.0.0\"
copy /Y "target\release\ilpanda-vaultd.exe" "dist\ilpanda-windows-x64-1.0.0\"
copy /Y "target\release\ilpanda-mcp.exe" "dist\ilpanda-windows-x64-1.0.0\"
copy /Y "assets\icons\ilpanda.ico" "dist\ilpanda-windows-x64-1.0.0\"
copy /Y "README.md" "dist\ilpanda-windows-x64-1.0.0\"
copy /Y "LICENSE" "dist\ilpanda-windows-x64-1.0.0\"

powershell -Command "Compress-Archive -Path 'dist\ilpanda-windows-x64-1.0.0\*' -DestinationPath 'dist\ilpanda-windows-x86_64-v1.0.0.zip' -Force"

echo =========================================================
echo [OK] Windows build complete! Files in source\dist
echo =========================================================
